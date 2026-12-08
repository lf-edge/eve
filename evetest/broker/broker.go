// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lf-edge/eve/evetest/broker/provider"
	"github.com/lf-edge/eve/evetest/constants"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/lf-edge/eve/evetest/logger"
	"github.com/lf-edge/eve/evetest/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/sirupsen/logrus"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	// If the broker does not receive any keep-alive messages from a client for 5 minutes,
	// the client session and all associated resources are automatically released.
	keepAliveTimeout = 5 * time.Minute
	// proxyChainPath is the default path where the optional proxy CA chain PEM file
	// is expected. If present, its certificates will be loaded and appended to each EVE
	// device trusted TLS roots. This is useful when running a transparent caching proxy
	// to avoid re-downloading application images and Docker containers from remote
	// registries or data stores.
	proxyChainPath = "/etc/evetest/proxy/ca-chain.pem"
	// sdnConnectTimeout bounds how long ConnectTunnelToSDN retries dialing the SDN's
	// gRPC service before giving up -- the SDN VM takes time to finish booting, so
	// early attempts are expected to fail. Bounds only the connect retry loop, not
	// the tunnel stream itself.
	sdnConnectTimeout       = 5 * time.Minute
	sdnConnectRetryInterval = 3 * time.Second
	// eveImagePullTimeout bounds the broker's pull of an EVE container image
	// from its registry. The pull is not tied to the request that started it,
	// so a client that gives up before a large image arrives does not abandon
	// it: a later request finds the image, or joins the pull still under way.
	eveImagePullTimeout = 60 * time.Minute
)

// eveImagePullReportInterval is how often a client that waits for the
// broker's pull of an EVE container image is told how far the pull has got.
// A variable for the tests.
var eveImagePullReportInterval = 15 * time.Second

type broker struct {
	api.UnimplementedBrokerServer
	globalLog       *logrus.Logger
	provider        provider.DeviceProvider
	providerName    string
	imageDir        string
	sdnGrpcPort     uint16
	supportedArchs  []api.ArchType
	capabilities    []api.Capability
	proxyCACerts    []*pem.Block
	registryMirrors map[string][]string // key: registry hostname
	maxClients      int                 // -1 means unlimited
	startedAt       time.Time

	// Periodic Docker image cleanup
	imgRetention     time.Duration
	diskThresholdPct int
	dockerMinFreeGiB int // 0 disables the free-space floor
	imageUsage       *imageUsageTracker

	// Periodic EVE image template cleanup
	templates            *templateCache
	tmplRetention        time.Duration
	tmplDiskThresholdPct int
	tmplMinFreeGiB       int // 0 disables the free-space floor

	// mutex protects only broker-global state: sessions, imageUploads,
	// eveImagePulls and usedSDNUplinkMACs. It is always held briefly. Per-session state
	// (session.eveDevices, session.sdnDevice) is protected by that session's
	// own mutex instead, so slow work for one client never blocks unrelated clients.
	//
	// Lock ordering invariant: if a call path needs both locks, acquire a
	// session's mutex BEFORE this one, never the reverse (see generateSDNUplinkMAC/
	// usedSDNUplinkMACs, which briefly take this mutex while a caller holds its own
	// session's mutex) -- this avoids an AB-BA deadlock between two sessions.
	mutex             sync.Mutex
	sessions          map[string]*session      // key: client ID
	closingSessions   map[string]*session      // removed from sessions, devices being torn down
	imageUploads      map[string]chan struct{} // key: docker image name; closed on completion
	imageClaims       *imageClaims             // internally synchronized, not guarded by mutex
	eveImagePulls     map[string]*eveImagePull // key: docker image name; the pulls under way
	usedSDNUplinkMACs map[string]struct{}      // key: MAC address
}

type session struct {
	clientID string
	// mutex protects sdnDevice and eveDevices below, and serializes this
	// session's own device operations (BuildImage, SetupDevices,
	// TeardownDevices, console/tunnel device lookups). It never blocks a
	// different session. See the lock ordering invariant on broker.mutex.
	// PowerOnDevice is the one exception: it only holds this mutex for its
	// own map lookup/field updates, not across a device's potentially
	// long-running network-boot wait (see PowerOnDevice's doc comment).
	mutex      sync.Mutex
	sdnDevice  *device
	eveDevices map[string]*device // key: deviceName
	log        *logrus.Entry
	logHook    *logger.LogrusGrpcHook
	closed     chan struct{} // closed when the session is intentionally terminated

	// statusMu protects status. It is a leaf lock: nothing else is acquired
	// while holding it.
	statusMu sync.Mutex
	status   sessionStatus
}

type device struct {
	provider.DeviceSpec
	// deviceName is the device name provided by the client.
	// It is unique only within a single client session.
	deviceName string

	// providerDevName is a unique device name generated by the broker to avoid
	// collisions across all clients when interacting with the provider.
	// Formatted as:
	//  - EVE device: "eve-<client-id>-<client-device-name>"
	//  - SDN device: "sdn-<client-id>"
	providerDevName string

	// Uplink IPs are set only for SDN device.
	uplinkIPs []net.IP

	// image describes what the device boots, for GetStatus.
	image string

	// Flag to indicate that device has been successfully set up and should be eventually
	// torn down.
	created bool

	// installerImage is set only for devices that boot an EVE installer image first.
	// When non-nil, SetupDevices runs the installer VM (which writes EVE onto the
	// target disk), then reconfigures the device to boot from disks only.
	// Nil for live (non-installer) devices and for the SDN device.
	installerImage *provider.DiskImage

	// disks holds the persistent disk image(s). For live devices this is the
	// live QCOW2; for installer devices this is the blank target QCOW2 that the
	// installer writes EVE into. Also set for the SDN device.
	disks []provider.DiskImage

	// templateKey identifies the cached EVE image template backing this
	// device's disk, if any. Empty for legacy-build devices and for the SDN
	// device. Teardown releases the template reference recorded under this key.
	templateKey string

	// netbootInstalled is set once a NetworkBootFallback device's first
	// PowerOnDevice call has waited out its network-boot install (see
	// PowerOnDevice). It guards that wait against running again on a later
	// PowerOnDevice call (e.g. a reboot test power-cycling the now-installed
	// device), when the VM boots straight into the installed EVE instead.
	netbootInstalled bool
}

// brokerCapabilities composes the full capability set advertised to clients:
// the provider's own capabilities plus the two the broker decides itself.
// A provider never builds, receives or edits an EVE image, so both depend on
// the provider only through its disk image strategy, which is why they live
// here rather than in provider.Capabilities().
func brokerCapabilities(
	providerCaps []api.Capability, diskStrategy provider.DiskImageStrategy) []api.Capability {
	caps := append([]api.Capability{}, providerCaps...)
	if diskStrategy != provider.DiskImageLegacyBuild {
		caps = append(caps, api.Capability_CAPABILITY_LOCAL_LIVE_IMAGE)
	}
	// Editing a device's disk means reading and writing the very file that
	// device boots from, which the broker can only do while the file stays
	// where it put it. The overlay strategy is exactly that case; a standalone
	// disk may since have been handed to a node the broker cannot reach.
	if diskStrategy == provider.DiskImageOverlay {
		caps = append(caps, api.Capability_CAPABILITY_EDIT_DEVICE_DISK)
	}
	return caps
}

func newBroker(log *logrus.Logger, provider provider.DeviceProvider,
	providerName, imageDir string, sdnGrpcPort uint16, maxClients int,
	imgRetention time.Duration, diskThresholdPct, dockerMinFreeGiB int,
	tmplRetention time.Duration, tmplDiskThresholdPct, tmplMinFreeGiB int) (*broker, error) {
	supportedArchs, err := provider.GetSupportedDeviceArchs()
	if err != nil {
		return nil, fmt.Errorf("cannot retrieve supported device architectures: %w", err)
	}
	if len(supportedArchs) == 0 {
		return nil, fmt.Errorf("no CPU architectures supported by the provider")
	}
	// Load and parse proxy CA cert chain if provided.
	var proxyCACerts []*pem.Block
	data, err := os.ReadFile(proxyChainPath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Infof("No proxy CA chain found at %s", proxyChainPath)
		} else {
			return nil, fmt.Errorf("failed to read proxy CA chain: %w", err)
		}
	} else {
		proxyCACerts, err = utils.ValidatePEMCerts(data, false)
		if err != nil {
			return nil, err
		}
		log.Infof("Loaded %d proxy CA certificates from %s",
			len(proxyCACerts), proxyChainPath)
	}
	b := &broker{
		globalLog:            log,
		provider:             provider,
		providerName:         providerName,
		imageDir:             imageDir,
		sdnGrpcPort:          sdnGrpcPort,
		supportedArchs:       supportedArchs,
		capabilities:         brokerCapabilities(provider.Capabilities(), provider.DiskImageStrategy()),
		proxyCACerts:         proxyCACerts,
		registryMirrors:      constants.LoadRegistryMirrors(),
		maxClients:           maxClients,
		startedAt:            time.Now(),
		imgRetention:         imgRetention,
		diskThresholdPct:     diskThresholdPct,
		dockerMinFreeGiB:     dockerMinFreeGiB,
		imageUsage:           newImageUsageTracker(imageDir),
		templates:            newTemplateCache(imageDir, log),
		tmplRetention:        tmplRetention,
		tmplDiskThresholdPct: tmplDiskThresholdPct,
		tmplMinFreeGiB:       tmplMinFreeGiB,
		sessions:             make(map[string]*session),
		closingSessions:      make(map[string]*session),
		imageUploads:         make(map[string]chan struct{}),
		eveImagePulls:        make(map[string]*eveImagePull),
		imageClaims:          newImageClaims(imageClaimStartLease, imageClaimProgressLease),
		usedSDNUplinkMACs:    make(map[string]struct{}),
	}
	// Claim the image directory before the cleanup goroutine starts: it reads
	// b.templates.owner, so the lock must be taken first. A second broker
	// sharing the directory runs in non-owner mode and never deletes anything.
	if err := b.templates.tryLock(); err != nil {
		return nil, err
	}
	// Client sessions do not survive a broker restart, so every reference on
	// disk is stale and any in-progress build was abandoned. Both are no-ops
	// unless this broker owns the directory: a non-owner must never delete
	// another broker's in-progress build or its live VMs' refs.
	if err := b.templates.removeStaleTmpDirs(); err != nil {
		log.Warnf("Failed to sweep stale template builds: %v", err)
	}
	if err := b.templates.clearAllRefs(); err != nil {
		log.Warnf("Failed to clear stale template references: %v", err)
	}
	if err := b.templates.removeStaleLiveUploads(); err != nil {
		log.Warnf("Failed to sweep stale live image uploads: %v", err)
	}
	// The qemu provider runs the broker embedded inside the short-lived evetest
	// container itself (all-in-one mode), so it exits when the test ends -- there's
	// no long-lived Docker storage to protect, and a 30-minute periodic loop would
	// usually never tick. Templates do outlive it, though: the image directory is a
	// host mount shared by every run. Sweep them once here instead, right after
	// clearAllRefs, where nothing is referenced yet and the whole cache is visible
	// to the age and disk-pressure passes.
	if providerName == "qemu" {
		b.cleanupTemplates(context.Background())
	} else {
		go b.runImageCleanupLoop()
	}
	return b, nil
}

// generateClientID generates a short client ID. It gets embedded directly into
// generated VM names (e.g. "eve-<client-id>-<device-name>"), so hex is used
// rather than base64: some providers (Proxmox) require VM names to look like
// valid DNS labels, which rules out base64's '_' and '-' altogether -- hex's
// alphabet ([0-9a-f]) is always safe there.
func generateClientID() (string, error) {
	const length = 4
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sdnProviderDevNameForClient(clientID string) string {
	return fmt.Sprintf("sdn-%s", clientID)
}

func clientNotFoundErr(clientID string) error {
	return fmt.Errorf("client ID %q not found", clientID)
}

func eveDevNotFoundErr(devName string) error {
	return fmt.Errorf("EVE device %q not found", devName)
}

func maxClientsReachedErr(current, limit int) error {
	return fmt.Errorf("broker is at maximum client capacity (%d/%d); try again later", current, limit)
}

// generateUniqueClientID generates a unique client ID that doesn't exist
// in the sessions map.
// The function assumes that broker is in the locked state.
func (b *broker) generateUniqueClientID() (string, error) {
	for {
		id, err := generateClientID()
		if err != nil {
			return "", err
		}
		if _, exists := b.sessions[id]; !exists {
			return id, nil
		}
		// collision, retry
	}
}

// Connect establishes a client session with the broker.
func (b *broker) Connect(
	ctx context.Context, req *api.ConnectRequest) (*api.ConnectResponse, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()

	var clientSession *session
	clientID := req.ExistingClientId

	if clientID != "" {
		// Existing client must exist.
		var exists bool
		clientSession, exists = b.sessions[clientID]
		if !exists {
			err := clientNotFoundErr(clientID)
			b.globalLog.Error(err)
			return nil, err
		}
		clientSession.log.Info("Reconnecting existing client")
	} else {
		// New client
		if b.maxClients >= 0 && len(b.sessions) >= b.maxClients {
			err := maxClientsReachedErr(len(b.sessions), b.maxClients)
			b.globalLog.Error(err)
			return nil, err
		}
		var err error
		clientID, err = b.generateUniqueClientID()
		if err != nil {
			err = fmt.Errorf("failed to generate client ID: %w", err)
			b.globalLog.Error(err)
			return nil, err
		}

		clientLogger := b.globalLog.WithField("client_id", clientID)
		logHook := logger.NewLogrusGrpcHook(clientID)
		clientLogger.Logger.AddHook(logHook)

		clientSession = &session{
			clientID: clientID,
			log:      clientLogger,
			logHook:  logHook,
			closed:   make(chan struct{}),
			status: sessionStatus{
				clientInfo:  req.GetClientInfo(),
				connectedAt: time.Now(),
			},
		}
		if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
			clientSession.status.peerAddress = p.Addr.String()
		}
		b.sessions[clientID] = clientSession
		clientLogger.Infof("New client connected: %s", clientID)
	}

	// Convert loaded proxy CA certs to PEM strings for gRPC response
	var proxyCaCerts []string
	for _, block := range b.proxyCACerts {
		pemData := pem.EncodeToMemory(block)
		proxyCaCerts = append(proxyCaCerts, string(pemData))
	}

	// Advertise configured OCI registry mirrors in a stable order.
	var registryMirrors []*api.RegistryMirror
	for _, e := range constants.RegistryMirrorEntries {
		if urls, ok := b.registryMirrors[e.Registry]; ok {
			registryMirrors = append(registryMirrors,
				&api.RegistryMirror{Registry: e.Registry, Urls: urls})
		}
	}

	return &api.ConnectResponse{
		ClientId:             clientID,
		BrokerVersion:        version,
		SupportedArchs:       b.supportedArchs,
		ProviderCapabilities: b.capabilities,
		ProxyCaCerts:         proxyCaCerts,
		RegistryMirrors:      registryMirrors,
	}, nil
}

// Close terminates an active client session.
func (b *broker) Close(
	ctx context.Context, req *api.CloseRequest) (*api.CloseResponse, error) {
	clientSession := b.removeSession(req.ClientId)
	if clientSession == nil {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}
	b.closeSession(clientSession)
	return &api.CloseResponse{}, nil
}

// removeSession atomically removes and returns the session for clientID, or nil
// if it doesn't exist (e.g. already removed by a racing Close/timeout/CloseAll).
// Only b.sessions is touched here; the actual (possibly slow) per-session
// teardown happens in closeSession, without holding b.mutex, so it never blocks
// unrelated clients.
func (b *broker) removeSession(clientID string) *session {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	clientSession, exists := b.sessions[clientID]
	if !exists {
		return nil
	}
	delete(b.sessions, clientID)
	return clientSession
}

// closeSession tears down all devices for a session already removed from
// b.sessions (via removeSession) and signals clientSession.closed. Since the
// session was already removed, concurrent lookups for this client fail fast
// instead of blocking on clientSession.mutex.
func (b *broker) closeSession(clientSession *session) {
	b.mutex.Lock()
	b.closingSessions[clientSession.clientID] = clientSession
	b.mutex.Unlock()

	clientSession.mutex.Lock()
	endOperation := clientSession.beginOperation(closeOperation)
	b.teardownDevices(clientSession)
	endOperation()
	clientSession.mutex.Unlock()

	b.mutex.Lock()
	delete(b.closingSessions, clientSession.clientID)
	b.mutex.Unlock()

	// Signal any goroutines (e.g. KeepAlive timer) that the session is gone.
	close(clientSession.closed)
}

// CloseAll closes all active sessions.
func (b *broker) CloseAll() {
	b.mutex.Lock()
	sessions := make([]*session, 0, len(b.sessions))
	for _, clientSession := range b.sessions {
		sessions = append(sessions, clientSession)
	}
	b.sessions = make(map[string]*session)
	b.mutex.Unlock()

	for _, clientSession := range sessions {
		b.closeSession(clientSession)
	}
}

// KeepAlive is a bidirectional stream used by the client to maintain an active session
// with the broker. The client periodically sends KeepAlivePing messages, and the broker
// responds with KeepAlivePong messages. If the stream is closed or times out, the broker
// will automatically close the client's session and release its resources.
func (b *broker) KeepAlive(
	stream grpc.BidiStreamingServer[api.KeepAlivePing, api.KeepAlivePong]) error {
	// Receive the first message to identify the client
	firstPing, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive initial keepalive ping: %w", err)
		b.globalLog.Error(err)
		return err
	}
	clientID := firstPing.ClientId

	b.mutex.Lock()
	clientSession, exists := b.sessions[clientID]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(clientID)
		b.globalLog.Error(err)
		return err
	}

	log := clientSession.log
	clientSession.recordKeepAlive(firstPing)

	// Timer for automatic session cleanup
	timer := time.NewTimer(keepAliveTimeout)

	// Goroutine to close session if timer expires.
	go func() {
		select {
		case <-timer.C:
			if removedSession := b.removeSession(clientID); removedSession != nil {
				log.Infof("KeepAlive timeout exceeded, closing client session %s", clientID)
				b.closeSession(removedSession)
			}
		case <-clientSession.closed:
			timer.Stop()
		}
	}()

	// Send initial pong for the first ping
	if err := stream.Send(&api.KeepAlivePong{}); err != nil {
		err = fmt.Errorf("failed to send keepalive pong: %w", err)
		log.Error(err)
		return err
	}

	log.Infof("Started keep-alive stream with client session %s", clientID)

	// Loop to receive keepalive pings
	for {
		ping, err := stream.Recv()
		if err != nil {
			log.Infof("KeepAlive stream closed for client %s: %v", clientID, err)
			break
		}
		clientSession.recordKeepAlive(ping)

		// Reset timer on each ping
		if !timer.Reset(keepAliveTimeout) {
			// Timer has already fired: the session timeout goroutine has executed.
			// Close the stream by returning an error to break the loop.
			err = fmt.Errorf("client session already timed out")
			log.Warn(err)
			return err
		}

		// Respond with pong
		if err := stream.Send(&api.KeepAlivePong{}); err != nil {
			err = fmt.Errorf("failed to send keepalive pong: %w", err)
			log.Error(err)
			return err
		}
	}
	return nil
}

// StreamLogs streams broker logs for the given client session.
func (b *broker) StreamLogs(
	req *api.LogsRequest, stream api.Broker_StreamLogsServer) error {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return err
	}

	log := clientSession.log
	log.Infof("Log stream started for client %q", req.ClientId)
	defer log.Infof("Log stream closed for client %q", req.ClientId)

	// Pass stream into the client's log hook.
	if err := clientSession.logHook.SetStream(stream); err != nil {
		return err
	}
	defer clientSession.logHook.SetStream(nil) //nolint:errcheck

	// Wait until context is done (client closes stream)
	<-stream.Context().Done()
	return stream.Context().Err()
}

// BuildImage builds a new EVE image with the given configuration.
func (b *broker) BuildImage(
	ctx context.Context, req *api.BuildImageRequest) (*api.BuildImageResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}
	clientSession.mutex.Lock()
	defer clientSession.mutex.Unlock()
	defer clientSession.beginOperation("BuildImage")()
	log := clientSession.log

	imageArch := req.GetImage().GetArch()
	if !generics.ContainsItem(b.supportedArchs, imageArch) {
		err := fmt.Errorf("unsupported architecture: %s", imageArch)
		log.Error(err)
		return nil, err
	}

	// Initialize device map if needed
	if clientSession.eveDevices == nil {
		clientSession.eveDevices = make(map[string]*device)
	}

	// Check if image already exists for this device
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	if exists && len(eveDevice.Disks) > 0 {
		err := fmt.Errorf("image for EVE device %q already exists", req.DeviceName)
		log.Error(err)
		return nil, err
	}

	// Resolve Docker image name from ImageRef. Still resolved on the live path
	// too: the harness always sends an ImageRef for reporting, and this is a
	// pure string computation, no I/O.
	dockerImageName, err := utils.EVEDockerImageName(req.Image)
	if err != nil {
		err = fmt.Errorf("invalid image reference: %w", err)
		log.Error(err)
		return nil, err
	}

	// A local live image may exist with no EVE container image on this broker
	// at all, so its preconditions and miss check must be resolved before any
	// docker image I/O is attempted: a HaveDockerImage/PullDockerImage below
	// would otherwise waste (or fail) a multi-GB pull that the live path
	// never needed.
	// liveSource is set when this broker can read the client's live image files
	// itself, which makes the upload pointless.
	var liveSource *api.LocalLiveImageSource
	if live := req.GetLiveImage(); live != nil {
		if b.provider.DiskImageStrategy() == provider.DiskImageLegacyBuild {
			err := fmt.Errorf(
				"device %q requests a local live image, but the %T provider still uses "+
					"the per-device container build path and cannot consume one; unset "+
					"EVETEST_EVE_LIVE_IMAGE to build from the EVE container image",
				req.DeviceName, b.provider)
			log.Error(err)
			return nil, err
		}
		if err := validLiveImageSHA256(live.GetSha256()); err != nil {
			log.Error(err)
			return nil, err
		}
		// Checked before the staged upload and the template cache, and kept even
		// on a cache hit: a template evicted between this check and the install
		// then still has a source to be rebuilt from, and asking for an upload
		// this broker does not need is never right.
		if localLiveSourceUsable(log, req.GetLiveImageSource()) {
			liveSource = req.GetLiveImageSource()
		} else {
			tarPath := liveUploadPath(b.imageDir, live.GetSha256())
			if _, statErr := os.Stat(tarPath); statErr != nil {
				if !b.templates.hasTemplate(templateKeyParams{
					LiveImageSHA256: live.GetSha256(),
					Arch:            imageArch,
				}) {
					return &api.BuildImageResponse{MissingEveLiveImage: true}, nil
				}
			}
		}
	} else {
		if err := b.ensureEVEImage(ctx, log, dockerImageName); err != nil {
			var unavailable *eveImageUnavailableError
			if errors.As(err, &unavailable) {
				return &api.BuildImageResponse{
					MissingEveContainerImage:       true,
					MissingEveContainerImageReason: unavailable.pullErr.Error(),
				}, nil
			}
			log.Error(err)
			return nil, err
		}
		b.imageUsage.touch(dockerImageName)
	}

	providerDevName := fmt.Sprintf("eve-%s-%s", clientSession.clientID, req.DeviceName)
	imageDirPath := filepath.Join(b.imageDir, providerDevName)
	softSerial := resolveSoftSerial(req.GetConfig().GetSoftSerial())

	var eveImage buildEVEImageResult
	var templateKey string
	if req.NetworkBoot {
		eveImage, err = buildNetworkBootImage(ctx, log, buildNetworkBootImageParams{
			imageDirPath:    imageDirPath,
			dockerImageName: dockerImageName,
			firmwareDir:     req.GetLiveImageSource().GetFirmwareDir(),
			diskSize:        req.DiskBytes,
			extraDiskBytes:  req.ExtraDiskBytes,
		})
	} else if b.provider.DiskImageStrategy() == provider.DiskImageLegacyBuild {
		eveImage, err = buildEVEImage(ctx, log, buildEVEImageParams{
			imageDirPath:    imageDirPath,
			dockerImageName: dockerImageName,
			config:          req.Config,
			proxyCACerts:    b.proxyCACerts,
			softSerial:      softSerial,
			diskSize:        req.DiskBytes,
			installer:       req.MakeInstaller,
			extraDiskBytes:  req.ExtraDiskBytes,
		})
	} else {
		// No EVE container image need exist on this broker at all on the live
		// path, so its content ID is never inspected. The cache key comes from
		// liveImageSHA256 via liveTemplateKeyParams instead; dockerImageID stays
		// empty and unused.
		var dockerImageID string
		if req.GetLiveImage() == nil {
			dockerImageID, err = utils.DockerImageID(ctx, dockerImageName)
		}
		if err == nil {
			eveImage, templateKey, err = makeDeviceImage(ctx, log, b.templates,
				providerDevName, makeDeviceImageParams{
					imageDirPath:    imageDirPath,
					dockerImageName: dockerImageName,
					dockerImageID:   dockerImageID,
					arch:            imageArch,
					config:          req.Config,
					proxyCACerts:    b.proxyCACerts,
					softSerial:      softSerial,
					diskSize:        req.DiskBytes,
					installer:       req.MakeInstaller,
					overlay:         b.provider.DiskImageStrategy() == provider.DiskImageOverlay,
					liveImageSHA256: req.GetLiveImage().GetSha256(),
					liveTarPath:     liveUploadPath(b.imageDir, req.GetLiveImage().GetSha256()),
					liveSource:      liveSource,
					extraDiskBytes:  req.ExtraDiskBytes,
				})
		}
	}
	if err != nil {
		err = fmt.Errorf("failed to build EVE image for device %q: %v",
			req.DeviceName, err)
		log.Error(err)
		return nil, err
	}

	// For installer builds, prepend the installer image to disks for the first boot.
	firstBootDisks := eveImage.disks
	if eveImage.installerImage != nil {
		firstBootDisks = append(
			[]provider.DiskImage{*eveImage.installerImage}, eveImage.disks...)
	}

	// Register the new device image.
	eveDevice = &device{
		DeviceSpec: provider.DeviceSpec{
			Disks:               firstBootDisks,
			UEFIFirmwareDirPath: eveImage.firmwareDir,
			Arch:                imageArch,
			NetworkBootFallback: req.NetworkBoot,

			// These fields are set by SetupDevices.
			CPUs:              0,
			MemoryBytes:       0,
			NetworkInterfaces: nil,
		},
		deviceName:      req.DeviceName,
		providerDevName: providerDevName,
		image:           eveImageDescription(req, dockerImageName),
		installerImage:  eveImage.installerImage,
		disks:           eveImage.disks,
		templateKey:     templateKey,
		created:         false, // device is created by SetupDevices
	}
	clientSession.eveDevices[req.DeviceName] = eveDevice

	log.Infof("Built EVE image for device %q at %q", req.DeviceName, imageDirPath)
	return &api.BuildImageResponse{MissingEveContainerImage: false}, nil
}

// PushEVEContainerImage receives and imports a pre-built EVE container image
// into the broker's local Docker image store using a client-streaming gRPC API.
//
// The client must first send a metadata message describing the image, followed
// by a stream of gzip-compressed Docker image data chunks (equivalent to
// `docker save <image> | gzip`). The end of the gRPC stream (EOF) signals upload
// completion.
//
// The image data is streamed directly into the Docker daemon without buffering
// the full image in memory. If the image already exists locally, the broker
// skips the import and returns an AlreadyExists response.
//
// Note: Image reference counting and automatic cleanup are not yet implemented.
// Loaded images remain in the local Docker store even after the broker exits,
// until manually removed (e.g., via `docker image rm`).
func (b *broker) PushEVEContainerImage(
	stream grpc.ClientStreamingServer[api.PushImageChunk, api.PushImageResponse]) error {
	ctx := stream.Context()

	// Receive first message (metadata)
	firstChunk, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive EVE image metadata: %v", err)
		b.globalLog.Error(err)
		return err
	}

	req := firstChunk.GetRequest()
	if req == nil {
		err = fmt.Errorf("first message must contain image metadata")
		b.globalLog.Error(err)
		return err
	}

	// A client holding a claim ticket needs no session: the ticket is what
	// entitles it to upload this one image.
	claimTicket := req.GetClaimTicket()
	log := logrus.NewEntry(b.globalLog)
	if claimTicket == "" {
		b.mutex.Lock()
		clientSession, exists := b.sessions[req.ClientId]
		b.mutex.Unlock()
		if !exists {
			err = clientNotFoundErr(req.ClientId)
			b.globalLog.Error(err)
			return err
		}
		log = clientSession.log
	}

	var dockerImageName string
	if claimTicket != "" {
		// The claim, which ClaimEVEImageUpload only grants for a valid image of
		// a supported architecture, tells the image: the request carries none.
		var found bool
		dockerImageName, found = b.imageClaims.imageOf(claimTicket)
		if !found {
			err = errInvalidImageClaim("")
			log.Error(err)
			return err
		}
	} else {
		// Validate architecture
		imageArch := req.GetImage().GetArch()
		if !generics.ContainsItem(b.supportedArchs, imageArch) {
			err = fmt.Errorf("unsupported architecture: %s", imageArch)
			log.Error(err)
			return err
		}

		// Resolve Docker image name
		dockerImageName, err = utils.EVEDockerImageName(req.Image)
		if err != nil {
			err = fmt.Errorf("invalid image reference: %w", err)
			log.Error(err)
			return err
		}
	}

	recv := func() ([]byte, error) {
		chunk, err := stream.Recv()
		if err != nil {
			return nil, err
		}
		return chunk.GetDataGzipChunk(), nil
	}
	var onLoaded func(n int)
	if claimTicket != "" {
		log = log.WithField("image", dockerImageName)
		if !b.imageClaims.renew(dockerImageName, claimTicket) {
			err = errInvalidImageClaim(dockerImageName)
			log.Error(err)
			return err
		}
		// Released on success and on failure alike, so that a waiting client
		// can take over at once instead of when the lease lapses.
		defer b.imageClaims.release(dockerImageName, claimTicket)
		// A client that takes the claim over aborts this upload, which may be
		// stalled without ever returning.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		b.imageClaims.attach(dockerImageName, claimTicket, cancel)
		b.imageClaims.started(dockerImageName, claimTicket, req.GetArchiveSizeBytes())
		onLoaded = func(n int) { b.imageClaims.loaded(dockerImageName, claimTicket, n) }
		plainRecv := recv
		recv = func() ([]byte, error) {
			data, err := plainRecv()
			if err == nil && !b.imageClaims.renew(dockerImageName, claimTicket) {
				return nil, errInvalidImageClaim(dockerImageName)
			}
			return data, err
		}
	}

	// The claim already serializes the uploads of this image, so the
	// concurrent-upload wait of receiveDockerImage must not apply: it would make
	// a client that took over a stalled holder's claim wait for that holder.
	alreadyExists, err := b.receiveDockerImage(ctx, log, dockerImageName,
		claimTicket != "", recv, onLoaded)
	if err != nil {
		return err
	}
	if claimTicket != "" {
		// The uploaded archive is not trusted to carry the claimed name (or it
		// may have been another client's upload that was waited for).
		haveImage, err := utils.HaveDockerImage(ctx, log, dockerImageName)
		if err == nil && !haveImage {
			err = fmt.Errorf("image %q is not present after the upload "+
				"(does the archive carry that tag?)", dockerImageName)
		}
		if err != nil {
			log.Error(err)
			return err
		}
	}
	if !alreadyExists {
		log.Infof("Loaded EVE docker image: %s", dockerImageName)
	}
	return stream.SendAndClose(&api.PushImageResponse{
		AlreadyExists: alreadyExists,
	})
}

// errInvalidImageClaim is returned for an upload with a claim ticket that was
// released or taken over by another client after its lease lapsed.
func errInvalidImageClaim(image string) error {
	if image == "" {
		return status.Error(codes.FailedPrecondition,
			"the claim ticket is not valid (released or taken over)")
	}
	return status.Errorf(codes.FailedPrecondition,
		"the claim ticket for image %q is no longer valid", image)
}

// ClaimEVEImageUpload tells the caller whether the broker has the EVE container image
// and, if not, whether the caller is the one who should upload it (see the
// Broker service documentation). No client session is needed.
func (b *broker) ClaimEVEImageUpload(
	ctx context.Context, req *api.ClaimEVEImageUploadRequest) (*api.ClaimEVEImageUploadResponse, error) {
	imageArch := req.GetImage().GetArch()
	if !generics.ContainsItem(b.supportedArchs, imageArch) {
		return nil, status.Errorf(codes.InvalidArgument,
			"unsupported architecture: %s", imageArch)
	}
	dockerImageName, err := utils.EVEDockerImageName(req.GetImage())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid image reference: %v", err)
	}
	resp := &api.ClaimEVEImageUploadResponse{LeaseSeconds: uint32(imageClaimStartLease.Seconds())}
	haveImage, err := utils.HaveDockerImage(ctx, logrus.NewEntry(b.globalLog), dockerImageName)
	if err != nil {
		err = fmt.Errorf("failed to check for image %q presence: %w", dockerImageName, err)
		b.globalLog.Error(err)
		return nil, err
	}
	if haveImage {
		// Keep it out of the age-based cleanup until the claimer's tests used it.
		b.imageUsage.touch(dockerImageName)
		resp.State = api.ImageUploadClaimState_IMAGE_UPLOAD_CLAIM_PRESENT
		return resp, nil
	}
	ticket, granted := b.imageClaims.claim(dockerImageName)
	if !granted {
		resp.State = api.ImageUploadClaimState_IMAGE_UPLOAD_CLAIM_HELD
		return resp, nil
	}
	var peerAddress string
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		peerAddress = p.Addr.String()
	}
	b.imageClaims.describe(dockerImageName, ticket, peerAddress, req.GetClientInfo())
	b.globalLog.Infof("Granted the claim of image %q to %s", dockerImageName, peerAddress)
	resp.State = api.ImageUploadClaimState_IMAGE_UPLOAD_CLAIM_GRANTED
	resp.Ticket = ticket
	return resp, nil
}

// ReleaseEVEImageUploadClaim gives up a claim granted by ClaimEVEImageUpload.
func (b *broker) ReleaseEVEImageUploadClaim(
	ctx context.Context, req *api.ReleaseEVEImageUploadClaimRequest) (*api.ReleaseEVEImageUploadClaimResponse, error) {
	if dockerImageName, found := b.imageClaims.imageOf(req.GetTicket()); found {
		b.imageClaims.release(dockerImageName, req.GetTicket())
	}
	return &api.ReleaseEVEImageUploadClaimResponse{}, nil
}

// eveImageUnavailableError reports an EVE container image that the broker
// does not have and could not pull.
type eveImageUnavailableError struct {
	image   string
	pullErr error
}

func (e *eveImageUnavailableError) Error() string {
	return fmt.Sprintf("image %q is not on the broker and could not be pulled: %v", e.image, e.pullErr)
}

func (e *eveImageUnavailableError) Unwrap() error { return e.pullErr }

// ensureEVEImage makes sure that the broker's Docker has an EVE container
// image, pulling it from its registry if it does not: the broker holds the
// registry credentials (its Docker config), which evetest clients may lack.
// Requests for the same image share one pull (see startEVEImagePull). It
// returns an *eveImageUnavailableError if the pull fails, and the context's
// error if ctx ends first.
func (b *broker) ensureEVEImage(ctx context.Context, log *logrus.Entry, dockerImageName string) error {
	haveImage, err := utils.HaveDockerImage(ctx, log, dockerImageName)
	if err != nil {
		return fmt.Errorf("failed to check for image %q presence: %w", dockerImageName, err)
	}
	if haveImage {
		return nil
	}
	log.Infof("Docker image %q not found locally, waiting for the broker to pull it", dockerImageName)
	return waitForEVEImagePull(ctx, log, dockerImageName, b.startEVEImagePull(dockerImageName))
}

// eveImagePull is the broker's pull of an EVE container image that it does
// not have, which every client that needs the image meanwhile waits for.
type eveImagePull struct {
	started  time.Time
	done     chan struct{} // closed when the pull has ended, after err is set
	err      error
	progress atomic.Pointer[eveImagePullProgress] // nil until Docker has reported every layer
}

// eveImagePullProgress is how many bytes of an image pull have been
// downloaded, of how many (see utils.PullProgressFunc).
type eveImagePullProgress struct {
	current, total int64
}

// report tells how far the pull of dockerImageName has got.
func (p *eveImagePull) report(dockerImageName string) string {
	elapsed := time.Since(p.started).Round(time.Second)
	progress := p.progress.Load()
	if progress == nil {
		return fmt.Sprintf("Pull of Docker image %q: no download progress yet after %s",
			dockerImageName, elapsed)
	}
	const mb = 1000 * 1000
	return fmt.Sprintf("Pull of Docker image %q: %.1f%% downloaded (%d of %d MB) after %s",
		dockerImageName, float64(progress.current)/float64(progress.total)*100,
		progress.current/mb, progress.total/mb, elapsed)
}

// startEVEImagePull returns the broker's pull of an EVE container image,
// started now unless one is under way. The pull is bound to no client's
// request (see eveImagePullTimeout) and logs to the broker's own log, since
// the client that started it may be gone before it ends.
func (b *broker) startEVEImagePull(dockerImageName string) *eveImagePull {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if pull, underway := b.eveImagePulls[dockerImageName]; underway {
		return pull
	}
	pull := &eveImagePull{started: time.Now(), done: make(chan struct{})}
	b.eveImagePulls[dockerImageName] = pull
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), eveImagePullTimeout)
		defer cancel()
		log := b.globalLog.WithField("image", dockerImageName)
		log.Info("Pulling the EVE container image for the clients that need it")
		pull.err = utils.PullDockerImage(ctx, log, dockerImageName, func(current, total int64) {
			pull.progress.Store(&eveImagePullProgress{current: current, total: total})
		})
		b.mutex.Lock()
		delete(b.eveImagePulls, dockerImageName)
		b.mutex.Unlock()
		close(pull.done)
	}()
	return pull
}

// waitForEVEImagePull waits for the broker's pull of an EVE container image,
// and tells the client how far it has got every eveImagePullReportInterval.
// It returns an *eveImageUnavailableError if the pull fails, and the
// context's error as a gRPC status if ctx ends first; the pull goes on then.
func waitForEVEImagePull(ctx context.Context, log *logrus.Entry, dockerImageName string,
	pull *eveImagePull) error {
	ticker := time.NewTicker(eveImagePullReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-pull.done:
			if pull.err != nil {
				log.Warnf("Failed to pull Docker image %q: %v", dockerImageName, pull.err)
				return &eveImageUnavailableError{image: dockerImageName, pullErr: pull.err}
			}
			log.Infof("Docker image %q pulled in %s", dockerImageName,
				time.Since(pull.started).Round(time.Second))
			return nil
		case <-ticker.C:
			log.Info(pull.report(dockerImageName))
		case <-ctx.Done():
			log.Warnf("Gave up waiting for the pull of Docker image %q, which goes on: %v",
				dockerImageName, ctx.Err())
			return status.FromContextError(ctx.Err()).Err()
		}
	}
}

// PullEVEContainerImage streams an EVE container image from the broker's
// Docker image store to the client, the reverse of PushEVEContainerImage.
// An image the broker does not have yet (e.g. an upgrade target no device
// was built from) is pulled from its registry first.
func (b *broker) PullEVEContainerImage(
	req *api.PullEVEImageRequest, stream grpc.ServerStreamingServer[api.PullImageChunk]) error {
	ctx := stream.Context()
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.GetClientId()]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.GetClientId())
		b.globalLog.Error(err)
		return err
	}
	log := clientSession.log
	dockerImageName, err := utils.EVEDockerImageName(req.GetImage())
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid image reference: %v", err)
	}
	if err := b.ensureEVEImage(ctx, log, dockerImageName); err != nil {
		var unavailable *eveImageUnavailableError
		if errors.As(err, &unavailable) {
			return status.Error(codes.NotFound, unavailable.Error())
		}
		log.Error(err)
		return err
	}
	b.imageUsage.touch(dockerImageName)

	reader, err := utils.StreamDockerImageGzip(ctx, dockerImageName)
	if err != nil {
		log.Error(err)
		return err
	}
	defer func() {
		if closeErr := reader.Close(); closeErr != nil {
			log.Warnf("failed to close the stream of image %q: %v", dockerImageName, closeErr)
		}
	}()
	log.Infof("Streaming image %q to the client", dockerImageName)
	buf := make([]byte, 1024*1024)
	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			if err := stream.Send(&api.PullImageChunk{DataGzipChunk: buf[:n]}); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			err = fmt.Errorf("failed to read image %q: %w", dockerImageName, readErr)
			log.Error(err)
			return err
		}
	}
}

// PushSDNContainerImage receives and imports a pre-built SDN container image
// into the broker's local Docker image store. The protocol is the same as
// for PushEVEContainerImage.
func (b *broker) PushSDNContainerImage(
	stream grpc.ClientStreamingServer[api.PushSDNImageChunk, api.PushImageResponse]) error {
	ctx := stream.Context()

	firstChunk, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive SDN image metadata: %v", err)
		b.globalLog.Error(err)
		return err
	}
	req := firstChunk.GetRequest()
	if req == nil {
		err = fmt.Errorf("first message must contain image metadata")
		b.globalLog.Error(err)
		return err
	}

	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err = clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return err
	}
	log := clientSession.log

	dockerImageName, err := sdnDockerImageName(req.SdnConfig)
	if err != nil {
		err = fmt.Errorf("invalid SDN config: %w", err)
		log.Error(err)
		return err
	}

	alreadyExists, err := b.receiveDockerImage(ctx, log, dockerImageName, false,
		func() ([]byte, error) {
			chunk, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			return chunk.GetDataGzipChunk(), nil
		}, nil)
	if err != nil {
		return err
	}
	if !alreadyExists {
		log.Infof("Loaded SDN docker image: %s", dockerImageName)
	}
	return stream.SendAndClose(&api.PushImageResponse{
		AlreadyExists: alreadyExists,
	})
}

// receiveDockerImage imports a pushed Docker image into the local image store.
// recv returns the next gzipped chunk of `docker save | gzip` output, or io.EOF
// at the end of the upload. If the image is already present, or is being
// uploaded by another client (in which case this waits for that upload),
// nothing is received and alreadyExists is returned. A caller that serializes
// the uploads of the image by other means (claimed) neither waits for nor
// registers an upload.
func (b *broker) receiveDockerImage(ctx context.Context, log *logrus.Entry,
	dockerImageName string, claimed bool,
	recv func() ([]byte, error), onLoaded func(n int)) (alreadyExists bool, err error) {
	// Check if image already exists locally. This is a Docker-daemon query, so
	// it must not run under b.mutex -- that's the broker-wide lock every RPC
	// handler also takes just to look up a session, and a stalled daemon would
	// otherwise block session lookups for every client on the broker, not just
	// image pushes.
	haveImage, err := utils.HaveDockerImage(ctx, log, dockerImageName)
	if err != nil {
		err = fmt.Errorf("failed to check for image %q presence: %w",
			dockerImageName, err)
		log.Error(err)
		return false, err
	}
	if haveImage {
		b.imageUsage.touch(dockerImageName)
		log.Infof("Image %q already present in Docker image store",
			dockerImageName)
		return true, nil
	}

	if !claimed {
		// Check if it's already being uploaded by another client, and reserve this
		// upload otherwise. Only the map access needs b.mutex.
		// SendAndClose without draining is safe — the client handles the early
		// close by breaking out of its send loop and calling CloseAndRecv.
		b.mutex.Lock()
		if uploadDone, uploading := b.imageUploads[dockerImageName]; uploading {
			b.mutex.Unlock()
			log.Infof("Image %q is already being uploaded by another client, waiting...",
				dockerImageName)
			select {
			case <-uploadDone:
				log.Infof("Concurrent upload of image %q finished", dockerImageName)
			case <-ctx.Done():
				return false, fmt.Errorf("context cancelled while waiting for concurrent "+
					"upload of image %q: %w", dockerImageName, ctx.Err())
			}
			return true, nil
		}

		// Register this upload.
		uploadDone := make(chan struct{})
		b.imageUploads[dockerImageName] = uploadDone
		b.mutex.Unlock()

		defer func() {
			b.mutex.Lock()
			delete(b.imageUploads, dockerImageName)
			b.mutex.Unlock()
			close(uploadDone)
		}()
	}

	// Create streaming pipeline: gRPC → gunzip → docker.ImageLoad
	pr, pw := io.Pipe()

	// Reading the pipe blocks for as long as the client sends nothing, which
	// the context alone does not interrupt (e.g. while the gzip header is
	// awaited); an abort, such as a takeover of the claim, must end the upload.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			pr.CloseWithError(ctx.Err())
		case <-stopWatch:
		}
	}()

	go func() {
		defer pw.Close()

		for {
			data, err := recv()
			if err == io.EOF {
				return
			}
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			if len(data) == 0 {
				pw.CloseWithError(fmt.Errorf("received empty image data chunk"))
				return
			}
			if _, err = pw.Write(data); err != nil {
				return
			}
		}
	}()

	// Load image directly from streamed gzip
	if err := utils.LoadDockerImageFromReader(ctx, log, pr, dockerImageName, onLoaded); err != nil {
		err = fmt.Errorf("failed to load Docker image from stream: %w", err)
		log.Error(err)
		return false, err
	}

	b.imageUsage.touch(dockerImageName)
	return false, nil
}

// PushEVELiveImage receives a locally built EVE live image, uploaded as a tar
// stream (disk.qcow2, config.img, firmware/*), and stages it at
// liveUploadPath for BuildImage's retry to install via unpackLiveTemplate.
//
// Modelled on PushEVEContainerImage: the first message carries metadata, the
// rest are raw tar bytes. The stream is written to a ".part" file and renamed
// into place only once it completes without error, so a client disconnect or
// broker crash mid-upload never leaves a tar that looks complete -- the
// partial is removed on every error return instead.
func (b *broker) PushEVELiveImage(
	stream grpc.ClientStreamingServer[api.PushLiveImageChunk, api.PushLiveImageResponse]) error {
	// Receive first message (metadata)
	firstChunk, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive live image metadata: %v", err)
		b.globalLog.Error(err)
		return err
	}

	req := firstChunk.GetRequest()
	if req == nil {
		err = fmt.Errorf("first message must contain live image metadata")
		b.globalLog.Error(err)
		return err
	}

	// Lookup client session
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err = clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return err
	}
	log := clientSession.log

	sha := req.GetLiveImage().GetSha256()
	if err = validLiveImageSHA256(sha); err != nil {
		log.Error(err)
		return err
	}
	tarPath := liveUploadPath(b.imageDir, sha)

	// The staged tar is keyed only on content hash, so this check is enough on
	// its own to skip a redundant 2.1 GB upload -- no need to also drain the
	// stream first. SendAndClose without draining is safe, as in
	// PushEVEContainerImage: the client handles the early close by breaking out
	// of its send loop and calling CloseAndRecv.
	if _, statErr := os.Stat(tarPath); statErr == nil {
		log.Infof("Live image %q is already staged, skipping upload", sha)
		return stream.SendAndClose(&api.PushLiveImageResponse{AlreadyExists: true})
	}

	if err = os.MkdirAll(filepath.Dir(tarPath), 0o755); err != nil {
		err = fmt.Errorf("failed to create live image upload dir: %w", err)
		log.Error(err)
		return err
	}

	// Unique per upload: two clients streaming the same hash concurrently must
	// not share a part file, or each O_TRUNC would truncate the other's inode
	// and the two streams would interleave into one garbled tar. os.Rename onto
	// tarPath is atomic on Linux, so whichever upload finishes last still wins
	// with correct (for a given hash, identical) content.
	uploadID := make([]byte, 8)
	if _, err = rand.Read(uploadID); err != nil {
		err = fmt.Errorf("failed to generate upload id: %w", err)
		log.Error(err)
		return err
	}
	partPath := fmt.Sprintf("%s.%s.part", tarPath, hex.EncodeToString(uploadID))
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		err = fmt.Errorf("failed to create %q: %w", partPath, err)
		log.Error(err)
		return err
	}
	defer func() { _ = f.Close() }()

	installed := false
	defer func() {
		if !installed {
			if rmErr := os.Remove(partPath); rmErr != nil && !os.IsNotExist(rmErr) {
				log.Warnf("Failed to remove partial live image upload %q: %v",
					partPath, rmErr)
			}
		}
	}()

	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			err = fmt.Errorf("failed to receive live image chunk: %w", err)
			log.Error(err)
			return err
		}
		data := chunk.GetDataChunk()
		if len(data) == 0 {
			// The client's chunking io.Writer can legitimately emit a
			// zero-length Write (e.g. from archive/tar or io.CopyBuffer);
			// tolerate it rather than aborting a multi-gigabyte transfer
			// over a message that carries no bytes.
			continue
		}
		if _, err := f.Write(data); err != nil {
			err = fmt.Errorf("failed to write %q: %w", partPath, err)
			log.Error(err)
			return err
		}
	}

	if err = f.Close(); err != nil {
		err = fmt.Errorf("failed to close %q: %w", partPath, err)
		log.Error(err)
		return err
	}
	if err = os.Rename(partPath, tarPath); err != nil {
		err = fmt.Errorf("failed to install uploaded live image %q: %w", tarPath, err)
		log.Error(err)
		return err
	}
	installed = true

	log.Infof("Received uploaded EVE live image %q at %q", sha, tarPath)
	return stream.SendAndClose(&api.PushLiveImageResponse{
		AlreadyExists: false,
	})
}

// SetupDevices provisions and starts up EVE devices and SDN for the client.
func (b *broker) SetupDevices(
	ctx context.Context, req *api.SetupDevicesRequest) (*api.SetupDevicesResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}
	clientSession.mutex.Lock()
	defer clientSession.mutex.Unlock()
	defer clientSession.beginOperation("SetupDevices")()

	log := clientSession.log
	ctx = logger.WithLogger(ctx, log)

	// Prepare SDN image first.
	if clientSession.sdnDevice != nil {
		err := fmt.Errorf("devices are already set up for this session")
		log.Error(err)
		return nil, err
	}
	sdnProvDevName := sdnProviderDevNameForClient(clientSession.clientID)
	sdnDockerImageName, err := sdnDockerImageName(req.SdnConfig)
	if err != nil {
		err = fmt.Errorf("invalid SDN config: %w", err)
		log.Error(err)
		return nil, err
	}

	// Check if the SDN Docker image exists locally
	haveImage, err := utils.HaveDockerImage(ctx, log, sdnDockerImageName)
	if err != nil {
		err = fmt.Errorf("failed to check for SDN image %q presence: %w",
			sdnDockerImageName, err)
		log.Error(err)
		return nil, err
	}
	if !haveImage {
		log.Infof("Docker image %q not found locally, trying to pull...",
			sdnDockerImageName)
		err = utils.PullDockerImage(ctx, log, sdnDockerImageName, nil)
		if err != nil {
			// Not published (e.g. built from an unmerged change). Nothing has been
			// provisioned yet, so a client able to push the image can upload its
			// local copy and repeat the request; older clients just fail with
			// the pull error.
			err = fmt.Errorf("failed to pull SDN image %q: %w",
				sdnDockerImageName, err)
			log.Error(err)
			st := status.New(codes.FailedPrecondition, err.Error())
			if withDetails, detErr := st.WithDetails(&errdetails.ErrorInfo{
				Reason: constants.MissingSDNImageErrorReason,
				Domain: constants.BrokerErrorDomain,
			}); detErr == nil {
				st = withDetails
			}
			return nil, st.Err()
		}
	}
	b.imageUsage.touch(sdnDockerImageName)

	// Determine and validate the device architecture.
	// All EVE devices in a single setup request must use the same architecture.
	var arch api.ArchType
	for _, eveDevice := range req.Devices {
		deviceArch := eveDevice.GetImage().GetArch()
		if deviceArch == api.ArchType_ARCH_UNKNOWN {
			err = fmt.Errorf("EVE device %q has no architecture specified",
				eveDevice.DeviceName)
			log.Error(err)
			return nil, err
		}
		if !generics.ContainsItem(b.supportedArchs, deviceArch) {
			err = fmt.Errorf("EVE device %q requests unsupported architecture %s",
				eveDevice.DeviceName, deviceArch)
			log.Error(err)
			return nil, err
		}
		if arch == api.ArchType_ARCH_UNKNOWN {
			arch = deviceArch
		} else if arch != deviceArch {
			err = fmt.Errorf("mixed architectures in setup request: "+
				"device %q requests %s, but previous device(s) request %s",
				eveDevice.DeviceName, deviceArch, arch)
			log.Error(err)
			return nil, err
		}
	}

	// Build the SDN Qcow2 image.
	sdnImageDirPath := filepath.Join(b.imageDir, sdnProvDevName)
	sdnDisks, err := buildSdnImage(ctx, log, sdnImageDirPath, sdnDockerImageName, arch)
	if err != nil {
		err = fmt.Errorf("failed to build SDN image: %w", err)
		log.Error(err)
		return nil, err
	}
	sdnDevice := &device{
		deviceName:      constants.SDNDeviceName,
		providerDevName: sdnProvDevName,
		image:           sdnDockerImageName,
		disks:           sdnDisks,
		DeviceSpec: provider.DeviceSpec{
			Disks:       sdnDisks,
			Arch:        arch,
			CPUs:        constants.SDNDeviceCPUCount,
			MemoryBytes: constants.SDNDeviceMemBytes,

			// NetworkInterfaces are set below.
			NetworkInterfaces: nil,
		},
		// Created below after all EVE devices.
		created: false,
	}
	clientSession.sdnDevice = sdnDevice

	// Provision EVE devices
	for _, eveDevice := range req.Devices {
		// Ensure that the EVE device image has been built and is available.
		// The BuildImage step should have created the QCOW2 image for this device.
		deviceName := eveDevice.DeviceName
		dev, exists := clientSession.eveDevices[deviceName]
		if !exists || len(dev.Disks) == 0 {
			err = fmt.Errorf("disk image for EVE device %q not found", deviceName)
			log.Error(err)
			b.teardownDevices(clientSession)
			return nil, err
		}

		// Build EVE device specification for the provider.
		dev.CPUs = uint(eveDevice.GetCpus())
		dev.ThreadsPerCore = uint(eveDevice.GetThreadsPerCore())
		dev.MemoryBytes = eveDevice.GetMemoryBytes()
		dev.WithTPM = eveDevice.GetWithTpm()
		dev.TPMPCRBanks = eveDevice.GetTpmPcrBanks()
		dev.SerialNumber = eveDevice.GetSerialNumber()
		for _, eveIntf := range eveDevice.GetInterfaces() {
			sdnIntfName := fmt.Sprintf("%s-%s", deviceName, eveIntf.GetName())
			var eveIntfMAC, sdnIntfMAC net.HardwareAddr
			if macStr := eveIntf.GetMacAddress(); macStr != "" {
				mac, err := net.ParseMAC(macStr)
				if err != nil {
					err = fmt.Errorf("invalid EVE interface MAC %q: %w",
						macStr, err)
					log.Error(err)
					b.teardownDevices(clientSession)
					return nil, err
				}
				eveIntfMAC = mac
			}
			if macStr := eveIntf.GetSdnMacAddress(); macStr != "" {
				mac, err := net.ParseMAC(macStr)
				if err != nil {
					err = fmt.Errorf("invalid SDN interface MAC %q: %w",
						macStr, err)
					log.Error(err)
					b.teardownDevices(clientSession)
					return nil, err
				}
				sdnIntfMAC = mac
			}
			dev.NetworkInterfaces = append(dev.NetworkInterfaces,
				provider.NetworkInterfaceSpec{
					Name:       eveIntf.GetName(),
					MACAddress: eveIntfMAC,
					SRIOV:      eveIntf.GetSriov() != nil,
					Connection: provider.ConnectionSpec{
						XConnect: &provider.XConnectSpec{
							PeerDeviceName:    sdnProvDevName,
							PeerInterfaceName: sdnIntfName,
						},
					},
				})
			sdnDevice.NetworkInterfaces = append(sdnDevice.NetworkInterfaces,
				provider.NetworkInterfaceSpec{
					Name:       sdnIntfName,
					MACAddress: sdnIntfMAC,
					Connection: provider.ConnectionSpec{
						XConnect: &provider.XConnectSpec{
							PeerDeviceName:    dev.providerDevName,
							PeerInterfaceName: eveIntf.GetName(),
						},
					},
				})
		}

	}

	// Provision all EVE devices in parallel (live or installer).
	if err = b.provisionEVEDevices(ctx, log, clientSession); err != nil {
		log.Error(err)
		b.teardownDevices(clientSession)
		return nil, err
	}

	// Add uplink interface connecting SDN with the host network.
	uplinkMAC, err := b.generateSDNUplinkMAC()
	if err != nil {
		err = fmt.Errorf("failed to prepare SDN device spec: %w", err)
		log.Error(err)
		b.teardownDevices(clientSession)
		return nil, err
	}
	sdnDevice.NetworkInterfaces = append(sdnDevice.NetworkInterfaces,
		provider.NetworkInterfaceSpec{
			Name:       constants.SDNUplinkPortName,
			MACAddress: uplinkMAC,
			Connection: provider.ConnectionSpec{
				Uplink: &provider.UplinkSpec{},
			},
		})

	// Create and power-ON SDN device
	err = b.provider.SetupDevice(ctx, sdnProvDevName, sdnDevice.DeviceSpec)
	if err != nil {
		err = fmt.Errorf("failed to setup SDN device: %w", err)
		log.Error(err)
		b.teardownDevices(clientSession)
		return nil, err
	}
	sdnDevice.created = true
	log.Infof("SDN device provisioned using %s with name %q",
		b.providerName, sdnProvDevName)
	err = b.provider.PowerOnDevice(ctx, sdnProvDevName)
	if err != nil {
		err = fmt.Errorf("failed to power ON SDN device: %v", err)
		log.Error(err)
		return nil, err
	}
	log.Infof("Successfully powered ON SDN device")

	// Poll SDN for uplink IPs until at least one is available or context is done
	var sdnIPs []net.IP
	log.Infof("Waiting for SDN device %q uplink IPs...", sdnProvDevName)
	for {
		select {
		case <-ctx.Done():
			err = fmt.Errorf("context canceled while waiting for SDN IPs")
			log.Error(err)
			return nil, err
		default:
		}

		sdnIPs, err = b.provider.GetDeviceUplinkIPs(ctx, sdnProvDevName)
		if len(sdnIPs) > 0 {
			break
		}
		if err != nil {
			log.Warnf("Failed to get SDN uplink IPs: %v", err)
		}
		time.Sleep(3 * time.Second)
	}
	sdnDevice.uplinkIPs = sdnIPs
	log.Infof("SDN device %q has uplink IPs: %v", sdnProvDevName, sdnIPs)

	// TODO: use ToStrings from pillar utils. The problem is that it takes
	// many deps with it (we should perhaps move zfs somewhere else).
	var sdnStrIPs []string
	for _, ip := range sdnIPs {
		sdnStrIPs = append(sdnStrIPs, ip.String())
	}
	return &api.SetupDevicesResponse{
		SdnUplinkIps: sdnStrIPs,
	}, nil
}

// provisionEVEDevices provisions all EVE devices in the client session in parallel.
// Each device is handled by provisionEVEDevice, which selects the appropriate
// flow (live one-step or installer two-step). Called from SetupDevices while
// clientSession.mutex is held; goroutines only call provider methods (provider has
// its own mutex) so there is no deadlock.
func (b *broker) provisionEVEDevices(ctx context.Context, log *logrus.Entry,
	clientSession *session) error {
	errCh := make(chan error, len(clientSession.eveDevices))
	for _, dev := range clientSession.eveDevices {
		dev := dev
		go func() {
			errCh <- b.provisionEVEDevice(ctx, log, dev)
		}()
	}
	var errs []string
	for range clientSession.eveDevices {
		if err := <-errCh; err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, ", "))
	}
	return nil
}

// provisionEVEDevice provisions a single EVE device. For live (non-installer) devices
// it calls provider.SetupDevice directly. For installer devices it delegates to
// runDeviceInstaller, which runs the full two-step installation flow.
func (b *broker) provisionEVEDevice(ctx context.Context, log *logrus.Entry,
	dev *device) error {
	if dev.installerImage == nil {
		if err := b.provider.SetupDevice(ctx, dev.providerDevName, dev.DeviceSpec); err != nil {
			return fmt.Errorf("failed to setup EVE device %q: %w", dev.deviceName, err)
		}
		dev.created = true
		log.Infof("EVE device %q provisioned using %s with name %q",
			dev.deviceName, b.providerName, dev.providerDevName)
		return nil
	}
	return b.runDeviceInstaller(ctx, log, dev)
}

// runDeviceInstaller performs the EVE installer two-step for a single device:
//  1. Set up the device with the installer image prepended to the disk list.
//  2. Power it on and wait for the installer to stop (installation complete).
//  3. Reconfigure the disk list to remove the installer image.
//
// Reusing the same provider device across both phases preserves TPM state,
// UEFI NVRAM, and all other device-local state without any explicit migration.
func (b *broker) runDeviceInstaller(ctx context.Context, log *logrus.Entry,
	dev *device) error {
	log.Infof("Running EVE installer for device %q", dev.deviceName)

	if err := b.provider.SetupDevice(ctx, dev.providerDevName, dev.DeviceSpec); err != nil {
		return fmt.Errorf("failed to setup device %q for installation: %w",
			dev.deviceName, err)
	}
	// Mark created as soon as the underlying VM exists, not only once the
	// whole installer flow succeeds: if a later step fails (power-on,
	// waiting for the installer to stop, disk reconfiguration), the
	// caller's SetupDevices error path falls back to teardownDevices for
	// the whole session, which only tears down devices with created=true.
	// Setting it late left a real, already-created VM invisible to that
	// fallback -- observed in practice as an orphaned VM after the
	// installer wait below was cut short by the client disconnecting.
	dev.created = true
	if err := b.provider.PowerOnDevice(ctx, dev.providerDevName); err != nil {
		if err2 := teardownDeviceFresh(b.provider, log, dev.providerDevName); err2 != nil {
			log.Warnf("Failed to teardown device %q after power-on failure: %v",
				dev.deviceName, err2)
		}
		return fmt.Errorf("failed to power on installer for device %q: %w",
			dev.deviceName, err)
	}
	log.Infof("EVE installer running for device %q, waiting for completion...",
		dev.deviceName)
	if err := b.waitForDeviceStop(ctx, log, dev, constants.EVEInstallationTimeout); err != nil {
		return err
	}
	log.Infof("EVE installation completed for device %q", dev.deviceName)

	// Reconfigure the device to boot from the persistent disks only (no installer).
	dev.Disks = dev.disks
	dev.installerImage = nil
	err := b.provider.ReconfigureDeviceDisks(ctx, dev.providerDevName, dev.Disks)
	if err != nil {
		if err2 := teardownDeviceFresh(b.provider, log, dev.providerDevName); err2 != nil {
			log.Warnf("Failed to teardown device %q after disk reconfiguration failure: %v",
				dev.deviceName, err2)
		}
		return fmt.Errorf("failed to reconfigure disks for device %q "+
			"after installation: %w", dev.deviceName, err)
	}

	log.Infof("EVE device %q provisioned after installation using %s",
		dev.deviceName, b.providerName)
	return nil
}

// waitForDeviceStop blocks until dev's VM reports DeviceStatusStopped or
// timeout elapses. The EVE installer -- disk- or network-booted, both set
// eve_reboot_after_install in their kernel args -- halts the VM once it has
// finished writing EVE onto the target disk, which is what this observes.
// On timeout (or the status channel closing without ever reporting Stopped),
// it tears the device down so the caller doesn't leak provider resources,
// and returns an error ending with the tail of the device's console, which
// shows whether the firmware, the installer or the install itself stopped it.
func (b *broker) waitForDeviceStop(ctx context.Context, log *logrus.Entry,
	dev *device, timeout time.Duration) error {
	installCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	statusCh := b.provider.WatchDeviceStatus(installCtx, dev.providerDevName)
	for status := range statusCh {
		if status == provider.DeviceStatusStopped {
			return nil
		}
	}
	console, err := b.provider.GetDeviceConsoleOutput(
		logger.WithLogger(context.Background(), log), dev.providerDevName)
	if err != nil {
		console = fmt.Sprintf("(console unavailable: %v)", err)
	}
	const consoleTailBytes = 2048
	if len(console) > consoleTailBytes {
		console = console[len(console)-consoleTailBytes:]
	}
	if err := teardownDeviceFresh(b.provider, log, dev.providerDevName); err != nil {
		log.Warnf("Failed to teardown device %q after installation timeout: %v",
			dev.deviceName, err)
	}
	return fmt.Errorf("EVE installation timed out or failed for device %q; "+
		"console tail:\n%s", dev.deviceName, console)
}

// teardownDeviceFresh tears down a single device on a context detached from
// any request context, carrying only log. This is often called precisely
// because the caller's own ctx already failed or was canceled (e.g. the
// client disconnected), and a context derived from an already-canceled one
// can never succeed -- see the same reasoning on teardownDevices.
func teardownDeviceFresh(p provider.DeviceProvider, log *logrus.Entry, providerDevName string) error {
	ctx, cancel := context.WithTimeout(
		logger.WithLogger(context.Background(), log), constants.BrokerTeardownDevicesTimeout)
	defer cancel()
	return p.TeardownDevice(ctx, providerDevName)
}

// generateSDNUplinkMAC generates a unique MAC address for an SDN uplink port.
// The first 3 bytes are the fixed prefix. The last 3 bytes are randomly generated.
// Uniqueness is tracked via b.usedSDNUplinkMACs (guarded by b.mutex) rather than by
// scanning other sessions' sdnDevice directly: the caller (SetupDevices) holds its
// own session's mutex while calling this, and peeking at another session's sdnDevice
// would require that other session's mutex too -- risking an AB-BA deadlock against
// its own concurrent SetupDevices call. See the lock ordering invariant on
// broker.mutex.
func (b *broker) generateSDNUplinkMAC() (net.HardwareAddr, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	for {
		mac := make(net.HardwareAddr, 6)
		copy(mac, constants.SDNHostPortMACPrefix)
		// Generate 3 random bytes for uniqueness
		if _, err := rand.Read(mac[3:6]); err != nil {
			return nil, fmt.Errorf("failed to generate random MAC: %v", err)
		}
		key := mac.String()
		if _, used := b.usedSDNUplinkMACs[key]; !used {
			b.usedSDNUplinkMACs[key] = struct{}{}
			return mac, nil
		}
	}
}

// releaseSDNUplinkMAC frees the SDN uplink MAC reserved for sdnDevice (if any) so
// it can be reused by a future session. Called from teardownDevices.
func (b *broker) releaseSDNUplinkMAC(sdnDevice *device) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	for _, intf := range sdnDevice.NetworkInterfaces {
		if intf.Name == constants.SDNUplinkPortName {
			delete(b.usedSDNUplinkMACs, intf.MACAddress.String())
			return
		}
	}
}

// TeardownDevices tears down and cleans up resources for the client's devices and SDN.
func (b *broker) TeardownDevices(
	ctx context.Context, req *api.TeardownDevicesRequest) (*api.TeardownDevicesResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}
	clientSession.mutex.Lock()
	defer clientSession.mutex.Unlock()
	defer clientSession.beginOperation("TeardownDevices")()
	b.teardownDevices(clientSession)
	return &api.TeardownDevicesResponse{}, nil
}

// teardownDevices removes all devices (EVE and SDN) associated with a client session.
// It attempts to teardown each device via the provider and deletes the corresponding
// QCOW2/RAW image files from the filesystem. Any errors during teardown or file removal
// are logged but do not prevent the function from continuing.
func (b *broker) teardownDevices(clientSession *session) {
	log := clientSession.log
	log.Infof("Starting teardown of devices from the client session %q",
		clientSession.clientID)

	// Teardown must not depend on the caller's ctx staying alive: this is
	// often called precisely because that ctx already failed or was
	// canceled (e.g. the client disconnected mid-SetupDevices), and a
	// context derived from an already-canceled one can never succeed.
	// Use a fresh, independent context instead. Each device still gets its
	// own constants.BrokerTeardownDevicesTimeout, so a device stuck/hanging
	// during teardown cannot consume the time budget meant for the others.
	ctx := logger.WithLogger(context.Background(), log)
	for deviceName, dev := range clientSession.eveDevices {
		if dev.created {
			devCtx, cancel := context.WithTimeout(ctx, constants.BrokerTeardownDevicesTimeout)
			err := b.provider.TeardownDevice(devCtx, dev.providerDevName)
			cancel()
			if err != nil {
				log.Warnf("Failed to teardown EVE device %q: %v", deviceName, err)
			} else {
				log.Infof("EVE device %q was torn down", deviceName)
			}
		}
		imageDir := filepath.Join(b.imageDir, dev.providerDevName)
		if imageDir != "" {
			err := os.RemoveAll(imageDir)
			if err != nil {
				log.Warnf("Failed to remove image directory for EVE device %q at %q: %v",
					deviceName, imageDir, err)
			} else {
				log.Infof("Removed image directory for EVE device %q at %q",
					deviceName, imageDir)
			}
		}
		if dev.templateKey != "" {
			if err := b.templates.removeRef(dev.templateKey, dev.providerDevName); err != nil {
				log.Warnf("Failed to release template ref for EVE device %q: %v",
					deviceName, err)
			}
		}
	}
	clientSession.eveDevices = nil

	// Teardown SDN device if present
	if clientSession.sdnDevice != nil {
		providerDevName := clientSession.sdnDevice.providerDevName
		if clientSession.sdnDevice.created {
			devCtx, cancel := context.WithTimeout(ctx, constants.BrokerTeardownDevicesTimeout)
			err := b.provider.TeardownDevice(devCtx, providerDevName)
			cancel()
			if err != nil {
				log.Warnf("Failed to teardown SDN device: %v", err)
			} else {
				log.Infof("SDN device was torn down")
			}
		}
		b.releaseSDNUplinkMAC(clientSession.sdnDevice)
		imageDir := filepath.Join(b.imageDir, clientSession.sdnDevice.providerDevName)
		if imageDir != "" {
			err := os.RemoveAll(imageDir)
			if err != nil {
				log.Warnf("Failed to remove image directory for SDN device at %q: %v",
					imageDir, err)
			} else {
				log.Infof("Removed image directory for SDN device at %q",
					imageDir)
			}
		}
	}
	clientSession.sdnDevice = nil
}

// PowerOnDevice powers on a specific EVE device. For a device's first
// power-on under NetworkBootFallback (see provider.DeviceSpec), this also runs
// and waits out the whole network-boot install before returning -- see
// waitForDeviceStop -- since network booting can only begin once the device
// is powered on with the SDN network already configured, unlike an installer
// image (which runs during SetupDevices instead, before the caller's own
// separate PowerOnDevice call boots the freshly-installed device for real).
//
// The network-boot wait can take many minutes, so it deliberately runs
// without holding clientSession.mutex: that mutex is meant to serialize
// access to the session's own maps, not to block every other device's power
// control for as long as one device is network-installing -- multiple
// NetworkBootFallback devices in the same test (e.g. a netbooted cluster) need
// to install in parallel.
func (b *broker) PowerOnDevice(
	ctx context.Context, req *api.DeviceControlRequest) (*api.DeviceControlResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	var netbootInstalled bool
	if exists {
		netbootInstalled = eveDevice.netbootInstalled
	}
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(req.DeviceName)
		log.Error(err)
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	err := b.provider.PowerOnDevice(ctx, eveDevice.providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to power ON EVE device %q: %v",
			eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}

	if eveDevice.NetworkBootFallback && !netbootInstalled {
		log.Infof("EVE network-boot installer running for device %q, "+
			"waiting for completion...", eveDevice.deviceName)
		timeout := constants.NetbootDownloadTimeout + constants.EVEInstallationTimeout
		if err := b.waitForDeviceStop(ctx, log, eveDevice, timeout); err != nil {
			return nil, err
		}
		log.Infof("EVE network-boot installation completed for device %q, "+
			"booting installed image", eveDevice.deviceName)
		if err := b.provider.PowerOnDevice(ctx, eveDevice.providerDevName); err != nil {
			err = fmt.Errorf("failed to power on device %q after network-boot install: %w",
				eveDevice.deviceName, err)
			log.Error(err)
			return nil, err
		}
		clientSession.mutex.Lock()
		eveDevice.netbootInstalled = true
		clientSession.mutex.Unlock()
	}

	log.Infof("Successfully powered ON EVE device %q", eveDevice.deviceName)
	return &api.DeviceControlResponse{}, nil
}

// PowerOffDevice powers off a specific EVE device.
//
// The provider call runs without holding clientSession.mutex: that mutex
// serializes this session's own device operations, not every other device's
// power control for as long as one provider call takes -- see PowerOnDevice's
// doc comment.
func (b *broker) PowerOffDevice(
	ctx context.Context, req *api.DeviceControlRequest) (*api.DeviceControlResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(req.DeviceName)
		log.Error(err)
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	err := b.provider.PowerOffDevice(ctx, eveDevice.providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to power OFF EVE device %q: %v",
			eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}

	log.Infof("Successfully powered OFF EVE device %q", eveDevice.deviceName)
	return &api.DeviceControlResponse{}, nil
}

// EditDeviceDisk edits a powered-off device's boot disk in place: it grows the
// disk, or destroys the filesystem on one of its partitions.
//
// Both edits rewrite the file the device boots from, so a running device would
// see its disk change underneath it and, for the grow, qemu-img would be
// writing an image QEMU still has mapped. The device is therefore required to
// be powered off, and that is checked rather than left to the tools to notice.
func (b *broker) EditDeviceDisk(
	ctx context.Context, req *api.EditDeviceDiskRequest) (*api.EditDeviceDiskResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(req.DeviceName)
		log.Error(err)
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	// Disk 0 is the boot disk; the extra disks follow in the order they were
	// requested.
	diskIndex := int(req.GetDiskIndex())
	if diskIndex >= len(eveDevice.disks) {
		err := fmt.Errorf("EVE device %q has no disk at index %d (it has %d)",
			eveDevice.deviceName, diskIndex, len(eveDevice.disks))
		log.Error(err)
		return nil, err
	}
	disk := eveDevice.disks[diskIndex]
	if disk.Format != provider.DiskImageFormatQcow2 {
		err := fmt.Errorf("disk %d of EVE device %q is not QCOW2; cannot edit it",
			diskIndex, eveDevice.deviceName)
		log.Error(err)
		return nil, err
	}

	status, err := b.provider.GetDeviceStatus(ctx, eveDevice.providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to read status of EVE device %q: %w",
			eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}
	if status != provider.DeviceStatusStopped {
		err = fmt.Errorf(
			"EVE device %q is %s; power it off before editing its disk",
			eveDevice.deviceName, status)
		log.Error(err)
		return nil, err
	}

	switch edit := req.GetEdit().(type) {
	case *api.EditDeviceDiskRequest_Grow:
		err = growDisk(ctx, log, disk.Path, edit.Grow.GetNewSizeBytes())
	case *api.EditDeviceDiskRequest_DestroyPartitionFs:
		err = destroyPartitionFilesystem(ctx, log, disk.Path,
			edit.DestroyPartitionFs.GetPartitionLabel())
	case *api.EditDeviceDiskRequest_CreatePersistPartition:
		err = createPersistPartition(ctx, log, disk.Path)
	case *api.EditDeviceDiskRequest_DeletePartition:
		err = deletePartition(ctx, log, disk.Path,
			edit.DeletePartition.GetPartitionLabel())
	default:
		err = fmt.Errorf("no edit requested for EVE device %q", eveDevice.deviceName)
	}
	if err != nil {
		log.Error(err)
		return nil, err
	}
	return &api.EditDeviceDiskResponse{}, nil
}

// maxScratchImageBytes caps CreateScratchImage: the proxmox provider uploads
// the whole image to the PVE host.
const maxScratchImageBytes = 1 << 30

// lookupEVEDevice resolves the client session and the EVE device that a
// per-device RPC addresses, returning the device and the session's logger.
func (b *broker) lookupEVEDevice(clientID, deviceName string) (*device, *logrus.Entry, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[clientID]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(clientID)
		b.globalLog.Error(err)
		return nil, nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	dev, exists := clientSession.eveDevices[deviceName]
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(deviceName)
		log.Error(err)
		return nil, nil, err
	}
	return dev, log, nil
}

// ExecuteQMP runs one QMP command on the hypervisor running an EVE device.
// The broker only checks the request's shape; what the command does to the
// VM is the test's business. The provider call runs without holding
// clientSession.mutex; see PowerOffDevice's doc comment.
func (b *broker) ExecuteQMP(
	ctx context.Context, req *api.ExecuteQMPRequest) (*api.ExecuteQMPResponse, error) {
	eveDevice, log, err := b.lookupEVEDevice(req.ClientId, req.DeviceName)
	if err != nil {
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	if req.GetExecute() == "" {
		err := fmt.Errorf("no QMP command given for EVE device %q", eveDevice.deviceName)
		log.Error(err)
		return nil, err
	}
	var arguments json.RawMessage
	if argsJSON := req.GetArgumentsJson(); argsJSON != "" {
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(argsJSON), &object); err != nil {
			err = fmt.Errorf("arguments of QMP command %q for EVE device %q are not a "+
				"JSON object: %w", req.GetExecute(), eveDevice.deviceName, err)
			log.Error(err)
			return nil, err
		}
		arguments = json.RawMessage(argsJSON)
	}

	ret, err := b.provider.ExecuteQMP(ctx, eveDevice.providerDevName, req.GetExecute(), arguments)
	if err != nil {
		err = fmt.Errorf("QMP command %q on EVE device %q failed: %w",
			req.GetExecute(), eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}
	log.Debugf("QMP command %q on EVE device %q returned %s",
		req.GetExecute(), eveDevice.deviceName, ret)
	return &api.ExecuteQMPResponse{ReturnJson: string(ret)}, nil
}

// CreateScratchImage creates a blank scratch disk image for an EVE device on
// the hypervisor host. The provider call runs without holding
// clientSession.mutex; see PowerOffDevice's doc comment.
func (b *broker) CreateScratchImage(ctx context.Context,
	req *api.CreateScratchImageRequest) (*api.CreateScratchImageResponse, error) {
	eveDevice, log, err := b.lookupEVEDevice(req.ClientId, req.DeviceName)
	if err != nil {
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	if err := provider.ValidateScratchImageName(req.GetName()); err != nil {
		log.Error(err)
		return nil, err
	}
	if req.GetSizeBytes() == 0 || req.GetSizeBytes() > maxScratchImageBytes {
		err := fmt.Errorf("scratch image %q for EVE device %q: size must be between 1 and %d "+
			"bytes, got %d", req.GetName(), eveDevice.deviceName, maxScratchImageBytes,
			req.GetSizeBytes())
		log.Error(err)
		return nil, err
	}

	hostPath, err := b.provider.CreateScratchImage(ctx, eveDevice.providerDevName,
		req.GetName(), req.GetSizeBytes())
	if err != nil {
		err = fmt.Errorf("failed to create scratch image %q for EVE device %q: %w",
			req.GetName(), eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}
	log.Infof("Created scratch image %q for EVE device %q at %s",
		req.GetName(), eveDevice.deviceName, hostPath)
	return &api.CreateScratchImageResponse{HostPath: hostPath}, nil
}

// DeleteScratchImage removes a scratch disk image of an EVE device. The
// provider call runs without holding clientSession.mutex; see PowerOffDevice's
// doc comment.
func (b *broker) DeleteScratchImage(ctx context.Context,
	req *api.DeleteScratchImageRequest) (*api.DeleteScratchImageResponse, error) {
	eveDevice, log, err := b.lookupEVEDevice(req.ClientId, req.DeviceName)
	if err != nil {
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	if err := provider.ValidateScratchImageName(req.GetName()); err != nil {
		log.Error(err)
		return nil, err
	}
	err = b.provider.DeleteScratchImage(ctx, eveDevice.providerDevName, req.GetName())
	if err != nil {
		err = fmt.Errorf("failed to delete scratch image %q of EVE device %q: %w",
			req.GetName(), eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}
	log.Infof("Deleted scratch image %q of EVE device %q", req.GetName(), eveDevice.deviceName)
	return &api.DeleteScratchImageResponse{}, nil
}

// RebootDevice reboots a specific EVE device. The provider call runs without
// holding clientSession.mutex; see PowerOffDevice's doc comment.
func (b *broker) RebootDevice(
	ctx context.Context, req *api.DeviceControlRequest) (*api.DeviceControlResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(req.DeviceName)
		log.Error(err)
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	err := b.provider.RebootDevice(ctx, eveDevice.providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to reboot EVE device %q: %v",
			eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}

	log.Infof("Successfully rebooted EVE device %q", eveDevice.deviceName)
	return &api.DeviceControlResponse{}, nil
}

// GetDeviceConsoleOutput returns the console output from the device. The
// provider call runs without holding clientSession.mutex; see
// PowerOffDevice's doc comment.
func (b *broker) GetDeviceConsoleOutput(
	ctx context.Context, req *api.DeviceControlRequest) (*api.ConsoleOutputResponse, error) {
	b.mutex.Lock()
	clientSession, exists := b.sessions[req.ClientId]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(req.ClientId)
		b.globalLog.Error(err)
		return nil, err
	}

	clientSession.mutex.Lock()
	log := clientSession.log
	eveDevice, exists := clientSession.eveDevices[req.DeviceName]
	clientSession.mutex.Unlock()
	if !exists {
		err := eveDevNotFoundErr(req.DeviceName)
		log.Error(err)
		return nil, err
	}
	ctx = logger.WithLogger(ctx, log)

	output, err := b.provider.GetDeviceConsoleOutput(ctx, eveDevice.providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to get console output for EVE device %q: %v",
			eveDevice.deviceName, err)
		log.Error(err)
		return nil, err
	}
	// A serial console carries bytes that are not valid UTF-8 -- GRUB draws its
	// menu in CP437 -- and a proto string field cannot hold them, so gRPC fails
	// the whole response rather than the offending run of bytes.
	return &api.ConsoleOutputResponse{
		ConsoleOutput: trimConsoleOutput(
			strings.ToValidUTF8(output, ""), maxConsoleOutputBytes),
	}, nil
}

// maxConsoleOutputBytes keeps a ConsoleOutputResponse within the 4 MiB that a
// gRPC client accepts by default, with room for the message framing.
const maxConsoleOutputBytes = 4<<20 - 1<<10

// trimConsoleOutput drops whole lines from the start of output until it fits
// in maxBytes, and puts a line saying how many were dropped in their place.
func trimConsoleOutput(output string, maxBytes int) string {
	if len(output) <= maxBytes {
		return output
	}
	// Leave room for the line saying how many lines were trimmed.
	cut := len(output) - (maxBytes - 64)
	if nl := strings.IndexByte(output[cut:], '\n'); nl >= 0 {
		cut += nl + 1
	} else {
		for cut < len(output) && !utf8.RuneStart(output[cut]) {
			cut++
		}
	}
	trimmed := strings.Count(output[:cut], "\n")
	if !strings.HasSuffix(output[:cut], "\n") {
		trimmed++
	}
	return fmt.Sprintf(constants.ConsoleTrimmedLinesFormat+"\n", trimmed) + output[cut:]
}

// ConnectConsoleToDevice establishes a bidirectional gRPC tunnel between
// the client and the console of a specific EVE device.
func (b *broker) ConnectConsoleToDevice(
	stream grpc.BidiStreamingServer[
		api.ConnectConsoleRequest, api.ConnectConsoleResponse]) error {

	// Receive the first message to identify the client and the target device.
	firstMsg, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive initial connection request: %w", err)
		b.globalLog.Error(err)
		return err
	}
	connectReq := firstMsg.GetConnect()
	if connectReq == nil {
		err = fmt.Errorf("expected initial 'connect' request")
		b.globalLog.Error(err)
		return err
	}

	clientID := connectReq.GetClientId()
	devName := connectReq.GetDeviceName()

	b.mutex.Lock()
	clientSession, clientExists := b.sessions[clientID]
	b.mutex.Unlock()
	if !clientExists {
		err := clientNotFoundErr(clientID)
		b.globalLog.Error(err)
		return err
	}
	log := clientSession.log
	ctx := logger.WithLogger(stream.Context(), log)

	clientSession.mutex.Lock()
	eveDev, devExists := clientSession.eveDevices[devName]
	var providerDevName string
	if devExists {
		providerDevName = eveDev.providerDevName
	}
	clientSession.mutex.Unlock()
	if !devExists {
		err = eveDevNotFoundErr(devName)
		log.Error(err)
		return err
	}

	// Attach to provider’s console stream.
	consoleStream, echoed, telnet, err := b.provider.AttachToDeviceConsole(
		ctx, providerDevName)
	if err != nil {
		err = fmt.Errorf("failed to attach to console of device %q: %w", devName, err)
		log.Error(err)
		return err
	}
	defer consoleStream.Close()

	// Send console properties to the client.
	if err := stream.Send(&api.ConnectConsoleResponse{
		Payload: &api.ConnectConsoleResponse_ConnectReply{
			ConnectReply: &api.ConsoleProperties{
				Echoed: echoed,
				Telnet: telnet,
			},
		},
	}); err != nil {
		err = fmt.Errorf("failed to send console properties for %q: %v", devName, err)
		log.Error(err)
		return err
	}

	log.Infof("Console attached for EVE device %q (clientID=%s, echoed=%t, telnet=%t)",
		devName, clientID, echoed, telnet)

	// Run proxy between the EVE console and the gRPC client.
	grpcPipe := utils.GrpcServerPipe[api.ConnectConsoleRequest, api.ConnectConsoleResponse]{
		MakeResponse: func(data []byte) *api.ConnectConsoleResponse {
			return &api.ConnectConsoleResponse{
				Payload: &api.ConnectConsoleResponse_Data{
					Data: data,
				},
			}
		},
		Stream: stream,
	}
	consolePipe := utils.ReadWriterPipe{
		PipeName: "EVE console",
		RW:       consoleStream,
		Buf:      make([]byte, os.Getpagesize()),
	}
	utils.RunPipeProxy(ctx, log, "EVE console", consolePipe, grpcPipe)
	return nil
}

// sdnTunnelClientStream and sdnTunnelServerStream shorten the long generic
// instantiations used throughout the SDN tunnel connect/retry logic below.
type (
	sdnTunnelClientStream = grpc.BidiStreamingClient[
		api.ConnectTunnelToSDNRequest, api.ConnectTunnelToSDNResponse]
	sdnTunnelServerStream = grpc.BidiStreamingServer[
		api.ConnectTunnelToSDNRequest, api.ConnectTunnelToSDNResponse]
)

// connectSDNTunnel dials the SDN's gRPC endpoint at sdnAddr, opens the
// ConnectTunnel stream, forwards the client's initial connect request, and
// waits for the tunnel properties response. On any failure it cleans up and
// returns an error, so the caller can just retry the whole thing on the next
// attempt.
func (b *broker) connectSDNTunnel(
	ctx context.Context, sdnAddr string, initMsg *api.ConnectTunnelToSDNRequest) (
	conn *grpc.ClientConn,
	sdnStream sdnTunnelClientStream,
	resp *api.ConnectTunnelToSDNResponse,
	err error,
) {
	// Note: no I/O is performed by grpc.NewClient, connection to SDN
	// is established with the first RPC call, which is ConnectTunnel() below.
	conn, err = grpc.NewClient(sdnAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		err = fmt.Errorf("failed to create SDN client: %w", err)
		return nil, nil, nil, err
	}
	sdnClient := api.NewSDNClient(conn)

	sdnStream, err = sdnClient.ConnectTunnel(ctx)
	if err != nil {
		_ = conn.Close()
		err = fmt.Errorf("failed to establish tunnel to SDN: %w", err)
		return nil, nil, nil, err
	}

	if err = sdnStream.Send(initMsg); err != nil {
		_ = conn.Close()
		err = fmt.Errorf("failed to send connect request: %w", err)
		return nil, nil, nil, err
	}

	resp, err = sdnStream.Recv()
	if err != nil {
		_ = conn.Close()
		err = fmt.Errorf("failed to receive tunnel properties: %w", err)
		return nil, nil, nil, err
	}

	return conn, sdnStream, resp, nil
}

// ConnectTunnelToSDN establishes a bidirectional gRPC tunnel for carrying
// raw IP packets between the client and the SDN.
// The tunnel allows full-duplex communication over a point-to-point link.
func (b *broker) ConnectTunnelToSDN(stream sdnTunnelServerStream) error {
	// Receive the first message from the client to extract the client ID.
	initMsg, err := stream.Recv()
	if err != nil {
		err = fmt.Errorf("failed to receive initial tunnel request: %w", err)
		b.globalLog.Error(err)
		return err
	}
	connectReq := initMsg.GetConnect()
	if connectReq == nil {
		err = fmt.Errorf("expected initial 'connect' request")
		b.globalLog.Error(err)
		return err
	}
	clientID := connectReq.GetClientId()

	b.mutex.Lock()
	clientSession, exists := b.sessions[clientID]
	b.mutex.Unlock()
	if !exists {
		err := clientNotFoundErr(clientID)
		b.globalLog.Error(err)
		return err
	}
	log := clientSession.log
	ctx := logger.WithLogger(stream.Context(), log)

	clientSession.mutex.Lock()
	var sdnIPs []net.IP
	if clientSession.sdnDevice != nil {
		sdnIPs = clientSession.sdnDevice.uplinkIPs
	}
	sdnDeviceSetUp := clientSession.sdnDevice != nil
	clientSession.mutex.Unlock()
	if !sdnDeviceSetUp {
		err := fmt.Errorf("SDN device is not set up for this session")
		log.Error(err)
		return err
	}
	if len(sdnIPs) == 0 {
		err := fmt.Errorf("SDN management IP is not available")
		log.Error(err)
		return err
	}

	// Connect to SDN gRPC endpoint and complete its initial handshake; try every
	// uplink IP, retrying until one succeeds or sdnConnectTimeout elapses -- the
	// SDN VM takes real wall-clock time to finish booting and its mgmt agent to
	// become ready, so early attempts can fail at any step, not just the dial.
	connectCtx, cancel := context.WithTimeout(ctx, sdnConnectTimeout)
	defer cancel()
	var (
		lastErr   error
		conn      *grpc.ClientConn
		sdnStream sdnTunnelClientStream
		resp      *api.ConnectTunnelToSDNResponse
	)
connectLoop:
	for {
		for _, sdnIP := range sdnIPs {
			select {
			case <-connectCtx.Done():
				break connectLoop
			default:
			}

			sdnAddr := net.JoinHostPort(sdnIP.String(), strconv.Itoa(int(b.sdnGrpcPort)))
			conn, sdnStream, resp, lastErr = b.connectSDNTunnel(ctx, sdnAddr, initMsg)
			if lastErr != nil {
				log.Warnf("Failed to connect to SDN gRPC at %s (will retry): %v",
					sdnAddr, lastErr)
				continue
			}

			log.Infof("Connected to SDN gRPC at %s", sdnAddr)
			break connectLoop
		}

		select {
		case <-connectCtx.Done():
			break connectLoop
		case <-time.After(sdnConnectRetryInterval):
		}
	}
	if conn == nil || sdnStream == nil {
		err = fmt.Errorf(
			"unable to connect to SDN gRPC service on any of the uplink IPs (%v): %w",
			sdnIPs, lastErr)
		log.Error(err)
		return err
	}
	defer conn.Close()
	defer sdnStream.CloseSend()

	// Forward the tunnel properties received from the SDN back to the client.
	if err := stream.Send(resp); err != nil {
		err = fmt.Errorf("failed to send SDN tunnel properties: %v", err)
		log.Error(err)
		return err
	}

	// Run proxy between the two gRPC streams.
	grpcPipe1 := utils.GrpcServerPipe[api.ConnectTunnelToSDNRequest, api.ConnectTunnelToSDNResponse]{
		MakeResponse: func(data []byte) *api.ConnectTunnelToSDNResponse {
			return &api.ConnectTunnelToSDNResponse{
				Payload: &api.ConnectTunnelToSDNResponse_Data{
					Data: data,
				},
			}
		},
		Stream: stream,
	}
	grpcPipe2 := utils.GrpcClientPipe[api.ConnectTunnelToSDNRequest, api.ConnectTunnelToSDNResponse]{
		MakeRequest: func(data []byte) *api.ConnectTunnelToSDNRequest {
			return &api.ConnectTunnelToSDNRequest{
				Payload: &api.ConnectTunnelToSDNRequest_Data{
					Data: data,
				},
			}
		},
		Stream: sdnStream,
	}

	log.Infof("SDN Tunnel established: tunnel-properties=%v, clientID=%s",
		resp.GetConnectReply(), clientID)
	utils.RunPipeProxy(ctx, log, "SDN tunnel", grpcPipe1, grpcPipe2)
	return nil
}

// sdnDockerImageName returns the SDN Docker image name corresponding
// to the given SDNConfig.
func sdnDockerImageName(sdnConf *api.SDNConfig) (string, error) {
	if sdnConf == nil {
		return "", fmt.Errorf("SDN config is nil")
	}
	if sdnConf.ImageRepo == "" {
		return "", fmt.Errorf("SDN image repo is not defined")
	}
	if sdnConf.ImageVersion == "" {
		return "", fmt.Errorf("SDN image version is not defined")
	}

	return fmt.Sprintf("%s:%s", sdnConf.ImageRepo, sdnConf.ImageVersion), nil
}
