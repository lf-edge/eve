// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	evecerts "github.com/lf-edge/eve-api/go/certs"
	eveconfig "github.com/lf-edge/eve-api/go/config"
	eveflowlog "github.com/lf-edge/eve-api/go/flowlog"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	evelogs "github.com/lf-edge/eve-api/go/logs"
	evemetrics "github.com/lf-edge/eve-api/go/metrics"
	"github.com/lf-edge/eve/evetest/logger"
	"github.com/lf-edge/eve/evetest/utils"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// AdamStateType represents a lifecycle state of the Adam controller.
type AdamStateType int

const (
	// AdamStateStarting indicates that Adam startup has begun
	// (process not yet running).
	AdamStateStarting AdamStateType = iota
	// AdamStateRunning indicates that the Adam process has been
	// successfully started and is running.
	AdamStateRunning
	// AdamStateStopping indicates that a graceful shutdown
	// has been initiated.
	AdamStateStopping
	// AdamStateStopped indicates that Adam exited cleanly
	// after a requested shutdown.
	AdamStateStopped
	// AdamStateCrashed indicates that Adam exited unexpectedly
	// or failed during startup.
	AdamStateCrashed
)

const (
	streamHeader = "X-Stream"
	streamValue  = "true"
)

// adamLoopbackIP is the address Adam listens on when a fault proxy takes over
// the device-facing addresses. Only the proxy and the harness then reach Adam,
// both from inside the harness' network namespace, which keeps Adam off the
// device network: a device cannot sidestep an injected fault by reaching the
// controller directly.
const adamLoopbackIP = "127.0.0.1"

// AdamClient manages the lifecycle of an Adam controller instance.
// It is responsible for generating TLS assets, starting the Adam process,
// monitoring it for unexpected exits, and shutting it down cleanly.
type AdamClient struct {
	log        *logrus.Entry
	runDir     string
	hostname   string
	listenIPs  []net.IP
	listenPort uint16
	withFaults bool
	faultProxy *FaultProxy

	// Certificates and their corresponding private keys that are never rotated:
	// the CA is set at construction, the TLS pair once in generateCerts.
	caCert  *x509.Certificate
	caKey   *rsa.PrivateKey
	tlsCert *x509.Certificate
	tlsKey  *ecdsa.PrivateKey

	// certsM guards the fields below: the signing and ECDH keypairs are
	// rotatable at runtime (see RotateSigningKeyPair, RotateECDHKeyPair) while
	// tests and per-device setup goroutines read them concurrently.
	certsM      sync.RWMutex
	certDir     string // directory holding the certificate files Adam reads
	certSerial  int64  // serial number for the next generated certificate
	signingCert *x509.Certificate
	signingKey  *ecdsa.PrivateKey
	ecdhCert    *x509.Certificate
	ecdhKey     *ecdsa.PrivateKey

	adamPid int
	adamCmd *exec.Cmd
	exitCh  chan struct{}
	exitErr error

	// statusCh is an optional channel used to publish lifecycle events.
	// Sends are non-blocking; events may be dropped if the channel is full.
	statusCh chan<- AdamState

	// Mutex protecting the maps below.
	// Note that we never run methods targeting the same device in parallel.
	// But we can run parallel methods for the same onboarding certificate,
	// just different serials.
	mutex sync.Mutex

	// knownDevices tracks devices registered or onboarded via this client
	knownDevices map[uuid.UUID]struct{}

	// onboardSerials maps onboarding cert fingerprint → set of serials
	onboardSerials map[string]map[string]struct{}

	// infoFeeds holds the shared info message feed of every device that has
	// at least one info subscription.
	infoFeedsM sync.Mutex
	infoFeeds  map[uuid.UUID]*infoFeed
}

// AdamState is a lifecycle notification emitted by AdamClient.
type AdamState struct {
	// Type is the lifecycle state.
	Type AdamStateType
	// Err is set if the state transition was caused by an error.
	// It is only meaningful for AdamStateCrashed.
	Err error
}

// deviceCertPayload is used for sending and also receiving device certificate,
// onboard certificate and serial to/from Adam in JSON.
type deviceCertPayload struct {
	Cert    []byte `json:"cert"`    // PEM-encoded certificate
	Onboard []byte `json:"onboard"` // PEM-encoded onboarding certificate
	Serial  string `json:"serial"`  // Device serial number
}

// onboardCertPayload is used for sending an onboard cert and serials to Adam in JSON.
type onboardCertPayload struct {
	Cert   []byte `json:"cert"`   // PEM-encoded onboarding certificate
	Serial string `json:"serial"` // Device serial number
}

// ReqEvent represents a single HTTP request issued by an EVE device
// towards the Adam controller. It is used for request logging/auditing
// and captures timing, identity, network origin, and request metadata.
type ReqEvent struct {
	Timestamp time.Time `json:"timestamp"`
	UUID      uuid.UUID `json:"uuid,omitempty"`
	ClientIP  string    `json:"client-ip"`
	Forwarded string    `json:"forwarded,omitempty"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
}

// certs encapsulated device certs received from Adam.
type certs struct {
	Certs []*evecerts.ZCert `json:"certs,omitempty"`
}

// InfoMsgIterator iterates over device informational messages (ZInfoMsg).
// Iterate is called for each message that passes the match filter.
// Returning stop=true signals that no further messages are needed and
// iteration should stop cleanly. Returning a non-nil error aborts iteration
// and propagates the error to the caller.
type InfoMsgIterator interface {
	Iterate(msg *eveinfo.ZInfoMsg) (stop bool, err error)
}

// MetricMsgIterator iterates over device metric messages (ZMetricMsg).
// Iterate is called for each message that passes the match filter.
// Returning stop=true signals that no further messages are needed and
// iteration should stop cleanly. Returning a non-nil error aborts iteration
// and propagates the error to the caller.
type MetricMsgIterator interface {
	Iterate(msg *evemetrics.ZMetricMsg) (stop bool, err error)
}

// FlowMsgIterator iterates over device flow log messages (FlowMessage), each
// of which carries both flow records and DNS request records for one
// application VIF. Iterate is called for each message that passes the match
// filter. Returning stop=true signals that no further messages are needed
// and iteration should stop cleanly. Returning a non-nil error aborts
// iteration and propagates the error to the caller.
type FlowMsgIterator interface {
	Iterate(msg *eveflowlog.FlowMessage) (stop bool, err error)
}

// NewAdamClient creates a new AdamClient.
// The caller is responsible for providing a CA certificate and key used
// to sign all Adam server certificates.
// If statusCh is non-nil, Adam lifecycle events are published to it
// using non-blocking sends.
func NewAdamClient(log *logrus.Entry,
	runDir string, hostname string, listenIPs []net.IP, listenPort uint16,
	caCert *x509.Certificate, caKey *rsa.PrivateKey,
	statusCh chan<- AdamState,
) *AdamClient {
	return &AdamClient{
		log:            log,
		runDir:         runDir,
		hostname:       hostname,
		listenIPs:      listenIPs,
		listenPort:     listenPort,
		caCert:         caCert,
		caKey:          caKey,
		statusCh:       statusCh,
		knownDevices:   make(map[uuid.UUID]struct{}),
		onboardSerials: make(map[string]map[string]struct{}),
		infoFeeds:      make(map[uuid.UUID]*infoFeed),
	}
}

// EnableFaultInjection puts a fault injecting proxy on the addresses the devices
// connect to and moves Adam itself to loopback behind it, so that a test can make
// the controller fail in a chosen way (see FaultRule). The harness goes on
// reaching Adam directly, so reading what the controller knows is never affected
// by an injected fault.
// Must be called before Start.
func (ac *AdamClient) EnableFaultInjection() {
	ac.withFaults = true
}

// adamListenIPs returns the addresses Adam itself binds: the device-facing ones,
// or loopback when the fault proxy has taken those over.
func (ac *AdamClient) adamListenIPs() []string {
	if ac.withFaults {
		return []string{adamLoopbackIP}
	}
	ips := make([]string, 0, len(ac.listenIPs))
	for _, listenIP := range ac.listenIPs {
		ips = append(ips, listenIP.String())
	}
	return ips
}

// adamHostIP returns the address the harness reaches Adam at.
func (ac *AdamClient) adamHostIP() string {
	if ac.withFaults {
		return adamLoopbackIP
	}
	return ac.listenIPs[0].String()
}

// FaultProxy returns the proxy the devices reach Adam through, which a test uses
// to make the controller fail in a chosen way (see FaultRule). It is nil unless
// EnableFaultInjection was called before Start.
func (ac *AdamClient) FaultProxy() *FaultProxy {
	return ac.faultProxy
}

// Start generates TLS certificates and launches the Adam controller.
// If Adam exits unexpectedly, the error is reported via the internal wait channel.
func (ac *AdamClient) Start() error {
	ac.publish(AdamStateStarting, nil)

	certDir, err := ac.generateCerts()
	if err != nil {
		err = fmt.Errorf("failed to generate certificates for Adam: %w", err)
		ac.publish(AdamStateCrashed, err)
		return err
	}

	dbDir := filepath.Join(ac.runDir, "adam-db")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		err = fmt.Errorf("failed to create Adam DB directory: %w", err)
		ac.publish(AdamStateCrashed, err)
		return err
	}

	cfgDir := filepath.Join(ac.runDir, "adam-cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		err = fmt.Errorf("failed to create Adam config directory: %w", err)
		ac.publish(AdamStateCrashed, err)
		return err
	}

	var args []string
	args = append(args,
		"server",
		"--port", strconv.Itoa(int(ac.listenPort)))
	for _, adamIP := range ac.adamListenIPs() {
		args = append(args, "--ip", adamIP)
	}
	args = append(args,
		"--db-url", dbDir,
		"--conf-dir", cfgDir,
		"--server-cert", filepath.Join(certDir, "tls.pem"),
		"--server-key", filepath.Join(certDir, "tls-key.pem"),
		"--signing-cert", filepath.Join(certDir, "signing.pem"),
		"--signing-key", filepath.Join(certDir, "signing-key.pem"),
		"--encrypt-cert", filepath.Join(certDir, "ecdh.pem"),
		"--encrypt-key", filepath.Join(certDir, "ecdh-key.pem"))
	cmd := exec.Command("adam", args...)

	// Redirect Adam stdout+stderr to file.
	outputPath := filepath.Join(ac.runDir, "adam-stdout")
	outputFile, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		err = fmt.Errorf("failed to open Adam output file %q: %w", outputPath, err)
		ac.publish(AdamStateCrashed, err)
		return err
	}
	cmd.Stdout = outputFile
	cmd.Stderr = outputFile

	// Start the adam process.
	if err = cmd.Start(); err != nil {
		err = fmt.Errorf("failed to start Adam process: %w", err)
		ac.publish(AdamStateCrashed, err)
		return fmt.Errorf("start adam: %w", err)
	}
	ac.adamCmd = cmd
	ac.adamPid = cmd.Process.Pid
	ac.log.Infof("Adam process started and listening on IPs:%v, port:%d",
		ac.adamListenIPs(), ac.listenPort)
	ac.publish(AdamStateRunning, nil)

	// Signal when qemu process exits.
	ac.exitCh = make(chan struct{})
	go func() {
		err := cmd.Wait()
		_ = outputFile.Close()
		ac.exitErr = err
		close(ac.exitCh)
		if err != nil {
			ac.log.Errorf("Adam process crashed: %v", err)
			ac.publish(AdamStateCrashed, err)
		} else {
			ac.log.Info("Adam stopped")
			ac.publish(AdamStateStopped, nil)
		}
	}()

	if ac.withFaults {
		caPool := x509.NewCertPool()
		caPool.AddCert(ac.caCert)
		ac.faultProxy = NewFaultProxy(
			ac.log.WithField("component", "fault-proxy"),
			ac.listenIPs, ac.listenPort,
			filepath.Join(certDir, "tls.pem"),
			filepath.Join(certDir, "tls-key.pem"),
			net.JoinHostPort(adamLoopbackIP, strconv.Itoa(int(ac.listenPort))),
			ac.hostname, caPool)
		if err := ac.faultProxy.Start(); err != nil {
			// Nothing can reach Adam on loopback without the proxy in front of
			// it, so do not leave it running and holding its database directory.
			_ = ac.Stop()
			ac.publish(AdamStateCrashed, err)
			return err
		}
	}
	return nil
}

// Stop terminates the Adam controller process and waits for it to exit.
func (ac *AdamClient) Stop() error {
	if ac.adamCmd == nil || ac.adamCmd.Process == nil {
		return nil
	}

	ac.publish(AdamStateStopping, nil)
	ac.log.Info("Stopping Adam")

	if ac.faultProxy != nil {
		ac.faultProxy.Stop()
	}

	if err := ac.adamCmd.Process.Signal(syscall.SIGTERM); err != nil {
		err = fmt.Errorf("failed to send SIGTERM to Adam: %v", err)
		ac.publish(AdamStateCrashed, err)
		return err
	}

	select {
	case <-time.After(10 * time.Second):
		ac.log.Warn("Adam did not exit, killing")
		_ = ac.adamCmd.Process.Kill()
	case <-ac.exitCh:
	}
	ac.adamCmd = nil
	ac.adamPid = 0
	return nil
}

func (ac *AdamClient) httpClient() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(ac.caCert)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs: pool,
			// Behind the fault proxy Adam is reached over loopback, an address
			// its certificate does not name, so verify against the name it is
			// issued for instead of the one dialed.
			ServerName: ac.hostname,
		},
	}
	return &http.Client{Transport: tr}
}

func (ac *AdamClient) adminURL(pathSuffix string) string {
	return fmt.Sprintf("https://%s:%d/admin/%s",
		ac.adamHostIP(), ac.listenPort, pathSuffix)
}

func (ac *AdamClient) checkAdamRunning() error {
	select {
	case <-ac.exitCh:
		if ac.exitErr != nil {
			return fmt.Errorf("adam crashed: %v", ac.exitErr)
		}
		return errors.New("adam was stopped")
	default:
	}
	return nil
}

// openStream issues the streaming GET to the given Adam URL and returns once
// the server has accepted the connection (HTTP 200). The caller owns the
// returned response and must close its body.
func (ac *AdamClient) openStream(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create GET %s request: %w", url, err)
	}
	req.Header.Set(streamHeader, streamValue)

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s failed: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("unexpected HTTP status %s from %s", resp.Status, url)
	}
	return resp, nil
}

// KeyPair is a controller certificate together with its private key.
type KeyPair struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// GetSigningCertAndKey returns certificate+key used by the controller to sign payload
// send to a device wrapped inside AuthContainer.
func (ac *AdamClient) GetSigningCertAndKey() (*x509.Certificate, *ecdsa.PrivateKey) {
	ac.certsM.RLock()
	defer ac.certsM.RUnlock()
	return ac.signingCert, ac.signingKey
}

// GetECDHCertAndKey returns certificate+key used by the controller for object-level
// encryption (e.g., for WiFi password).
func (ac *AdamClient) GetECDHCertAndKey() (*x509.Certificate, *ecdsa.PrivateKey) {
	ac.certsM.RLock()
	defer ac.certsM.RUnlock()
	return ac.ecdhCert, ac.ecdhKey
}

// RotateSigningKeyPair generates a fresh keypair for the controller signing
// certificate, installs it into Adam's certificate directory and makes it the
// pair returned by GetSigningCertAndKey. It returns the new pair and the pair it
// replaced.
//
// Adam must not be restarted for this to take effect -- it re-reads signing.pem
// and signing-key.pem from disk on every API request. A restart would in fact
// undo the rotation, because Start unconditionally regenerates all keypairs.
func (ac *AdamClient) RotateSigningKeyPair() (newPair, oldPair KeyPair, err error) {
	ac.certsM.Lock()
	defer ac.certsM.Unlock()

	oldPair = KeyPair{Cert: ac.signingCert, Key: ac.signingKey}
	newPair, err = ac.rotateKeyPair("signing", "signing.pem", "signing-key.pem")
	if err != nil {
		return KeyPair{}, oldPair, err
	}
	ac.signingCert, ac.signingKey = newPair.Cert, newPair.Key
	return newPair, oldPair, nil
}

// RotateECDHKeyPair generates a fresh keypair for the controller ECDH
// (object-level encryption) certificate, installs it into Adam's certificate
// directory and makes it the pair returned by GetECDHCertAndKey. It returns the
// new pair and the pair it replaced; the old private key is needed to decrypt
// cipher blocks that are being migrated onto the new certificate.
//
// As with RotateSigningKeyPair, Adam picks the change up without a restart.
func (ac *AdamClient) RotateECDHKeyPair() (newPair, oldPair KeyPair, err error) {
	ac.certsM.Lock()
	defer ac.certsM.Unlock()

	oldPair = KeyPair{Cert: ac.ecdhCert, Key: ac.ecdhKey}
	newPair, err = ac.rotateKeyPair("ECDH", "ecdh.pem", "ecdh-key.pem")
	if err != nil {
		return KeyPair{}, oldPair, err
	}
	ac.ecdhCert, ac.ecdhKey = newPair.Cert, newPair.Key
	return newPair, oldPair, nil
}

// rotateKeyPair generates an ECDSA keypair signed by the harness CA and installs
// it into Adam's certificate directory under the given file names. The file names
// are evetest's own, not Adam's defaults (which are encrypt.pem/encrypt-key.pem
// for the ECDH pair); Start passes them explicitly via --encrypt-cert et al.
//
// The two files cannot be replaced as one, so a failure after the first write
// would leave Adam holding a mismatched pair, answering 500 to every request
// needing a signed response. That would break not only the test that asked for
// the rotation but every later test sharing the harness, so the previous
// contents are restored before the error is returned.
//
// The caller must hold certsM for writing.
func (ac *AdamClient) rotateKeyPair(
	desc, certFilename, keyFilename string) (KeyPair, error) {
	if ac.certDir == "" {
		return KeyPair{}, errors.New(
			"the Adam certificate directory is not known yet")
	}
	certPath := filepath.Join(ac.certDir, certFilename)
	keyPath := filepath.Join(ac.certDir, keyFilename)
	prevCert, prevCertErr := os.ReadFile(certPath)
	prevKey, prevKeyErr := os.ReadFile(keyPath)
	restorePrevious := func() {
		if prevCertErr != nil || prevKeyErr != nil {
			ac.log.Errorf("Cannot restore the previous Adam %s pair, it was not "+
				"readable (cert: %v, key: %v)", desc, prevCertErr, prevKeyErr)
			return
		}
		if err := utils.WriteFileAtomic(keyPath, prevKey, 0o600); err != nil {
			ac.log.Errorf("Failed to restore the previous Adam %s key: %v", desc, err)
			return
		}
		if err := utils.WriteFileAtomic(certPath, prevCert, 0o644); err != nil {
			ac.log.Errorf("Failed to restore the previous Adam %s certificate: %v",
				desc, err)
			return
		}
		ac.log.Warnf("Restored the previous Adam %s certificate and key", desc)
	}

	serial := big.NewInt(ac.certSerial)
	ac.certSerial++
	cert, key, err := utils.GenServerCertElliptic(ac.caCert, ac.caKey, serial,
		ac.listenIPs, []string{ac.hostname}, ac.hostname)
	if err != nil {
		return KeyPair{}, fmt.Errorf(
			"failed to generate Adam %s certificate: %w", desc, err)
	}
	if err := utils.OutputCertAndKeyAtomic(cert, key, certPath, keyPath); err != nil {
		restorePrevious()
		return KeyPair{}, fmt.Errorf(
			"failed to install Adam %s certificate: %w", desc, err)
	}
	ac.log.Infof("Installed a new Adam %s certificate (serial %s)", desc, serial)
	return KeyPair{Cert: cert, Key: key}, nil
}

// RegisterDevice directly registers a device certificate with Adam,
// allowing the device to skip onboarding and immediately authenticate.
func (ac *AdamClient) RegisterDevice(
	ctx context.Context, devCert *x509.Certificate) (uuid.UUID, error) {
	if err := ac.checkAdamRunning(); err != nil {
		return uuid.Nil, err
	}
	if devCert == nil {
		return uuid.Nil, errors.New("device certificate is nil")
	}

	cn := "<unknown>"
	if devCert.Subject.CommonName != "" {
		cn = devCert.Subject.CommonName
	}

	body, err := json.Marshal(deviceCertPayload{Cert: utils.CertToPEM(devCert)})
	if err != nil {
		err = fmt.Errorf(
			"failed to marshal device certificate (cert CN=%q) into JSON: %w", cn, err)
		return uuid.Nil, err
	}

	url := ac.adminURL("device")
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		err = fmt.Errorf("failed to create POST %s (cert CN=%q) request: %w",
			url, cn, err)
		return uuid.Nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := ac.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("POST %s (cert CN=%q) failed: %w", url, cn, err)
		return uuid.Nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		err = fmt.Errorf("unexpected status from POST %s (cert CN=%q): %d",
			url, cn, resp.StatusCode)
		return uuid.Nil, err
	}

	devUUID, found, err := ac.findDeviceByCert(ctx, client, devCert)
	if err != nil {
		return uuid.Nil, err
	}
	if !found {
		err = fmt.Errorf("newly registered device (cert CN=%q) was not found", cn)
		return uuid.Nil, err
	}

	ac.mutex.Lock()
	ac.knownDevices[devUUID] = struct{}{}
	ac.mutex.Unlock()
	ac.log.Infof("Registered device UUID %q (cert CN=%q) with Adam controller",
		devUUID, cn)
	return devUUID, nil
}

// OnboardDevice installs a trusted onboarding certificate and waits
// until the device with the given serial appears in Adam.
func (ac *AdamClient) OnboardDevice(ctx context.Context,
	onboardCert *x509.Certificate, devSerial string) (uuid.UUID, error) {
	if err := ac.checkAdamRunning(); err != nil {
		return uuid.Nil, err
	}
	if onboardCert == nil {
		return uuid.Nil, errors.New("onboardCert is nil")
	}
	if devSerial == "" {
		return uuid.Nil, errors.New("device serial is empty")
	}

	fp := certFingerprint(onboardCert)
	cn := "<unknown>"
	if onboardCert.Subject.CommonName != "" {
		cn = onboardCert.Subject.CommonName
	}

	// Multiple devices may be onboarded in parallel using the same onboarding
	// certificate but different serial numbers. Adam expects the POST /onboard
	// request to always contain the complete set of serials associated with a
	// given onboarding certificate.
	//
	// Therefore, we must atomically:
	//   1) update the in-memory serial set for this certificate, and
	//   2) issue the corresponding onboarding HTTP request.
	//
	// Without this lock, concurrent goroutines could interleave such that a later
	// request is sent with an incomplete serial set, effectively reverting a
	// previously registered serial in Adam.
	ac.mutex.Lock()
	serials := ac.onboardSerials[fp]
	if serials == nil {
		serials = make(map[string]struct{})
		ac.onboardSerials[fp] = serials
	}
	serials[devSerial] = struct{}{}

	var serialList []string
	for s := range serials {
		serialList = append(serialList, s)
	}

	payload := onboardCertPayload{
		Cert:   utils.CertToPEM(onboardCert),
		Serial: strings.Join(serialList, ","),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		ac.mutex.Unlock()
		err = fmt.Errorf(
			"failed to marshal onboard certificate (cert CN=%q) + serials into JSON: %w",
			cn, err)
		return uuid.Nil, err
	}

	url := ac.adminURL("onboard")
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		ac.mutex.Unlock()
		err = fmt.Errorf("failed to create POST %s (cert CN=%q) request: %w",
			url, cn, err)
		return uuid.Nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := ac.httpClient()
	resp, err := client.Do(req)
	ac.mutex.Unlock()
	if err != nil {
		err = fmt.Errorf("POST %s (cert CN=%q) failed: %w", url, cn, err)
		return uuid.Nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		err = fmt.Errorf("unexpected status from POST %s (cert CN=%q): %d",
			url, cn, resp.StatusCode)
		return uuid.Nil, err
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return uuid.Nil, ctx.Err()
		case <-ticker.C:
			devUUID, found, err := ac.findDeviceByOnboard(ctx, client, onboardCert, devSerial)
			if err == nil && found {
				ac.mutex.Lock()
				ac.knownDevices[devUUID] = struct{}{}
				ac.mutex.Unlock()
				ac.log.Infof(
					"Device UUID %q (onboard cert CN=%q, serial=%q) onboarded into Adam controller",
					devUUID, cn, devSerial)
				return devUUID, nil
			}
			ac.log.Infof("Waiting for device (onboard cert CN=%q, serial=%q) to onboard...",
				cn, devSerial)
		case <-ac.exitCh:
			if err := ac.checkAdamRunning(); err != nil {
				return uuid.Nil, err
			}
		}
	}
}

// RemoveDevice deletes a device from Adam.
func (ac *AdamClient) RemoveDevice(ctx context.Context, devUUID uuid.UUID) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	url := ac.adminURL("device/" + devUUID.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		err = fmt.Errorf("failed to create DELETE %s request: %w",
			url, err)
		return err
	}

	client := ac.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("DELETE %s failed: %w", url, err)
		return err
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected status from DELETE %s: %d", url, resp.StatusCode)
		return err
	}

	ac.mutex.Lock()
	delete(ac.knownDevices, devUUID)
	ac.mutex.Unlock()
	return nil
}

// GetDeviceECDHCert retrieves the device's ECDH exchange certificate used to derive
// a shared symmetric key for encrypting and decrypting sensitive configuration data.
// It returns (nil, nil) if the device exists but has not yet published an ECDH
// certificate.
func (ac *AdamClient) GetDeviceECDHCert(ctx context.Context,
	devUUID uuid.UUID) (*x509.Certificate, error) {
	if err := ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	url := ac.adminURL("device/" + devUUID.String() + "/certs")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		err = fmt.Errorf("failed to create GET %s request: %w", url, err)
		return nil, err
	}

	client := ac.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("GET %s failed: %w", url, err)
		return nil, err
	}
	defer resp.Body.Close()

	// Adam answers 400 for a known device until it posts its certificates:
	// its file backend reports the missing certs file as a generic error.
	if resp.StatusCode == http.StatusBadRequest {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected status from GET %s: %d", url, resp.StatusCode)
		return nil, err
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		err = fmt.Errorf("failed to read GET %s response: %w", url, err)
		return nil, err
	}

	devCerts := &certs{}
	if err := json.Unmarshal(body, devCerts); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device certificates: %w", err)
	}

	var devCert []byte
	for _, c := range devCerts.Certs {
		if c.Type == evecerts.ZCertType_CERT_TYPE_DEVICE_ECDH_EXCHANGE {
			devCert = c.Cert
		}
	}
	if len(devCert) == 0 {
		return nil, nil
	}

	block, _ := pem.Decode(devCert)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM block")
	}
	ecdhCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid x509 certificate: %w", err)
	}
	return ecdhCert, nil
}

// storageKeysPath returns where Adam's file backend keeps the storage keys
// (the vault key) a device escrowed with the controller. Adam reads this file
// afresh on every attestation, so changes to it take effect on the device's
// next attestation without restarting Adam.
func (ac *AdamClient) storageKeysPath(devUUID uuid.UUID) string {
	return filepath.Join(ac.runDir, "adam-db", "device", devUUID.String(),
		"storage-keys.json")
}

// GetEscrowedStorageKeys returns the storage keys the device escrowed with
// Adam, as Adam stores them (attest.AttestStorageKeys in JSON), or nil if the
// device has not escrowed any.
func (ac *AdamClient) GetEscrowedStorageKeys(devUUID uuid.UUID) ([]byte, error) {
	if err := ac.checkAdamRunning(); err != nil {
		return nil, err
	}
	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}
	keys, err := os.ReadFile(ac.storageKeysPath(devUUID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read escrowed storage keys: %w", err)
	}
	return keys, nil
}

// SetEscrowedStorageKeys replaces the storage keys Adam holds for the device
// with keys, as returned by GetEscrowedStorageKeys. Empty keys remove them, so
// that Adam answers the device's next attestation with no keys, as a controller
// that lost them would.
//
// Adam has no admin API for storage keys (DELETE /admin/device/{uuid} would
// drop the whole device, and the device options do not cover them), so this
// edits Adam's database directly. That is safe here: evetest starts Adam
// itself, always with the file backend and its database in the harness-owned
// run directory; Adam keeps no cached copy of the keys but reads the file
// afresh on every attestation, so the change applies without a restart; and the
// file is replaced by rename, so an attestation served meanwhile reads either
// the old or the new keys, never a partial file. It does depend on the file
// backend's layout (storageKeysPath), which can change only with the pinned
// Adam version (DefaultAdamVersion).
func (ac *AdamClient) SetEscrowedStorageKeys(devUUID uuid.UUID, keys []byte) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}
	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}
	path := ac.storageKeysPath(devUUID)
	if len(keys) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to remove escrowed storage keys: %w", err)
		}
		return nil
	}
	// Write and rename, so that an attestation served meanwhile never reads
	// a partially written file.
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, keys, 0o644); err != nil {
		return fmt.Errorf("failed to write escrowed storage keys: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to replace escrowed storage keys: %w", err)
	}
	return nil
}

// ApplyDeviceConfig uploads the current configuration for a device.
func (ac *AdamClient) ApplyDeviceConfig(ctx context.Context, devUUID uuid.UUID,
	config *eveconfig.EdgeDevConfig) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	body, err := proto.Marshal(config)
	if err != nil {
		err = fmt.Errorf("failed to marshal device configuration: %w", err)
		return err
	}

	url := ac.adminURL("device/" + devUUID.String() + "/config")
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		err = fmt.Errorf("failed to create PUT %s request: %w",
			url, err)
		return err
	}
	req.Header.Set("Content-Type", "application/x-proto-binary")

	client := ac.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		err = fmt.Errorf("PUT %s failed: %w", url, err)
		return err
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected status from PUT %s: %d", url, resp.StatusCode)
		return err
	}
	return nil
}

// WaitUntilDevRequest blocks until Adam observes an API request originating
// from the specified device that matches the given URL suffix.
//
// It establishes a streaming watch for device-originated API requests and
// returns when a matching request is observed or when ctx is canceled.
func (ac *AdamClient) WaitUntilDevRequest(
	ctx context.Context, devUUID uuid.UUID, urlSuffix string) error {

	startTime := time.Now()

	ch := make(chan *ReqEvent, 10)
	unsubscribe, err := ac.SubscribeToDeviceRequests(devUUID, ch)
	if err != nil {
		return err
	}
	defer unsubscribe()

	logTicker := time.NewTicker(10 * time.Second)
	defer logTicker.Stop()

	for {
		select {
		case event, ok := <-ch:
			if !ok {
				return fmt.Errorf("request watcher stopped unexpectedly")
			}

			// Ignore events older than start time.
			if event.Timestamp.Before(startTime) {
				continue
			}

			if strings.HasSuffix(event.URL, urlSuffix) {
				ac.log.Debugf(
					"Observed device request %s %s at %s",
					event.Method, event.URL,
					event.Timestamp.Format(time.RFC3339),
				)
				return nil
			}

		case <-logTicker.C:
			ac.log.Debugf(
				"Waiting for device %q to perform request with URL suffix %q...",
				devUUID, urlSuffix,
			)

		case <-ctx.Done():
			return ctx.Err()

		case <-ac.exitCh:
			if err := ac.checkAdamRunning(); err != nil {
				return err
			}
		}
	}
}

// SubscribeToDeviceRequests registers a new subscriber for HTTP request events
// issued by the specified device towards the Adam controller.
//
// The streaming connection is opened synchronously: by the time this method
// returns, Adam has accepted the request and any subsequent events for the
// device will be delivered to the provided channel. On transient failures
// after the initial connection, a background goroutine reconnects with a
// fixed retry delay.
//
// The caller owns the provided channel and must ensure it is being drained.
// The channel will be closed automatically once the subscription is stopped.
//
// The returned unsubscribe function stops the background streaming goroutine,
// waits for it to exit, and guarantees that no more events will be sent
// to the channel after it returns. The function is idempotent and safe to call
// multiple times.
func (ac *AdamClient) SubscribeToDeviceRequests(
	devUUID uuid.UUID, channel chan<- *ReqEvent) (unsubscribe func(), err error) {
	const retryDelay = 3 * time.Second

	if err = ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	// Verify device is known.
	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	url := ac.adminURL("device/" + devUUID.String() + "/requests")

	resp, err := ac.openStream(streamCtx, url)
	if err != nil {
		cancel()
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(channel)

		current := resp
		for {
			if current == nil {
				select {
				case <-time.After(retryDelay):
				case <-streamCtx.Done():
					return
				}
				r, err := ac.openStream(streamCtx, url)
				if err != nil {
					if streamCtx.Err() != nil {
						return
					}
					ac.log.Errorf("failed to reopen request stream: %v", err)
					continue
				}
				current = r
			}

			func() {
				defer func() {
					if err := current.Body.Close(); err != nil {
						ac.log.Warnf("failed to close response body: %v", err)
					}
				}()
				dec := json.NewDecoder(current.Body)
				for {
					var event ReqEvent
					if err := dec.Decode(&event); err != nil {
						if streamCtx.Err() != nil {
							return
						}
						if errors.Is(err, io.EOF) {
							ac.log.Warn("request stream closed by server")
							return
						}
						ac.log.Errorf("failed to decode streamed request: %v", err)
						return
					}
					ac.log.Tracef("Received device request event record: %+v", event)
					select {
					case channel <- &event:
					case <-streamCtx.Done():
						return
					}
				}
			}()
			current = nil
		}
	}()

	var once sync.Once
	unsubscribe = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return unsubscribe, nil
}

// SubscribeToDeviceLogs registers a new subscriber for logs emitted by the
// specified device.
//
// Matching log entries are delivered asynchronously to the provided channel.
// The optional match function is evaluated for each log entry; only entries
// for which match(entry) returns true are forwarded. If match is nil, all
// log entries are delivered.
//
// The streaming connection is opened synchronously: by the time this method
// returns, Adam has accepted the request and any subsequent log entries for
// the device will be delivered. On transient failures after the initial
// connection, a background goroutine reconnects with a fixed retry delay.
//
// The caller owns the provided channel and must ensure it is being drained.
// The channel will be closed automatically once the subscription is stopped.
//
// The returned unsubscribe function stops the background streaming goroutine,
// waits for it to exit, and guarantees that no more log entries will be sent
// to the channel after it returns. The function is idempotent and safe to call
// multiple times.
func (ac *AdamClient) SubscribeToDeviceLogs(
	devUUID uuid.UUID, channel chan<- *evelogs.LogEntry,
	match logger.LogEntryMatcher) (unsubscribe func(), err error) {
	const retryDelay = 3 * time.Second

	if err = ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	// Verify device is known.
	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	url := ac.adminURL("device/" + devUUID.String() + "/logs")

	resp, err := ac.openStream(streamCtx, url)
	if err != nil {
		cancel()
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(channel)

		current := resp
		for {
			if current == nil {
				select {
				case <-time.After(retryDelay):
				case <-streamCtx.Done():
					return
				}
				r, err := ac.openStream(streamCtx, url)
				if err != nil {
					if streamCtx.Err() != nil {
						return
					}
					ac.log.Errorf("failed to reopen log stream: %v", err)
					continue
				}
				current = r
			}

			func() {
				defer func() {
					if err := current.Body.Close(); err != nil {
						ac.log.Warnf("failed to close response body: %v", err)
					}
				}()
				dec := json.NewDecoder(current.Body)
				for {
					var raw json.RawMessage
					if err := dec.Decode(&raw); err != nil {
						if streamCtx.Err() != nil {
							return
						}
						if errors.Is(err, io.EOF) {
							ac.log.Warn("log stream closed by server")
							return
						}
						ac.log.Errorf("failed to decode streamed log entry: %v", err)
						return
					}
					entry := &evelogs.LogEntry{}
					if err := protojson.Unmarshal(raw, entry); err != nil {
						ac.log.Errorf(
							"failed to proto-unmarshal streamed log entry: %v", err)
						continue
					}
					if match != nil && !match(entry) {
						continue
					}
					select {
					case channel <- entry:
					case <-streamCtx.Done():
						return
					}
				}
			}()
			current = nil
		}
	}()

	var once sync.Once
	unsubscribe = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return unsubscribe, nil
}

// IterateDeviceLogs retrieves all matching logs published so far by the given device
// and iterates over them using the provided DeviceLogIterator.
//
// If match is non-nil, only logs for which match(entry) returns true are iterated.
// If match is nil, all messages are iterated.
//
// If follow is true, the method subscribes to live log streaming after
// the initial GET completes and continues iterating new log entries until
// the provided context is canceled.
func (ac *AdamClient) IterateDeviceLogs(ctx context.Context, devUUID uuid.UUID,
	match logger.LogEntryMatcher, logIterator logger.DeviceLogIterator, follow bool) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	// -------- Initial GET --------

	url := ac.adminURL("device/" + devUUID.String() + "/logs")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status from GET %s: %d",
			url, resp.StatusCode)
	}

	dec := json.NewDecoder(resp.Body)

	for {
		var raw json.RawMessage

		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("failed to decode log entry JSON: %w", err)
		}

		entry := &evelogs.LogEntry{}
		if err = protojson.Unmarshal(raw, entry); err != nil {
			return fmt.Errorf("failed to proto-unmarshal log entry: %w", err)
		}
		if match == nil || match(entry) {
			stop, iterErr := logIterator.Iterate(entry)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate log entry: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}

	// -------- Follow mode --------

	if !follow {
		return nil
	}

	logCh := make(chan *evelogs.LogEntry, 100)
	unsubscribe, err := ac.SubscribeToDeviceLogs(devUUID, logCh, match)
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case entry := <-logCh:
			stop, iterErr := logIterator.Iterate(entry)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate log entry: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}
}

// IterateAppLogs retrieves all matching logs published so far by the given
// application instance and iterates over them using the provided
// DeviceLogIterator.
//
// If match is non-nil, only logs for which match(entry) returns true are
// iterated. If match is nil, all entries are iterated.
//
// If follow is true, the method subscribes to live log streaming after the
// initial GET completes and continues iterating new log entries until the
// provided context is canceled.
func (ac *AdamClient) IterateAppLogs(ctx context.Context, devUUID, appUUID uuid.UUID,
	match logger.LogEntryMatcher, logIterator logger.DeviceLogIterator, follow bool) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	// -------- Initial GET --------

	url := ac.adminURL("device/" + devUUID.String() + "/app/" + appUUID.String() + "/logs")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status from GET %s: %d", url, resp.StatusCode)
	}

	dec := json.NewDecoder(resp.Body)

	for {
		var raw json.RawMessage

		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("failed to decode log entry JSON: %w", err)
		}

		entry := &evelogs.LogEntry{}
		if err = protojson.Unmarshal(raw, entry); err != nil {
			return fmt.Errorf("failed to proto-unmarshal log entry: %w", err)
		}
		if match == nil || match(entry) {
			stop, iterErr := logIterator.Iterate(entry)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate log entry: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}

	// -------- Follow mode --------

	if !follow {
		return nil
	}

	logCh := make(chan *evelogs.LogEntry, 100)
	unsubscribe, err := ac.SubscribeToAppLogs(devUUID, appUUID, logCh, match)
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case entry := <-logCh:
			stop, iterErr := logIterator.Iterate(entry)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate log entry: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}
}

// SubscribeToAppLogs registers a new subscriber for logs emitted by the
// specified application instance.
//
// Matching log entries are delivered asynchronously to the provided channel.
// The optional match function is evaluated for each log entry; only entries
// for which match(entry) returns true are forwarded. If match is nil, all
// log entries are delivered.
//
// The streaming connection is opened synchronously: by the time this method
// returns, Adam has accepted the request and any subsequent log entries for
// the application will be delivered. On transient failures after the initial
// connection, a background goroutine reconnects with a fixed retry delay.
//
// The caller owns the provided channel and must ensure it is being drained.
// The channel will be closed automatically once the subscription is stopped.
//
// The returned unsubscribe function stops the background streaming goroutine,
// waits for it to exit, and guarantees that no more log entries will be sent
// to the channel after it returns. The function is idempotent and safe to call
// multiple times.
func (ac *AdamClient) SubscribeToAppLogs(
	devUUID, appUUID uuid.UUID, channel chan<- *evelogs.LogEntry,
	match logger.LogEntryMatcher) (unsubscribe func(), err error) {
	const retryDelay = 3 * time.Second

	if err = ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	url := ac.adminURL("device/" + devUUID.String() +
		"/app/" + appUUID.String() + "/logs")

	resp, err := ac.openStream(streamCtx, url)
	if err != nil {
		cancel()
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(channel)

		current := resp
		for {
			if current == nil {
				select {
				case <-time.After(retryDelay):
				case <-streamCtx.Done():
					return
				}
				r, err := ac.openStream(streamCtx, url)
				if err != nil {
					if streamCtx.Err() != nil {
						return
					}
					ac.log.Errorf("failed to reopen app log stream: %v", err)
					continue
				}
				current = r
			}

			func() {
				defer func() {
					if err := current.Body.Close(); err != nil {
						ac.log.Warnf("failed to close response body: %v", err)
					}
				}()
				dec := json.NewDecoder(current.Body)
				for {
					var raw json.RawMessage
					if err := dec.Decode(&raw); err != nil {
						if streamCtx.Err() != nil {
							return
						}
						if errors.Is(err, io.EOF) {
							ac.log.Warn("app log stream closed by server")
							return
						}
						ac.log.Errorf("failed to decode streamed app log entry: %v", err)
						return
					}
					entry := &evelogs.LogEntry{}
					if err := protojson.Unmarshal(raw, entry); err != nil {
						ac.log.Errorf(
							"failed to proto-unmarshal streamed app log entry: %v", err)
						continue
					}
					if match != nil && !match(entry) {
						continue
					}
					select {
					case channel <- entry:
					case <-streamCtx.Done():
						return
					}
				}
			}()
			current = nil
		}
	}()

	var once sync.Once
	unsubscribe = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return unsubscribe, nil
}

// fetchDeviceInfoMsgs reads every info message Adam has stored for the device,
// oldest first, and passes each to fn until fn returns true or an error.
// It reports whether fn stopped the iteration.
func (ac *AdamClient) fetchDeviceInfoMsgs(ctx context.Context, devUUID uuid.UUID,
	fn func(msg *eveinfo.ZInfoMsg) (bool, error)) (bool, error) {
	url := ac.adminURL("device/" + devUUID.String() + "/info")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return false, fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected status from GET %s: %d",
			url, resp.StatusCode)
	}

	dec := json.NewDecoder(resp.Body)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, fmt.Errorf("failed to decode info message JSON: %w", err)
		}
		msg := &eveinfo.ZInfoMsg{}
		if err := protojson.Unmarshal(raw, msg); err != nil {
			return false, fmt.Errorf("failed to proto-unmarshal info message: %w", err)
		}
		stop, err := fn(msg)
		if err != nil || stop {
			return stop, err
		}
	}
}

// IterateDeviceInfoMsgs retrieves informational messages (ZInfoMsg)
// published by the specified device and passes matching messages to iterator.
//
// It first performs a one-shot GET request to fetch all currently available
// messages. If follow is true, it then subscribes to the streaming endpoint
// and continues delivering new messages until ctx is canceled.
//
// If match is non-nil, only messages for which match(msg) returns true
// are iterated. If match is nil, all messages are iterated.
func (ac *AdamClient) IterateDeviceInfoMsgs(ctx context.Context, devUUID uuid.UUID,
	match func(msg *eveinfo.ZInfoMsg) bool, iterator InfoMsgIterator, follow bool) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	stopped, err := ac.fetchDeviceInfoMsgs(ctx, devUUID,
		func(msg *eveinfo.ZInfoMsg) (bool, error) {
			if match != nil && !match(msg) {
				return false, nil
			}
			stop, iterErr := iterator.Iterate(msg)
			if iterErr != nil {
				return false, fmt.Errorf("failed to iterate info message: %w", iterErr)
			}
			return stop, nil
		})
	if err != nil || stopped {
		return err
	}

	// -------- Follow mode --------

	if !follow {
		return nil
	}

	infoMsgCh := make(chan *eveinfo.ZInfoMsg, 100)
	unsubscribe, err := ac.SubscribeToDeviceInfoMsgs(devUUID, match, infoMsgCh)
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-infoMsgCh:
			stop, iterErr := iterator.Iterate(msg)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate info message: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}
}

// SubscribeToDeviceInfoMsgs subscribes to informational messages emitted
// by the specified device and delivers matching messages to channel.
//
// If match is non-nil, only messages for which match(msg) returns true
// are forwarded. If match is nil, all messages are delivered.
//
// Only messages Adam receives after this method returns are delivered; see
// SubscribeToDeviceInfoMsgsWithLatest for a subscription that starts from
// the device's current state. Each message is delivered once, including
// across a reconnect to Adam, and messages Adam received while the
// connection was down are delivered once it is back.
//
// The returned unsubscribe function ends the subscription and waits for its
// delivery to stop. It is safe to call multiple times. The channel is closed
// when the subscription ends.
func (ac *AdamClient) SubscribeToDeviceInfoMsgs(devUUID uuid.UUID,
	match func(msg *eveinfo.ZInfoMsg) bool,
	channel chan<- *eveinfo.ZInfoMsg) (unsubscribe func(), err error) {
	return ac.subscribeToDeviceInfoMsgs(devUUID, match, channel, false)
}

// SubscribeToDeviceInfoMsgsWithLatest is SubscribeToDeviceInfoMsgs, except
// that the subscription first receives the latest stored message of every
// object the device reports on (the device itself, each app, network
// instance, volume, ...), in the order Adam received them, followed by every
// later message. A subscriber therefore sees the device's current state
// even when the device sent it before the subscription and has sent nothing
// since. With nothing stored yet, it behaves as SubscribeToDeviceInfoMsgs.
func (ac *AdamClient) SubscribeToDeviceInfoMsgsWithLatest(devUUID uuid.UUID,
	match func(msg *eveinfo.ZInfoMsg) bool,
	channel chan<- *eveinfo.ZInfoMsg) (unsubscribe func(), err error) {
	return ac.subscribeToDeviceInfoMsgs(devUUID, match, channel, true)
}

// IterateDeviceMetrics retrieves metric messages (ZMetricMsg) published by the
// specified device and passes them to iterator.
//
// It first performs a one-shot GET request to retrieve already published metrics.
// If follow is true, it then subscribes to the streaming endpoint
// and continues delivering new messages until ctx is canceled.
func (ac *AdamClient) IterateDeviceMetrics(ctx context.Context, devUUID uuid.UUID,
	iterator MetricMsgIterator, follow bool) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	// -------- Initial GET --------

	url := ac.adminURL("device/" + devUUID.String() + "/metrics")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status from GET %s: %d", url, resp.StatusCode)
	}

	dec := json.NewDecoder(resp.Body)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("failed to decode metric message JSON: %w", err)
		}

		msg := &evemetrics.ZMetricMsg{}
		if err = protojson.Unmarshal(raw, msg); err != nil {
			return fmt.Errorf("failed to proto-unmarshal metric message: %w", err)
		}
		stop, iterErr := iterator.Iterate(msg)
		if iterErr != nil {
			return fmt.Errorf("failed to iterate metric message: %w", iterErr)
		}
		if stop {
			return nil
		}
	}

	// -------- Follow mode --------

	if !follow {
		return nil
	}

	metricMsgCh := make(chan *evemetrics.ZMetricMsg, 100)
	unsubscribe, err := ac.SubscribeToDeviceMetrics(devUUID, metricMsgCh)
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-metricMsgCh:
			stop, iterErr := iterator.Iterate(msg)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate metric message: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}
}

// SubscribeToDeviceMetrics subscribes to metric messages emitted
// by the specified device and delivers them to channel.
//
// The streaming connection is opened synchronously: by the time this method
// returns, Adam has accepted the request and any subsequent metric messages
// for the device will be delivered. On transient failures after the initial
// connection, a background goroutine reconnects with a fixed retry delay.
//
// The returned unsubscribe function stops the background stream and waits
// for it to exit. It is safe to call multiple times. The channel is closed
// when the subscription ends.
func (ac *AdamClient) SubscribeToDeviceMetrics(devUUID uuid.UUID,
	channel chan<- *evemetrics.ZMetricMsg) (unsubscribe func(), err error) {
	const retryDelay = 3 * time.Second

	if err = ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	url := ac.adminURL("device/" + devUUID.String() + "/metrics")

	resp, err := ac.openStream(streamCtx, url)
	if err != nil {
		cancel()
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(channel)

		current := resp
		for {
			if current == nil {
				select {
				case <-time.After(retryDelay):
				case <-streamCtx.Done():
					return
				}
				r, err := ac.openStream(streamCtx, url)
				if err != nil {
					if streamCtx.Err() != nil {
						return
					}
					ac.log.Errorf("failed to reopen metrics stream: %v", err)
					continue
				}
				current = r
			}

			func() {
				defer func() {
					if err := current.Body.Close(); err != nil {
						ac.log.Warnf("failed to close response body: %v", err)
					}
				}()
				dec := json.NewDecoder(current.Body)
				for {
					var raw json.RawMessage
					if err := dec.Decode(&raw); err != nil {
						if streamCtx.Err() != nil {
							return
						}
						if errors.Is(err, io.EOF) {
							ac.log.Warn("metrics stream closed by server")
							return
						}
						ac.log.Errorf("failed to decode streamed metric message: %v", err)
						return
					}
					msg := &evemetrics.ZMetricMsg{}
					if err := protojson.Unmarshal(raw, msg); err != nil {
						ac.log.Errorf(
							"failed to proto-unmarshal streamed metric message: %v", err)
						continue
					}
					select {
					case channel <- msg:
					case <-streamCtx.Done():
						return
					}
				}
			}()
			current = nil
		}
	}()

	var once sync.Once
	unsubscribe = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return unsubscribe, nil
}

// IterateDeviceFlowLogs retrieves flow log messages (FlowMessage) published
// by the specified device and passes matching messages to iterator. Flow
// messages are stored and served per-device, not per-app (each one carries
// a Scope identifying which app/VIF it belongs to), so callers that only
// care about one application filter by msg.GetScope().GetUuid() in match (or
// inside iterator) themselves.
//
// It first performs a one-shot GET request to fetch all currently available
// messages. If follow is true, it then subscribes to the streaming endpoint
// and continues delivering new messages until ctx is canceled.
//
// If match is non-nil, only messages for which match(msg) returns true are
// iterated. If match is nil, all messages are iterated.
func (ac *AdamClient) IterateDeviceFlowLogs(ctx context.Context, devUUID uuid.UUID,
	match func(msg *eveflowlog.FlowMessage) bool, iterator FlowMsgIterator,
	follow bool) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return fmt.Errorf("unknown device UUID %q", devUUID)
	}

	// -------- Initial GET --------

	url := ac.adminURL("device/" + devUUID.String() + "/flowlogs")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// No flow logs recorded yet for this device.
	if resp.StatusCode != http.StatusNotFound {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected status from GET %s: %d", url, resp.StatusCode)
		}

		dec := json.NewDecoder(resp.Body)
		for {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return fmt.Errorf("failed to decode flow message JSON: %w", err)
			}

			msg := &eveflowlog.FlowMessage{}
			if err := protojson.Unmarshal(raw, msg); err != nil {
				return fmt.Errorf("failed to proto-unmarshal flow message: %w", err)
			}
			if match == nil || match(msg) {
				stop, iterErr := iterator.Iterate(msg)
				if iterErr != nil {
					return fmt.Errorf("failed to iterate flow message: %w", iterErr)
				}
				if stop {
					return nil
				}
			}
		}
	}

	// -------- Follow mode --------

	if !follow {
		return nil
	}

	flowMsgCh := make(chan *eveflowlog.FlowMessage, 100)
	unsubscribe, err := ac.SubscribeToDeviceFlowLogs(devUUID, match, flowMsgCh)
	if err != nil {
		return err
	}
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-flowMsgCh:
			stop, iterErr := iterator.Iterate(msg)
			if iterErr != nil {
				return fmt.Errorf("failed to iterate flow message: %w", iterErr)
			}
			if stop {
				return nil
			}
		}
	}
}

// SubscribeToDeviceFlowLogs subscribes to flow log messages (FlowMessage)
// emitted by the specified device and delivers matching messages to
// channel. Flow messages are stored and served per-device, not per-app; see
// IterateDeviceFlowLogs.
//
// If match is non-nil, only messages for which match(msg) returns true are
// forwarded. If match is nil, all messages are delivered.
//
// The streaming connection is opened synchronously: by the time this method
// returns, Adam has accepted the request and any subsequent flow messages
// for the device will be delivered. On transient failures after the initial
// connection, a background goroutine reconnects with a fixed retry delay.
//
// The returned unsubscribe function stops the background stream and waits
// for it to exit. It is safe to call multiple times. The channel is closed
// when the subscription ends.
func (ac *AdamClient) SubscribeToDeviceFlowLogs(devUUID uuid.UUID,
	match func(msg *eveflowlog.FlowMessage) bool,
	channel chan<- *eveflowlog.FlowMessage) (unsubscribe func(), err error) {
	const retryDelay = 3 * time.Second

	if err = ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	url := ac.adminURL("device/" + devUUID.String() + "/flowlogs")

	resp, err := ac.openStream(streamCtx, url)
	if err != nil {
		cancel()
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(channel)

		current := resp
		for {
			if current == nil {
				select {
				case <-time.After(retryDelay):
				case <-streamCtx.Done():
					return
				}
				r, err := ac.openStream(streamCtx, url)
				if err != nil {
					if streamCtx.Err() != nil {
						return
					}
					ac.log.Errorf("failed to reopen flow log stream: %v", err)
					continue
				}
				current = r
			}

			func() {
				defer func() {
					if err := current.Body.Close(); err != nil {
						ac.log.Warnf("failed to close response body: %v", err)
					}
				}()
				dec := json.NewDecoder(current.Body)
				for {
					var raw json.RawMessage
					if err := dec.Decode(&raw); err != nil {
						if streamCtx.Err() != nil {
							return
						}
						if errors.Is(err, io.EOF) {
							ac.log.Warn("flow log stream closed by server")
							return
						}
						ac.log.Errorf("failed to decode streamed flow message: %v", err)
						return
					}
					msg := &eveflowlog.FlowMessage{}
					if err := protojson.Unmarshal(raw, msg); err != nil {
						ac.log.Errorf(
							"failed to proto-unmarshal streamed flow message: %v", err)
						continue
					}
					if match != nil && !match(msg) {
						continue
					}
					select {
					case channel <- msg:
					case <-streamCtx.Done():
						return
					}
				}
			}()
			current = nil
		}
	}()

	var once sync.Once
	unsubscribe = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return unsubscribe, nil
}

// findDeviceUUID searches Adam for a device with certificates/serial matching
// the given callback and returns its UUID if found.
func (ac *AdamClient) findDeviceUUID(ctx context.Context, httpClient *http.Client,
	match func(deviceCertPayload, uuid.UUID) bool) (uuid.UUID, bool, error) {

	url := ac.adminURL("device")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		err = fmt.Errorf("failed to create GET %s request: %w", url, err)
		return uuid.Nil, false, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			ac.log.Warnf("failed to close response body: %v", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return uuid.Nil, false, fmt.Errorf(
			"unexpected status from GET %s: %s", url, resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		err = fmt.Errorf("failed to read GET %s response: %w", url, err)
		return uuid.Nil, false, err
	}

	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	for _, line := range lines {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		devUUID, err := uuid.FromString(id)
		if err != nil {
			ac.log.Warnf("Skipping invalid device UUID %q received from Adam", id)
			continue
		}

		devURL := ac.adminURL("device/" + devUUID.String())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, devURL, nil)
		if err != nil {
			ac.log.Warnf("Failed to create GET %s request: %v", devURL, err)
			continue
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			ac.log.Warnf("GET %s failed: %v", devURL, err)
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			ac.log.Warnf("GET %s returned status %s", devURL, resp.Status)
			continue
		}

		var payload deviceCertPayload
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			ac.log.Warnf("Failed to decode device payload for %s: %v", devUUID, err)
			continue
		}

		if match(payload, devUUID) {
			return devUUID, true, nil
		}
	}

	return uuid.Nil, false, nil
}

// findDeviceByCert searches Adam for a device registered with the given
// device certificate and returns its UUID if found.
func (ac *AdamClient) findDeviceByCert(ctx context.Context,
	httpClient *http.Client, devCert *x509.Certificate) (uuid.UUID, bool, error) {
	if devCert == nil {
		return uuid.Nil, false, errors.New("device certificate is nil")
	}

	return ac.findDeviceUUID(ctx, httpClient,
		func(payload deviceCertPayload, devUUID uuid.UUID) bool {
			block, _ := pem.Decode(payload.Cert)
			if block == nil {
				ac.log.Warnf("Device %s has invalid PEM certificate", devUUID)
				return false
			}

			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				ac.log.Warnf("Failed to parse device certificate for %s: %v",
					devUUID, err)
				return false
			}

			return cert.Equal(devCert)
		})
}

// findDeviceByOnboard searches Adam for a device onboarded with the given
// onboarding certificate and serial number and returns its UUID if found.
func (ac *AdamClient) findDeviceByOnboard(ctx context.Context, httpClient *http.Client,
	onboardCert *x509.Certificate, serial string) (uuid.UUID, bool, error) {
	if onboardCert == nil {
		return uuid.Nil, false, errors.New("onboarding certificate is nil")
	}
	if serial == "" {
		return uuid.Nil, false, errors.New("device serial is empty")
	}

	return ac.findDeviceUUID(ctx, httpClient,
		func(payload deviceCertPayload, devUUID uuid.UUID) bool {
			if payload.Serial != serial {
				return false
			}

			block, _ := pem.Decode(payload.Onboard)
			if block == nil {
				ac.log.Warnf("Device %s has invalid onboarding PEM", devUUID)
				return false
			}

			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				ac.log.Warnf("Failed to parse onboarding cert for %s: %v",
					devUUID, err)
				return false
			}

			return cert.Equal(onboardCert)
		})
}

// Generate server, signing and encryption certificates for Adam.
// The directory is remembered on the client so that the signing and ECDH
// keypairs can later be rotated in place (see RotateSigningKeyPair).
func (ac *AdamClient) generateCerts() (certDir string, err error) {
	ac.certsM.Lock()
	defer ac.certsM.Unlock()

	certDir = filepath.Join(ac.runDir, "adam-certs")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		err = fmt.Errorf("failed to create Adam cert directory: %w", err)
		return certDir, err
	}
	ac.certDir = certDir
	// Start past the serials hardcoded below. Uniqueness within the CA is not
	// achieved and not needed: the harness issues 2 for every device onboarding
	// certificate and 3 for the image server from the same CA, and nothing
	// consumes (issuer, serial) -- Adam identifies certificates by PEM hash.
	// The counter exists only so that a rotation is visible in logs.
	ac.certSerial = 4

	ac.log.Debug("Generating Adam TLS certificate")
	ac.tlsCert, ac.tlsKey, err = utils.GenServerCertElliptic(
		ac.caCert, ac.caKey, big.NewInt(1), ac.listenIPs,
		[]string{ac.hostname}, ac.hostname)
	if err != nil {
		err = fmt.Errorf("failed to generate Adam TLS certificate: %w", err)
		return certDir, err
	}
	err = utils.OutputCertAndKey(
		ac.tlsCert, ac.tlsKey,
		filepath.Join(certDir, "tls.pem"), filepath.Join(certDir, "tls-key.pem"))
	if err != nil {
		err = fmt.Errorf("failed to output Adam TLS certificate: %w", err)
		return certDir, err
	}

	ac.log.Debug("Generating Adam signing certificate")
	ac.signingCert, ac.signingKey, err = utils.GenServerCertElliptic(
		ac.caCert, ac.caKey, big.NewInt(2), ac.listenIPs,
		[]string{ac.hostname}, ac.hostname)
	if err != nil {
		err = fmt.Errorf("failed to generate Adam signing certificate: %w", err)
		return certDir, err
	}
	err = utils.OutputCertAndKey(
		ac.signingCert, ac.signingKey,
		filepath.Join(certDir, "signing.pem"), filepath.Join(certDir, "signing-key.pem"))
	if err != nil {
		err = fmt.Errorf("failed to output Adam signing certificate: %w", err)
		return certDir, err
	}

	ac.log.Debug("Generating Adam ECDH certificate")
	ac.ecdhCert, ac.ecdhKey, err = utils.GenServerCertElliptic(
		ac.caCert, ac.caKey, big.NewInt(3), ac.listenIPs,
		[]string{ac.hostname}, ac.hostname)
	if err != nil {
		err = fmt.Errorf("failed to generate Adam ECDH certificate: %w", err)
		return certDir, err
	}
	err = utils.OutputCertAndKey(
		ac.ecdhCert, ac.ecdhKey,
		filepath.Join(certDir, "ecdh.pem"), filepath.Join(certDir, "ecdh-key.pem"))
	if err != nil {
		err = fmt.Errorf("failed to output Adam ECDH certificate: %w", err)
		return certDir, err
	}
	return certDir, nil
}

// Publish Adam state update.
func (ac *AdamClient) publish(state AdamStateType, err error) {
	if ac.statusCh == nil {
		return
	}
	select {
	case ac.statusCh <- AdamState{Type: state, Err: err}:
	default:
		// Non-blocking: drop update if channel is full
	}
}

func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// PCRValue is one PCR in a PCRTemplate: the PCR index and its expected value,
// hex-encoded, or "*" to accept any value.
type PCRValue struct {
	Index uint32 `json:"index"`
	Value string `json:"value"`
}

// PCRTemplate is the set of PCR values Adam accepts in an attestation quote
// from a device running the given EVE (and optionally firmware) version.
// It mirrors the JSON of Adam's common.PCRTemplate.
type PCRTemplate struct {
	EveVersion      string      `json:"eveVersion"`
	FirmwareVersion string      `json:"firmwareVersion"`
	PCRValues       []*PCRValue `json:"PCRValues"`
}

// AttestationOptions configures how Adam judges attestation quotes. With
// EnforceTemplateAttestation set, a quote is accepted only if a template
// matching the device's EVE version is present and every non-wildcard PCR in it
// matches the quote; otherwise Adam answers QUOTE_FAILED and returns no
// storage keys. It mirrors the JSON of Adam's common.GlobalOptions.
type AttestationOptions struct {
	EnforceTemplateAttestation bool           `json:"enforceTemplateAttestation"`
	PCRTemplates               []*PCRTemplate `json:"PCRTemplates"`
}

// deviceOptions is the part of Adam's common.DeviceOptions read by evetest.
type deviceOptions struct {
	ReceivedPCRTemplate *PCRTemplate `json:"receivedPCRTemplate"`
}

// SetAttestationOptions replaces Adam's global attestation options. They apply
// to every device Adam serves and persist until replaced.
func (ac *AdamClient) SetAttestationOptions(ctx context.Context,
	opts AttestationOptions) error {
	if err := ac.checkAdamRunning(); err != nil {
		return err
	}

	body, err := json.Marshal(opts)
	if err != nil {
		return fmt.Errorf("failed to marshal attestation options: %w", err)
	}

	url := ac.adminURL("options")
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create PUT %s request: %w", url, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("PUT %s failed: %w", url, err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status from PUT %s: %d", url, resp.StatusCode)
	}
	return nil
}

// GetReceivedPCRTemplate returns the EVE version, firmware version and PCR
// values from the most recent attestation quote Adam received from the device,
// whether or not Adam accepted it. It returns (nil, nil) if the device has not
// sent a quote yet.
func (ac *AdamClient) GetReceivedPCRTemplate(ctx context.Context,
	devUUID uuid.UUID) (*PCRTemplate, error) {
	if err := ac.checkAdamRunning(); err != nil {
		return nil, err
	}

	ac.mutex.Lock()
	_, known := ac.knownDevices[devUUID]
	ac.mutex.Unlock()
	if !known {
		return nil, fmt.Errorf("unknown device UUID %q", devUUID)
	}

	url := ac.adminURL("device/" + devUUID.String() + "/options")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create GET %s request: %w", url, err)
	}

	resp, err := ac.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s failed: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Adam stores device options on the first attestation request, and
	// answers 404 for a device that has not made one.
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status from GET %s: %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read GET %s response: %w", url, err)
	}
	var opts deviceOptions
	if err := json.Unmarshal(body, &opts); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device options: %w", err)
	}
	return opts.ReceivedPCRTemplate, nil
}
