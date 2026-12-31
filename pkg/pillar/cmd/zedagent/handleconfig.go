// Copyright (c) 2017-2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	zauth "github.com/lf-edge/eve-api/go/auth"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-libs/nettrace"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/cipher"
	"github.com/lf-edge/eve/pkg/pillar/controllerconn"
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/hardware"
	"github.com/lf-edge/eve/pkg/pillar/localcommand"
	"github.com/lf-edge/eve/pkg/pillar/netdump"
	"github.com/lf-edge/eve/pkg/pillar/pidfile"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"github.com/lf-edge/eve/pkg/pillar/zboot"
	uuid "github.com/satori/go.uuid"
	"google.golang.org/protobuf/proto"
)

const (
	// Topic for zedagent netdumps of successful config retrievals.
	netDumpConfigOKTopic = agentName + "-config-ok"
	// Topic for zedagent netdumps of failed config retrievals.
	netDumpConfigFailTopic = agentName + "-config-fail"
)

// This is set once at init time and not changed
var serverName string
var serverNameAndPort string

// L2Adapter is used to represent L2 Adapter (VLAN, bond) during configuration parsing.
type L2Adapter struct {
	config         *types.NetworkPortConfig
	lowerL2Ports   []*L2Adapter
	lowerPhysPorts []*types.PhysicalIOAdapter
}

type parsedPNACConfig struct {
	config     types.PNACConfig
	parsingErr error
}

// contains fields that are sent in the DeviceInfo message to the
// controller and to LOC
type deviceInfoFields struct {
	deviceName     string
	enterpriseName string
	enterpriseID   string
	projectName    string
	projectID      string
}

type getconfigContext struct {
	zedagentCtx                *zedagentContext    // Cross link
	ledBlinkCount              types.LedBlinkCount // Current count
	configReceived             bool
	configGetStatus            types.ConfigGetStatus
	updateInprogress           bool
	readSavedConfig            bool      // Did we already read it?
	lastConfigChange           time.Time // When did we handle a change
	lastConfigBackup           time.Time // When did we back up
	waitDrainInProgress        bool
	configTickerHandle         interface{}
	certTickerHandle           interface{}
	metricsTickerHandle        interface{}
	hardwareHealthTickerHandle interface{}
	locationCloudTickerHandle  interface{}
	locationAppTickerHandle    interface{}
	ntpSourcesTickerHandle     interface{}
	pubDevicePortConfig        pubsub.Publication
	pubPhysicalIOAdapters      pubsub.Publication
	pubSCEPProfile             pubsub.Publication
	devicePortConfig           types.DevicePortConfig
	pubNetworkXObjectConfig    pubsub.Publication
	subAppInstanceStatus       pubsub.Subscription
	subDomainMetric            pubsub.Subscription
	subProcessMetric           pubsub.Subscription
	subHostMemory              pubsub.Subscription
	subNodeAgentStatus         pubsub.Subscription
	pubZedAgentStatus          pubsub.Publication
	pubAppNetworkConfig        pubsub.Publication
	subAppNetworkStatus        pubsub.Subscription
	pubBaseOsConfig            pubsub.Publication
	pubDatastoreConfig         pubsub.Publication
	pubLOCConfig               pubsub.Publication
	pubCollectInfoCmd          pubsub.Publication
	pubNetworkInstanceConfig   pubsub.Publication
	pubControllerCert          pubsub.Publication
	pubCipherContext           pubsub.Publication
	subContentTreeStatus       pubsub.Subscription
	pubContentTreeConfig       pubsub.Publication
	subVolumeStatus            pubsub.Subscription
	pubVolumeConfig            pubsub.Publication
	pubDisksConfig             pubsub.Publication
	pubEdgeNodeInfo            pubsub.Publication
	pubPatchEnvelopeInfo       pubsub.Publication
	subPatchEnvelopeStatus     pubsub.Subscription
	NodeAgentStatus            *types.NodeAgentStatus
	configProcessingRV         configProcessingRetval
	lastReceivedConfig         time.Time // controller or local clocks
	lastProcessedConfig        time.Time // controller or local clocks
	lastConfigTimestamp        time.Time // controller clocks (zero if not available)
	lastConfigSource           configSource

	// clusterDeparting is set when this node is leaving an ENC cluster (the
	// EdgeNodeClusterConfig flips Valid:true->false while we were clustered) and
	// cleared if the cluster is restored (Valid:true) before the node reboots.
	// While set, the app/volume/content-tree delete loops suppress unpublishing
	// removed items, so volumemgr/domainmgr do not delete the still-shared PVC /
	// app before the node reboots into single-node mode. The transition-to-
	// single-node reboot wipes this flag; the post-reboot single-node reconcile
	// then does the now-harmless cleanup. Touched only from the config-processing
	// goroutine (parseConfig), so no locking is needed.
	clusterDeparting bool

	// wasInValidCluster tracks whether the node was last known to be in a valid
	// ENC cluster, independent of the published EdgeNodeClusterConfig. It is set
	// true on every successful (fully parsed) cluster config and false on a
	// genuine departure (zcfgCluster == nil). Unlike the published ENCC, it is
	// deliberately left untouched by the isDeparture=false parse-error paths in
	// parseEdgeNodeClusterConfig (bad CIDR/JoinServerIP/ClusterId/cipher
	// token/tie-breaker UUID), so a transient parse failure can't clobber the
	// "was previously valid" signal that publishEmptyENCC uses to arm
	// clusterDeparting -- otherwise a hiccup right before a genuine departure
	// push would silently defeat the arming and re-introduce the data-loss this
	// mechanism exists to prevent. Touched only from the config-processing
	// goroutine (parseConfig), so no locking is needed.
	wasInValidCluster bool

	// App instance configuration publication and its synchronization.
	// pubAppInstanceConfig is written by multiple goroutines:
	// - Main event loop: parseAppInstanceConfig(), ApplyDevicePropertyBootOrder()
	// - appBootConfigTask goroutine: ApplyAppBootConfig()
	// bootOrderUpdateMx protects the read-modify-write cycle for BootOrder fields.
	// See docs/VM-BOOT-ORDER.md "Concurrency Model" section for details.
	pubAppInstanceConfig pubsub.Publication
	bootOrderUpdateMx    sync.Mutex
	// appInstanceConfigRestarted: pubAppInstanceConfig has signalled its
	// subscribers that they have every app config, once the first config was
	// parsed. Touched only from parseConfig.
	appInstanceConfigRestarted bool

	// parsed PNAC configurations
	pnacs map[string]parsedPNACConfig // key: logical label

	// parsed L2 adapters
	vlans []L2Adapter
	bonds []L2Adapter

	// LOC configuration
	compoundConfLastTimestamp uint64 // used for compound config acknowledgement
	locConfig                 *types.LOCConfig

	// Handles operational commands submitted locally via LPS or LOC.
	localCmdAgent *localcommand.LocalCmdAgent

	deviceInfoFields deviceInfoFields

	configRetryUpdateCounter uint32 // received from config

	// Frequency in seconds at which metrics is published to the controller.
	// This value can be different from 'timer.metric.interval' in the case of
	// timer.metric.interval > currentMetricInterval, until the value of
	// 'timer.metric.interval' has been successfully notified to the controller.
	currentMetricInterval uint32

	configEdgeview *types.EdgeviewConfig // edge-view config save
}

// current devUUID from OnboardingStatus
var devUUID uuid.UUID

// isOnboarded reports whether the device has been onboarded to a controller,
// i.e. whether its UUID is known from zedclient's OnboardingStatus.
func isOnboarded() bool {
	return devUUID != nilUUID
}

// Really a constant
var nilUUID uuid.UUID

// current epoch received from controller
var controllerEpoch int64

type configSource int

const (
	fromController configSource = iota
	fromLOC
	savedConfig
	fromBootstrap
	civmOnly // Not a source - only to parse any ConfigItemValueMap
)

func (s configSource) String() string {
	switch s {
	case fromController:
		return "from-controller"
	case fromLOC:
		return "from-loc"
	case fromBootstrap:
		return "from-bootstrap"
	case savedConfig:
		return "saved-config"
	case civmOnly:
		return "ConfigItemValueMap-only"
	}
	return "<invalid>"
}

// return value used by getLatestConfig, inhaleDeviceConfig and parseConfig
type configProcessingRetval int

const (
	configOK         configProcessingRetval = iota
	configReqFailed                         // failed to request latest config
	obsoleteConfig                          // newer config is already applied
	invalidConfig                           // config is not valid (cannot be parsed, UUID mismatch, bad signature, etc.)
	skipConfigReboot                        // reboot or shutdown flag is set
	skipConfigUpdate                        // update flag is set
	deferConfig                             // not ready to process config yet
)

func (r configProcessingRetval) isSkip() bool {
	return r == skipConfigReboot || r == skipConfigUpdate
}

func (r configProcessingRetval) String() string {
	switch r {
	case configOK:
		return "configOK"
	case configReqFailed:
		return "configReqFailed"
	case obsoleteConfig:
		return "obsoleteConfig"
	case invalidConfig:
		return "invalidConfig"
	case skipConfigReboot:
		return "skipConfigReboot"
	case skipConfigUpdate:
		return "skipConfigUpdate"
	case deferConfig:
		return "deferConfig"
	}
	return "<invalid>"
}

// Load bootstrap config provided that:
//   - it exists
//   - has valid controller signature
//
// Note that we need to re-load on each boot since the loaded file content
// is not persisted anywhere in /persist except the networking DPC which
// is idempotent. Once the device has been onboarded and we have
// a /persist/checkpoint/lastconfig this file is ignored (by the caller).
//
// The function will only load and publish global config items (publishes default values
// if empty set is configured) and items related to networking (system adapters, networks,
// vlans, bonds, etc.).
func loadBootstrapConfig(getconfigCtx *getconfigContext) {
	loadBootstrapConfigImpl(getconfigCtx, types.BootstrapConfFileName, types.RootCertFileName)
}

// loadBootstrapConfigImpl is the testable core of loadBootstrapConfig.
func loadBootstrapConfigImpl(getconfigCtx *getconfigContext, bootstrapFile, rootCertFile string) {
	devConfig, err := validateBootstrapConfig(bootstrapFile, rootCertFile)
	if err != nil {
		indicateInvalidBootstrapConfig(getconfigCtx)
		return
	}
	if devConfig == nil {
		// File absent — nothing to do.
		return
	}
	retVal := inhaleDeviceConfig(getconfigCtx, devConfig, fromBootstrap)
	switch retVal {
	case configOK:
		log.Notice("Bootstrap config was applied")
	case invalidConfig:
		log.Error("Bootstrap config is invalid")
	case obsoleteConfig:
		log.Error("Bootstrap config is obsolete")
	}
}

// validateBootstrapConfig reads and cryptographically validates a bootstrap
// config file. Returns the parsed EdgeDevConfig on success, nil with a non-nil
// error if the file exists but is invalid, or nil with a nil error if the file
// is absent (nothing to do).
func validateBootstrapConfig(bootstrapFile, rootCertFile string) (*zconfig.EdgeDevConfig, error) {
	if !fileutils.FileExists(log, bootstrapFile) {
		return nil, nil
	}

	contents, err := os.ReadFile(bootstrapFile)
	if err != nil {
		log.Errorf("Failed to read bootstrap config: %v", err)
		return nil, err
	}

	bootstrap := zconfig.BootstrapConfig{}
	if err = proto.Unmarshal(contents, &bootstrap); err != nil {
		log.Errorf("Failed to unmarshal bootstrap config: %v", err)
		return nil, err
	}

	rootCertPEM, err := os.ReadFile(rootCertFile)
	if err != nil {
		log.Errorf("Failed to read root certificate for bootstrap config: %v", err)
		return nil, err
	}

	tmpCtrlClient := controllerconn.NewClient(log, controllerconn.ClientOptions{})
	sigCertBytes, err := controllerconn.VerifyLeavesCertChainWithRootPEM(log, bootstrap.ControllerCerts, false, rootCertPEM)
	if err != nil {
		log.Errorf("Controller cert chain verification failed for bootstrap config: %v", err)
		return nil, err
	}

	if err = tmpCtrlClient.StoreServerSigningCert(sigCertBytes); err != nil {
		log.Errorf("Failed to load signing server cert from bootstrap config: %v", err)
		return nil, err
	}
	if _, err = tmpCtrlClient.VerifyAuthContainer(bootstrap.SignedConfig); err != nil {
		log.Errorf("Signature verification failed for bootstrap config: %v", err)
		return nil, err
	}

	payload := bootstrap.SignedConfig.GetProtectedPayload().GetPayload()
	if payload == nil {
		err = fmt.Errorf("bootstrap config payload is nil")
		log.Error(err)
		return nil, err
	}
	devConfig := zconfig.EdgeDevConfig{}
	if err = proto.Unmarshal(payload, &devConfig); err != nil {
		log.Errorf("Failed to unmarshal bootstrap config payload: %v", err)
		return nil, err
	}
	return &devConfig, nil
}

func indicateInvalidBootstrapConfig(getconfigCtx *getconfigContext) {
	utils.UpdateLedManagerConfig(log, types.LedBlinkInvalidBootstrapConfig)
	getconfigCtx.ledBlinkCount = types.LedBlinkInvalidBootstrapConfig
}

// loadGlobalConfig loads /config/GlobalConfig and/or
// /config/authorized_keys at boot. Precedence:
//   - GlobalConfig present: authoritative, even with empty
//     debug.enable.ssh; authorized_keys is ignored.
//   - GlobalConfig missing: fall back to authorized_keys as the
//     bootstrap-SSH source on un-onboarded devices.
//   - Neither present: nothing to load.
//
// Returns true iff zedagentCtx.globalConfig was overwritten; the
// caller publishes it in that case. Re-runs on every boot; content
// is not persisted to /persist. Once /persist/checkpoint/lastconfig
// exists the caller skips this.
func loadGlobalConfig(getconfigCtx *getconfigContext) bool {
	return loadGlobalConfigImpl(getconfigCtx, types.ImportGlobalConfigFile, types.BaseAuthorizedKeysFile)
}

// loadGlobalConfigImpl is the testable core of loadGlobalConfig
// with explicit file paths.
func loadGlobalConfigImpl(getconfigCtx *getconfigContext, globalConfigFile, authorizedKeysFile string) bool {
	globalConfigExists := fileutils.FileExists(log, globalConfigFile)
	authKeysExists := fileutils.FileExists(log, authorizedKeysFile)
	if !globalConfigExists && !authKeysExists {
		return false
	}

	newConfigPtr := types.DefaultConfigItemValueMap()

	if globalConfigExists {
		contents, err := os.ReadFile(globalConfigFile)
		if err != nil {
			log.Errorf("Failed to read global config: %v", err)
			return false
		}
		var config types.ConfigItemValueMap
		if err := json.Unmarshal(contents, &config); err != nil {
			log.Errorf("Could not unmarshall data in file %s: %s",
				globalConfigFile, err)
			return false
		}
		log.Noticef("/config/GlobalConfig contains: %v", config)
		newConfigPtr.UpdateItemValues(&config)
		if authKeysExists {
			log.Noticef("Ignoring %s: GlobalConfig is authoritative",
				authorizedKeysFile)
		}
	} else {
		// Bootstrap-SSH path: only authorized_keys, no GlobalConfig.
		keyData, keyDataValid := readAuthorizedKeys(authorizedKeysFile)
		if len(keyData) == 0 || !keyDataValid {
			return false
		}
		log.Noticef("Loaded bootstrap SSH keys from %s: %v",
			authorizedKeysFile, keyData)
		newConfigPtr.SetGlobalValueString(types.SSHAuthorizedKeys, keyData)
	}

	getconfigCtx.zedagentCtx.globalConfig = *newConfigPtr
	return true
}

func readAuthorizedKeys(filename string) (string, bool) {
	if !fileutils.FileExists(log, filename) {
		return "", false
	}

	fileDesc, err := os.Open(filename)
	if err != nil {
		log.Warnf("readAuthorizedKeys: File (%s) open error: %s", filename, err)
		return "", false
	}
	defer fileDesc.Close()

	// Collect keys and join them with newlines. sshd requires one key
	// per line, so the separator must be preserved: concatenating the
	// keys directly would mash them into a single invalid line.
	var keys []string
	scanner := bufio.NewScanner(fileDesc)
	for scanner.Scan() {
		// bufio.Scanner strips the trailing newline (and a trailing
		// "\r"), and yields the final line even without a trailing
		// newline.
		line := scanner.Text()

		// Skip comments and blank lines.
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keys = append(keys, line)
	}
	if err := scanner.Err(); err != nil {
		log.Errorf("readAuthorizedKeys: scan (%s) error: %s", filename, err)
		return "", false
	}
	keyData := strings.Join(keys, "\n")
	if len(keyData) != 0 {
		return keyData, true
	}
	return keyData, false
}

func initZedcloudContext(getconfigCtx *getconfigContext,
	networkSendTimeoutSecs, networkDialTimeoutSecs uint32,
	agentMetrics *controllerconn.AgentMetrics) *controllerconn.Client {

	// get the server name
	var bytes []byte
	var err error
	for len(bytes) == 0 {
		bytes, err = os.ReadFile(types.ServerFileName)
		if err != nil {
			log.Error(err)
			time.Sleep(10 * time.Second)
		} else if len(bytes) == 0 {
			log.Warnf("Empty %s file - waiting for it",
				types.ServerFileName)
			time.Sleep(10 * time.Second)
		}
	}
	serverNameAndPort = strings.TrimSpace(string(bytes))

	lclCtrlClient := controllerconn.NewClient(log, controllerconn.ClientOptions{
		DeviceNetworkStatus: deviceNetworkStatus,
		NetworkSendTimeout:  time.Duration(networkSendTimeoutSecs) * time.Second,
		NetworkDialTimeout:  time.Duration(networkDialTimeoutSecs) * time.Second,
		AgentMetrics:        agentMetrics,
		DevSerial:           hardware.GetProductSerial(log),
		DevSoftSerial:       hardware.GetSoftSerial(log),
		DevUUID:             devUUID,
		AgentName:           agentName,
		// Enable all net traces but packet capture, which is already covered
		// by NIM (for the ping request).
		NetTraceOpts: []nettrace.TraceOpt{
			&nettrace.WithLogging{
				CustomLogger: &base.LogrusWrapper{Log: log},
			},
			&nettrace.WithConntrack{},
			&nettrace.WithSockTrace{},
			&nettrace.WithDNSQueryTrace{},
			&nettrace.WithHTTPReqTrace{
				// Hide secrets stored inside values of header fields.
				HeaderFields: nettrace.HdrFieldsOptValueLenOnly,
			},
		},
	})

	log.Functionf("Configure Get Device Serial %s, Soft Serial %s",
		lclCtrlClient.DevSerial, lclCtrlClient.DevSoftSerial)

	// XXX need to redo this since the root certificates can change
	err = lclCtrlClient.UpdateTLSConfig(nil)
	if err != nil {
		log.Fatal(err)
	}
	return lclCtrlClient
}

// Run a periodic fetch of the config
func configTimerTask(getconfigCtx *getconfigContext, handleChannel chan interface{}) {
	ctx := getconfigCtx.zedagentCtx
	iteration := 0
	withNetTracing := traceNextConfigReq(ctx)
	retVal, tracedReqs := getLatestConfig(getconfigCtx, iteration, withNetTracing)
	if getconfigCtx.configProcessingRV != retVal {
		getconfigCtx.configProcessingRV = retVal
		triggerPublishDevInfo(ctx)
	}
	publishZedAgentStatus(getconfigCtx)
	if withNetTracing {
		publishConfigNetdump(ctx, retVal, tracedReqs)
	}

	configInterval := ctx.globalConfig.GlobalValueInt(types.ConfigInterval)
	interval := time.Duration(configInterval) * time.Second
	maxInterval := float64(interval)
	minInterval := maxInterval * 0.3
	ticker := flextimer.NewRangeTicker(time.Duration(minInterval),
		time.Duration(maxInterval))
	// Return handle to caller
	handleChannel <- ticker

	// ticker for periodical info publish when no real change
	devInfoInterval := ctx.globalConfig.GlobalValueInt(types.DevInfoInterval)
	interval2 := time.Duration(devInfoInterval) * time.Second
	max2 := float64(interval2) * 1.2
	min2 := float64(interval2) * 0.8
	tickerInfo := flextimer.NewRangeTicker(time.Duration(min2),
		time.Duration(max2))

	wdName := agentName + "config"

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(25 * time.Second)
	ctx.ps.StillRunning(wdName, warningTime, errorTime)
	ctx.ps.RegisterFileWatchdog(wdName)

	for {
		select {
		case <-ticker.C:
			start := time.Now()
			iteration++
			withNetTracing = traceNextConfigReq(ctx)
			retVal, tracedReqs = getLatestConfig(
				getconfigCtx, iteration, withNetTracing)
			if getconfigCtx.configProcessingRV != retVal {
				getconfigCtx.configProcessingRV = retVal
				triggerPublishDevInfo(ctx)
			}
			ctx.ps.CheckMaxTimeTopic(wdName, "getLastestConfig", start,
				warningTime, errorTime)
			publishZedAgentStatus(getconfigCtx)
			if withNetTracing {
				publishConfigNetdump(ctx, retVal, tracedReqs)
			}

		case <-tickerInfo.C:
			start := time.Now()
			triggerPublishDevInfo(ctx)
			ctx.ps.CheckMaxTimeTopic(wdName, "publishInfoTimer", start,
				warningTime, errorTime)

		case <-stillRunning.C:
			if getconfigCtx.configProcessingRV != configOK {
				log.Noticef("config processing flag is not OK: %s", getconfigCtx.configProcessingRV)
			}
			if ctx.publishedEdgeNodeCerts && !ctx.publishedAttestEscrow {
				log.Warning("Not yet published AttestEscrow")
			}
		}
		// Have we been running for 10 minutes and not yet saved
		// a backup of the config since the last config change
		if getconfigCtx.lastConfigChange.After(getconfigCtx.lastConfigBackup) {
			diff := getconfigCtx.lastConfigChange.Sub(getconfigCtx.lastConfigBackup)
			if diff/time.Second > time.Duration(ctx.globalConfig.GlobalValueInt(types.MintimeUpdateSuccess)) {
				log.Noticef("Time for a config backup; previous was at %v diff %v",
					getconfigCtx.lastConfigBackup, diff)
				backupSavedConfig()
				getconfigCtx.lastConfigBackup = time.Now()
			}
		}
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
	}
}

func triggerGetConfig(tickerHandle interface{}) {
	log.Functionf("triggerGetConfig()")
	flextimer.TickNow(tickerHandle)
}

// Called when globalConfig changes
// Assumes the caller has verifier that the interval has changed
func updateConfigTimer(configInterval uint32, tickerHandle interface{}) {

	if tickerHandle == nil {
		// Happens if we have a GlobalConfig setting in /persist/
		log.Warnf("updateConfigTimer: no configTickerHandle yet")
		return
	}
	interval := time.Duration(configInterval) * time.Second
	log.Functionf("updateConfigTimer() change to %v", interval)
	maxInterval := float64(interval)
	minInterval := maxInterval * 0.3
	flextimer.UpdateRangeTicker(tickerHandle,
		time.Duration(minInterval), time.Duration(maxInterval))
	// Force an immediate timeout since timer could have decreased
	flextimer.TickNow(tickerHandle)
}

// updateTaskTimer updates the given tickerHandle to use a new interval based on configInterval.
// It adjusts the ticker's range and triggers an immediate tick to ensure the new interval takes effect promptly.
func updateTaskTimer(configInterval uint32, tickerHandle interface{}) {

	if tickerHandle == nil {
		// Happens if the tickerHandle has not been initialized yet.
		log.Warnf("updateConfigTimer: no tickerHandle yet")
		return
	}
	interval := time.Duration(configInterval) * time.Second
	log.Functionf("updateTaskTimer() change to %v", interval)
	maxInterval := float64(interval)
	minInterval := maxInterval * 0.3
	// Update the ticker to use the new interval range.
	flextimer.UpdateRangeTicker(tickerHandle,
		time.Duration(minInterval), time.Duration(maxInterval))
	// Force an immediate tick in case the interval was decreased.
	flextimer.TickNow(tickerHandle)
}

func decryptAuthContainer(getconfigCtx *getconfigContext, sendRV *controllerconn.SendRetval) error {
	if ctrlClient == nil {
		log.Fatal("nil ctrlClient in decryptAuthContainer")
	}
	decryptCtx := &cipher.DecryptCipherContext{
		Log:                  log,
		AgentName:            agentName,
		PubSubControllerCert: getconfigCtx.pubControllerCert,
		PubSubEdgeNodeCert:   getconfigCtx.zedagentCtx.subEdgeNodeCert,
	}
	sm := &zauth.AuthContainer{}
	err := proto.Unmarshal(sendRV.RespContents, sm)
	if err != nil {
		return err
	}
	cipherBlock := sm.GetCipherData()
	if cipherBlock == nil {
		// Nothing encrypted, nothing to do
		return nil
	}
	// Verify auth container header and propagate the certificate
	// errors to the caller by updating the retval status. That is
	// utterly important that a caller schedules certs update in
	// that case.
	status, err := ctrlClient.VerifyAuthContainerHeader(sm)
	if err != nil {
		sendRV.Status = status
		return err
	}
	cipherContext := sm.GetCipherContext()
	if cipherContext == nil {
		err := errors.New("cipher context is undefined\n")
		return err
	}
	if len(cipherBlock.CipherData) == 0 ||
		len(cipherBlock.CipherContextId) == 0 {
		err := errors.New("cipher block data or context id are incorrect\n")
		return err
	}
	if cipherContext.ContextId != cipherBlock.CipherContextId {
		err := errors.New("cipher context ids do not match\n")
		return err
	}
	cipherCtx := &types.CipherContext{
		ContextID:          cipherContext.GetContextId(),
		HashScheme:         cipherContext.GetHashScheme(),
		KeyExchangeScheme:  cipherContext.GetKeyExchangeScheme(),
		EncryptionScheme:   cipherContext.GetEncryptionScheme(),
		DeviceCertHash:     cipherContext.GetDeviceCertHash(),
		ControllerCertHash: cipherContext.GetControllerCertHash(),
	}
	cipherBlockSt := types.CipherBlockStatus{
		// No unique key is needed here, because this status is never published
		CipherBlockID:   "cipher-block",
		CipherContextID: cipherBlock.GetCipherContextId(),
		InitialValue:    cipherBlock.GetInitialValue(),
		CipherData:      cipherBlock.GetCipherData(),
		ClearTextHash:   cipherBlock.GetClearTextSha256(),
		CipherContext:   cipherCtx,
		IsCipher:        true,
	}
	clearBytes, err := cipher.DecryptCipherBlock(decryptCtx, cipherBlockSt)
	if err != nil {
		return err
	}

	// Restore payload with decrypted bytes
	sm.ProtectedPayload = &zauth.AuthBody{
		Payload: clearBytes,
	}
	sm.CipherContext = nil
	sm.CipherData = nil

	bytes, err := proto.Marshal(sm)
	if err != nil {
		return err
	}

	// Restore contents
	sendRV.RespContents = bytes

	return nil
}

// Start by trying the all the free management ports and then all the non-free
// until one succeeds in communicating with the cloud.
// We use the iteration argument to start at a different point each time.
// Returns the configProcessingRetval and the traced requests if any.
func requestConfigByURL(getconfigCtx *getconfigContext, url string,
	isCompoundConfig bool, iteration int, withNetTracing, expectNoConn bool) (
	configProcessingRetval, []netdump.TracedNetRequest) {

	if ctrlClient == nil {
		log.Fatal("nil ctrlClient in requestConfigByURL")
	}

	log.Tracef("getLatestConfig(%s, %d)", url, iteration)
	ctx := getconfigCtx.zedagentCtx
	// except http.StatusForbidden(which returns error
	// irrespective of bailOnHTTPErr)
	getconfigCtx.configGetStatus = types.ConfigGetFail
	b, err := generateConfigRequest(getconfigCtx, isCompoundConfig)
	if err != nil {
		log.Fatal(err)
	}
	buf := bytes.NewBuffer(b)
	ctxWork, cancel := ctrlClient.GetContextForAllIntfFunctions()
	defer cancel()
	rv, err := ctrlClient.SendOnAllIntf(ctxWork, url, buf,
		controllerconn.RequestOptions{
			WithNetTracing: withNetTracing,
			NetTraceFolder: types.NetTraceFolder,
			// For 4xx and 5xx HTTP errors we try other interfaces
			// except http.StatusForbidden(which returns error
			// irrespective of bailOnHTTPErr)
			BailOnHTTPErr: false,
			Iteration:     iteration,
			SuppressLogs:  expectNoConn,
			DSCP:          getconfigCtx.zedagentCtx.mgmtDSCP(),
		})
	if err != nil {
		newCount := types.LedBlinkConnectingToController
		switch rv.Status {
		case types.SenderStatusUpgrade:
			log.Functionf("getLatestConfig : Controller upgrade in progress")
		case types.SenderStatusRefused:
			log.Functionf("getLatestConfig : Controller returned ECONNREFUSED")
		case types.SenderStatusCertInvalid:
			log.Warnf("getLatestConfig : Controller certificate invalid time")
		case types.SenderStatusCertMiss:
			log.Warnf("getLatestConfig : Controller certificate miss")
		case types.SenderStatusNotFound:
			log.Noticef("getLatestConfig : Device deleted in controller?")
		case types.SenderStatusForbidden:
			log.Warnf("getLatestConfig : Device integrity token mismatch")
		default:
			if !expectNoConn {
				log.Errorf("getLatestConfig  failed: %s", err)
			}
		}
		switch rv.Status {
		case types.SenderStatusCertInvalid:
			// trigger to acquire new controller certs from cloud
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
			fallthrough
		case types.SenderStatusUpgrade, types.SenderStatusRefused, types.SenderStatusNotFound:
			newCount = types.LedBlinkConnectedToController // Almost connected to controller!
			// Don't treat as upgrade failure
			if getconfigCtx.updateInprogress {
				log.Warnf("remoteTemporaryFailure don't fail update")
				getconfigCtx.configGetStatus = types.ConfigGetTemporaryFail
			}
		case types.SenderStatusCertMiss:
			// trigger to acquire new controller certs from cloud
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		}
		if getconfigCtx.ledBlinkCount == types.LedBlinkOnboarded {
			// Inform ledmanager about loss of config from cloud
			utils.UpdateLedManagerConfig(log, newCount)
			getconfigCtx.ledBlinkCount = newCount
		}
		if rv.Status == types.SenderStatusNotFound {
			potentialUUIDUpdate(getconfigCtx)
		}
		if rv.Status == types.SenderStatusForbidden &&
			ctx.attestationTryCount > 0 {
			log.Errorf("Config request is forbidden, triggering attestation again")
			_ = restartAttestation(ctx)
			if getconfigCtx.updateInprogress {
				log.Warnf("updateInprogress=true,resp.StatusCode=Forbidden, so marking ConfigGetTemporaryFail")
				getconfigCtx.configGetStatus = types.ConfigGetTemporaryFail
			}
		}

		if !getconfigCtx.readSavedConfig && !getconfigCtx.configReceived {
			// If we didn't yet get a config, then look for a file with
			// a previous checkpoint of the config.
			// If the reason we are booting is due to an earlier
			// crash (panic, watchdog) then we do not ingest the last
			// configuration but the most recent config which
			// did not result in a crash, which we most likely
			// have in the backup checkpointed config.
			// Once we connect to the controller we will use its
			// config.
			// Together these avoid reboot loops since the controller
			// can be used to enable the local keyboard etc for
			// debugging purposes.
			confName := "lastconfig"
			fellBackToBackup := false
			if !ctx.bootReason.StartWithSavedConfig() {
				log.Warnf("Use backup config due to boot reason %s",
					ctx.bootReason.String())
				confName = "lastconfig.bak"
			}
			var err error
			var config *zconfig.EdgeDevConfig
			var ts time.Time
			for {
				config, ts, err = readSavedProtoMessageConfig(
					ctrlClient, url, confName)
				if err == nil {
					break
				}
				log.Errorf("getconfig %s: %v", confName, err)
				if confName == "lastconfig" {
					confName = "lastconfig.bak"
					fellBackToBackup = true
					continue
				}
				return invalidConfig, rv.TracedReqs
			}
			if config != nil {
				log.Noticef("Using saved config %s dated %s",
					confName, ts.Format(time.RFC3339Nano))

				// We fell back to lastconfig.bak and it is valid. If the
				// primary lastconfig is corrupt (does not decode), restore it
				// from the backup so a later backupSavedConfig() does not clone
				// the corrupt primary over the good backup, which would leave
				// no valid config to fall back to on the next boot. Only a
				// decode failure counts as corruption: a primary that decodes
				// but failed verification (e.g. controllercerts not loaded yet)
				// is intact and must be left alone.
				if fellBackToBackup && !isSavedConfigDecodable(ctrlClient, "lastconfig") {
					log.Warnf("Restoring corrupt lastconfig from lastconfig.bak")
					persist.CloneContentAndTimes(log, "lastconfig.bak", "lastconfig")
				}

				cfgRetval := inhaleDeviceConfig(getconfigCtx, config, savedConfig)
				if cfgRetval != configOK {
					log.Errorf("inhaleDeviceConfig failed: %d", cfgRetval)
					return cfgRetval, rv.TracedReqs
				}

				getconfigCtx.readSavedConfig = true
				getconfigCtx.configGetStatus = types.ConfigGetReadSaved
				getconfigCtx.lastConfigChange = time.Now()
				return configOK, rv.TracedReqs
			}
		}
		publishZedAgentStatus(getconfigCtx)
		return configReqFailed, rv.TracedReqs
	}

	if rv.HTTPResp.StatusCode == http.StatusNotModified {
		log.Tracef("StatusNotModified len %d", len(rv.RespContents))
		// Inform ledmanager about config received from cloud
		utils.UpdateLedManagerConfig(log, types.LedBlinkOnboarded)
		getconfigCtx.ledBlinkCount = types.LedBlinkOnboarded

		if !getconfigCtx.configReceived {
			getconfigCtx.configReceived = true
		}
		getconfigCtx.configGetStatus = types.ConfigGetSuccess
		publishZedAgentStatus(getconfigCtx)

		log.Tracef("Configuration from zedcloud is unchanged")
		return configOK, rv.TracedReqs
	}

	if err := controllerconn.ValidateProtoContentType(rv.HTTPResp); err != nil {
		log.Errorln("validateProtoMessage: ", err)
		// Inform ledmanager about controller connectivity
		utils.UpdateLedManagerConfig(log, types.LedBlinkConnectedToController)
		getconfigCtx.ledBlinkCount = types.LedBlinkConnectedToController
		publishZedAgentStatus(getconfigCtx)
		return invalidConfig, rv.TracedReqs
	}

	var compoundConfig zconfig.CompoundEdgeDevConfig
	if isCompoundConfig {
		// Parse compound config and update the rv.RespContents with
		// auth container stream for further processing
		err = parseCompoundDeviceConfig(getconfigCtx, &rv, &compoundConfig)
		if err != nil {
			log.Errorln("parseCompoundDeviceConfig: ", err)
			// Inform ledmanager about controller connectivity
			utils.UpdateLedManagerConfig(log, types.LedBlinkConnectedToController)
			getconfigCtx.ledBlinkCount = types.LedBlinkConnectedToController
			publishZedAgentStatus(getconfigCtx)
			return invalidConfig, rv.TracedReqs
		}
		// Decrypts auth container envelope if it is encrypted
		err = decryptAuthContainer(getconfigCtx, &rv)
		if err != nil {
			log.Errorf("decryptAuthContainer: %s", err)
		}
	}

	// Copy of retval with auth container stream
	var authWrappedRV controllerconn.SendRetval

	if err == nil {
		// Success path for both cases: generic config or compound decrypted
		// config. Store auth container stream for further saving it into the
		// file.
		authWrappedRV = rv
		err = ctrlClient.RemoveAndVerifyAuthContainer(&rv, false)
		if err != nil {
			log.Errorf("RemoveAndVerifyAuthContainer: %s", err)
		}
	}
	certChainBytes := ctrlClient.GetCertChainBytes()
	if certChainBytes != nil {
		changed, err := parsePublishControllerCerts(ctx, certChainBytes)
		if err != nil {
			log.Errorf("parsePublishControllerCerts: %v", err)
		} else if changed {
			log.Notice("parsePublishControllerCerts: updated certs")
		}
	}
	if err != nil {
		// Handles decrypt or verification error
		switch rv.Status {
		case types.SenderStatusCertMiss, types.SenderStatusCertInvalid:
			// trigger to acquire new controller certs from cloud
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		}
		// Inform ledmanager about problem
		utils.UpdateLedManagerConfig(log, types.LedBlinkInvalidAuthContainer)
		getconfigCtx.ledBlinkCount = types.LedBlinkInvalidAuthContainer
		publishZedAgentStatus(getconfigCtx)
		return invalidConfig, rv.TracedReqs
	}

	changed, config, err := readConfigResponseProtoMessage(rv.HTTPResp, rv.RespContents)
	if err != nil {
		log.Errorln("readConfigResponseProtoMessage: ", err)
		// Inform ledmanager about controller connectivity
		utils.UpdateLedManagerConfig(log, types.LedBlinkConnectedToController)
		getconfigCtx.ledBlinkCount = types.LedBlinkConnectedToController
		publishZedAgentStatus(getconfigCtx)
		return invalidConfig, rv.TracedReqs
	}

	configurationSource := fromController
	if isCompoundConfig {
		configurationSource = fromLOC
	}

	cfgRetval := configOK
	if !changed {
		log.Tracef("Configuration from zedcloud is unchanged")
		// A matching hash is a successful poll, not a failed one. This
		// function sets ConfigGetFail pessimistically before the request,
		// so every success path has to clear it; skipping that here left
		// a healthy device reporting ConfigGetFail to every
		// ZedAgentStatus subscriber for as long as its config held still.
		getconfigCtx.configGetStatus = types.ConfigGetSuccess
		goto cfgReceived
	}

	cfgRetval = inhaleDeviceConfig(getconfigCtx, config, configurationSource)
	if cfgRetval != configOK {
		log.Warnf("inhaleDeviceConfig failed or skipped: %s", cfgRetval.String())
		// Even if we skip processing the config (e.g. due to BaseOS activation),
		// we still need to persist the received proto message. Otherwise the
		// on-disk lastconfig remains stale, and after reboot EVE will reload
		// the old config, potentially triggering unwanted BaseOS downloads
		// or downgrades. Saving it here ensures the checkpoint is always up
		// to date, even when we intentionally skip applying it right away.
		// We do not update lastConfigChange since we do not want to
		// assume this received and unapplied config is not the source
		// of problems.
		if cfgRetval.isSkip() {
			log.Trace("Skipping config processing, but saving received config")
			saveReceivedProtoMessage(authWrappedRV.RespContents)
		}
		return cfgRetval, rv.TracedReqs
	}

	// Inform ledmanager about config received from cloud
	utils.UpdateLedManagerConfig(log, types.LedBlinkOnboarded)
	getconfigCtx.ledBlinkCount = types.LedBlinkOnboarded

	getconfigCtx.configGetStatus = types.ConfigGetSuccess
	getconfigCtx.lastConfigChange = time.Now()
	publishZedAgentStatus(getconfigCtx)

	// Save configuration wrapped in AuthContainer.
	saveReceivedProtoMessage(authWrappedRV.RespContents)

cfgReceived:
	getconfigCtx.configReceived = true

	if isCompoundConfig {
		// No errors are propagated up to the caller, the main
		// config was applied successfully, all possible errors
		// from the auxiliary members from the compound config
		// are ignored.
		getconfigCtx.localCmdAgent.ProcessLocalCommandsFromLoc(&compoundConfig)
		// Acknowledge the config has been processed
		getconfigCtx.compoundConfLastTimestamp = compoundConfig.Timestamp
	}

	return configOK, rv.TracedReqs
}

// Returns true if attempt to get a configuration has failed, but initial
// configuration was received (either from the controller, either successfully
// read from the file)
func needRequestLocConfig(getconfigCtx *getconfigContext,
	rv configProcessingRetval) bool {
	return rv != configOK &&
		getconfigCtx.locConfig != nil &&
		getconfigCtx.locConfig.LocURL != ""
}

// forgetConfigHashOnLeavingMaintenanceMode discards the remembered config hash once
// the device has left maintenance mode, so the next request fetches the configuration
// in full. parseConfig applied nothing while maintenance mode was set, yet the hash was
// already recorded and the controller answers "not modified" while it matches; the local
// reasons are lifted by nodeagent rather than by a configuration change, so nothing else
// re-drives the dropped configuration.
func forgetConfigHashOnLeavingMaintenanceMode(getconfigCtx *getconfigContext) {
	maintenanceMode := getconfigCtx.zedagentCtx.maintenanceMode
	if prevMaintenanceMode && !maintenanceMode {
		log.Notice("Left maintenance mode; re-reading the configuration")
		prevConfigHash = ""
	}
	prevMaintenanceMode = maintenanceMode
}

func getLatestConfig(getconfigCtx *getconfigContext, iteration int,
	withNetTracing bool) (configProcessingRetval, []netdump.TracedNetRequest) {

	if ctrlClient == nil {
		log.Fatal("nil ctrlClient in getLatestConfig")
	}
	forgetConfigHashOnLeavingMaintenanceMode(getconfigCtx)
	url := controllerconn.URLPathString(serverNameAndPort,
		devUUID, "config")

	rv, tracedReqs := requestConfigByURL(getconfigCtx, url, false,
		iteration, withNetTracing, getconfigCtx.zedagentCtx.airgapMode)

	// Request configuration from the LOC
	if needRequestLocConfig(getconfigCtx, rv) {
		locURL := getconfigCtx.locConfig.LocURL
		url = controllerconn.URLPathString(locURL,
			devUUID, "compound-config")

		// send DeviceInfoMsg to inform LOC about device name, enterprise and project
		// send it regularly in case LOC exits (f.e. crash), as the LOC is expected
		// in to be in the local network, the traffic is negligible
		getconfigCtx.zedagentCtx.triggerDeviceInfo <- LOCDest

		// Request compound config, if LOC configuration is outdated, then we
		// get @obsoleteConfig return value (see parseConfig() for details)
		// and we repeat on the next fetch attempt
		rv, tracedReqs = requestConfigByURL(getconfigCtx, url, true,
			iteration, withNetTracing, false)
	}

	return rv, tracedReqs
}

func saveReceivedProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lastconfig", contents)
	// Ensure a lastconfig.bak fallback exists from the very first save.
	// Otherwise it is only created by backupSavedConfig() after
	// MintimeUpdateSuccess, so a /persist recreate or corruption before then
	// leaves no known-good config to fall back to (the restore path keeps a
	// truncated/corrupt lastconfig, since it has no per-type validator).
	// backupSavedConfig() still refreshes it as the proven-good rollback copy.
	if !persist.ExistsSavedConfig(log, "lastconfig.bak") {
		persist.CloneContentAndTimes(log, "lastconfig", "lastconfig.bak")
	}
}

// This is called after types.MintimeUpdateSuccess
// Make sure we have a backup of a config that was successful.
// This backup used if we have a crash which might potentially be caused
// by a newer config.
func backupSavedConfig() {
	persist.CloneContentAndTimes(log, "lastconfig", "lastconfig.bak")
}

// XXX for debug we track these
func saveSentMetricsProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lastmetrics", contents)
}

// XXX for debug we track these
func saveSentHardwareHealthProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lasthardwarehealth", contents)
}

// XXX for debug we track these
func saveSentDeviceInfoProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lastdeviceinfo", contents)
}

// XXX for debug we track these
func saveSentHardwareInventoryProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lasthardwareinventory", contents)
}

// XXX for debug we track these
func saveSentAppInfoProtoMessage(contents []byte) {
	persist.SaveConfig(log, "lastappinfo", contents)
}

// isSavedConfigDecodable reports whether the checkpointed config file (e.g.
// "lastconfig") decodes structurally: the auth envelope unmarshals and its
// payload unmarshals as a ConfigResponse. Verification is intentionally
// skipped, so this distinguishes a corrupt/truncated/missing file (returns
// false) from an intact file that merely fails verification -- for example
// when controllercerts are not loaded yet, or the signing chain has expired
// (returns true). Only the former is safe to restore from a backup.
func isSavedConfigDecodable(ctrlClient *controllerconn.Client, filename string) bool {
	contents, _, err := persist.ReadSavedConfig(log, filename)
	if err != nil || len(contents) == 0 {
		return false
	}
	sendRV := controllerconn.SendRetval{RespContents: contents}
	if err := ctrlClient.RemoveAndVerifyAuthContainer(&sendRV, true); err != nil {
		return false
	}
	if err := proto.Unmarshal(sendRV.RespContents, &zconfig.ConfigResponse{}); err != nil {
		return false
	}
	return true
}

// If the file exists then read the config, and return is modify time
// mtime is returned for callers pleasure
func readSavedProtoMessageConfig(ctrlClient *controllerconn.Client, URL string,
	filename string) (*zconfig.EdgeDevConfig, time.Time, error) {
	if ctrlClient == nil {
		log.Fatal("nil ctrlClient in readSaveProtoMessageConfig")
	}
	contents, ts, err := persist.ReadSavedConfig(log, filename)
	if err != nil {
		log.Errorln("readSavedProtoMessageConfig", err)
		return nil, ts, err
	}
	restoredSendRV := controllerconn.SendRetval{
		ReqURL:       URL,
		RespContents: contents,
		// Other fields are not needed to restore for RemoveAndVerifyAuthContainer().
	}
	err = ctrlClient.RemoveAndVerifyAuthContainer(&restoredSendRV, false)
	if err != nil {
		log.Errorf("RemoveAndVerifyAuthContainer failed: %s", err)
		return nil, ts, err
	}
	var configResponse = &zconfig.ConfigResponse{}
	err = proto.Unmarshal(restoredSendRV.RespContents, configResponse)
	if err != nil {
		log.Errorf("readSavedProtoMessageConfig Unmarshalling failed: %v",
			err)
		return nil, ts, err
	}
	config := configResponse.GetConfig()
	return config, ts, nil
}

// The most recent config hash we received. Starts empty
var prevConfigHash string

// Value of zedagentContext.maintenanceMode as last seen by the config goroutine, which
// is the only one to touch this and prevConfigHash, so neither needs a lock. Other
// goroutines change maintenanceMode itself, hence sampling it here rather than acting
// where it is set.
var prevMaintenanceMode bool

func generateConfigRequest(getconfigCtx *getconfigContext, isCompoundConfig bool) (
	[]byte, error) {
	log.Tracef("generateConfigRequest() sending hash %s", prevConfigHash)
	configRequest := &zconfig.ConfigRequest{
		ConfigHash: prevConfigHash,
	}
	//Populate integrity token if there is one available
	iToken, err := readIntegrityToken()
	if err == nil {
		configRequest.IntegrityToken = iToken
	}
	var b []byte
	if isCompoundConfig {
		compoundRequest := &zconfig.CompoundEdgeDevConfigRequest{
			LastCmdTimestamp: getconfigCtx.compoundConfLastTimestamp,
			CfgReq:           configRequest,
		}
		b, err = proto.Marshal(compoundRequest)
	} else {
		b, err = proto.Marshal(configRequest)
	}
	if err != nil {
		log.Errorln(err)
		return nil, err
	}
	return b, nil
}

// Returns changed, config, error. The changed is based the ConfigRequest vs
// the ConfigResponse hash
func readConfigResponseProtoMessage(resp *http.Response, contents []byte) (bool, *zconfig.EdgeDevConfig, error) {

	var configResponse = &zconfig.ConfigResponse{}
	err := proto.Unmarshal(contents, configResponse)
	if err != nil {
		log.Errorf("Unmarshalling failed: %v", err)
		return false, nil, err
	}
	hash := configResponse.GetConfigHash()
	if hash == prevConfigHash {
		log.Tracef("Same ConfigHash %s len %d", hash, len(contents))
		return false, nil, nil
	}
	log.Tracef("Change in ConfigHash from %s to %s", prevConfigHash, hash)
	prevConfigHash = hash
	config := configResponse.GetConfig()
	return true, config, nil
}

func inhaleDeviceConfig(getconfigCtx *getconfigContext, config *zconfig.EdgeDevConfig,
	source configSource) configProcessingRetval {
	log.Tracef("Inhaling config")

	// if they match return
	var devID = &zconfig.UUIDandVersion{}

	devID = config.GetId()
	if devID != nil {
		id, err := uuid.FromString(devID.Uuid)
		if err != nil {
			log.Errorf("Invalid UUID %s from cloud: %s",
				devID.Uuid, err)
			return invalidConfig
		}
		if devUUID == nilUUID && id != devUUID &&
			!(source == fromBootstrap || source == civmOnly) {
			log.Warnf("Device UUID changed from %s to %s",
				devUUID.String(), id.String())
			potentialUUIDUpdate(getconfigCtx)
			return invalidConfig
		}
		newControllerEpoch := config.GetControllerEpoch()
		if controllerEpoch != newControllerEpoch {
			log.Noticef("Controller epoch changed from %d to %d", controllerEpoch, newControllerEpoch)
			controllerEpoch = newControllerEpoch
			// Too early to do this from initializeConfigItemValueMap
			// since zedagent is not fully initialized.
			if source != civmOnly {
				triggerPublishAllInfo(getconfigCtx.zedagentCtx, AllDest)
			}
		}
	}

	// add new BaseOS/App instances; returns configProcessingSkipFlagReboot
	return parseConfig(getconfigCtx, config, source)
}

func parseCompoundDeviceConfig(getconfigCtx *getconfigContext,
	rv *controllerconn.SendRetval,
	compoundConfig *zconfig.CompoundEdgeDevConfig) error {

	err := proto.Unmarshal(rv.RespContents, compoundConfig)
	if err != nil {
		return err
	}
	authContainer := compoundConfig.GetProtectedConfig()
	if authContainer == nil {
		return fmt.Errorf("Incorrect compound config received: protected config is not defined!")
	}
	// Restore stream of contents by marshalling and assigning the auth
	// container. This is needed, because all internal processing functions
	// expect auth container.
	bytes, err := proto.Marshal(authContainer)
	if err != nil {
		return err
	}
	rv.RespContents = bytes

	return nil
}

var (
	lastDevUUIDChange       = time.Now()
	potentialUUIDUpdateLock sync.Mutex
)

// When we think (due to 404) or know that the controller has changed our UUID,
// ask client to get it so OnboardingStatus can be updated and notified to all agents
// The controller might do this due to a delete and re-onboard with the same device
// certificate.
// We ask client at most every 10 minutes.
// We check that another zedclient instance is not running
func potentialUUIDUpdate(_ *getconfigContext) {
	potentialUUIDUpdateLock.Lock()
	if time.Since(lastDevUUIDChange) < 10*time.Minute {
		log.Warnf("Device UUID last changed %v ago",
			time.Since(lastDevUUIDChange))
		potentialUUIDUpdateLock.Unlock()
		return
	}
	if exists, description := pidfile.CheckProcessExists(log, "zedclient"); exists {
		log.Warnf("another process is still running: %s", description)
		potentialUUIDUpdateLock.Unlock()
		return
	}
	lastDevUUIDChange = time.Now()
	// after time updated we can unlock mutex to go into time check from other routine
	potentialUUIDUpdateLock.Unlock()
	cmd := "/opt/zededa/bin/client"
	cmdArgs := []string{"getUuid"}
	log.Noticef("Calling command %s %v", cmd, cmdArgs)
	out, err := base.Exec(log, cmd, cmdArgs...).CombinedOutput()
	if err != nil {
		log.Errorf("client command %s failed %s output %s",
			cmdArgs, err, out)
	}
}

func publishZedAgentStatus(getconfigCtx *getconfigContext) {
	ctx := getconfigCtx.zedagentCtx
	status := types.ZedAgentStatus{
		Name:                   agentName,
		ConfigGetStatus:        getconfigCtx.configGetStatus,
		RebootCmd:              ctx.rebootCmd,
		ShutdownCmd:            ctx.shutdownCmd,
		PoweroffCmd:            ctx.poweroffCmd,
		RequestedRebootReason:  ctx.requestedRebootReason,
		RequestedBootReason:    ctx.requestedBootReason,
		MaintenanceMode:        ctx.maintenanceMode,
		MaintenanceModeReasons: ctx.maintModeReasons,
		EdgeNodeCertsRefused:   ctx.edgeNodeCertsRefused,
		ForceFallbackCounter:   ctx.forceFallbackCounter,
		CurrentProfile:         getconfigCtx.localCmdAgent.GetCurrentProfile(),
		RadioSilence:           getconfigCtx.localCmdAgent.GetRadioSilenceConfig(),
		DeviceState:            ctx.devState,
		AttestState:            ctx.attestState,
		AttestError:            ctx.attestError,
		VaultStatus:            ctx.vaultStatus,
		PCRStatus:              ctx.pcrStatus,
		VaultErr:               ctx.vaultErr,
		AirgapMode:             ctx.airgapMode,
	}
	if getconfigCtx.locConfig != nil {
		status.LOCUrl = getconfigCtx.locConfig.LocURL
	}
	pub := getconfigCtx.pubZedAgentStatus
	pub.Publish(agentName, status)
}

// Is network tracing enabled (for any request)?
func isNettraceEnabled(ctx *zedagentContext) bool {
	if ctx.netDumper == nil || ctx.netdumpInterval == 0 {
		return false
	}
	// Trace only if the highest priority DPC is currently being applied
	// and is reported by nim as working. Otherwise, we have netdumps from nim
	// available for connectivity troubleshooting.
	if deviceNetworkStatus == nil ||
		deviceNetworkStatus.Testing ||
		deviceNetworkStatus.CurrentIndex != 0 ||
		deviceNetworkStatus.State != types.DPCStateSuccess {
		return false
	}
	return true
}

// Function decides if the next HTTP request should be traced and netdump published.
func traceNextReq(ctx *zedagentContext, lastNetdump time.Time) bool {
	if !isNettraceEnabled(ctx) {
		return false
	}
	if lastNetdump.IsZero() {
		// No netdump published yet.
		return true
	}
	uptime := time.Since(ctx.startTime)
	lastNetdumpAge := time.Since(lastNetdump)
	// Ensure we get at least one netdump for the currently tested EVE upgrade.
	if zboot.IsCurrentPartitionStateInProgress() && lastNetdumpAge > uptime {
		return true
	}
	return lastNetdumpAge >= ctx.netdumpInterval
}

// Function decides if the next call to SendOnAllIntf for /config request should be traced
// and netdump published at the end (see libs/nettrace and pkg/pillar/netdump).
func traceNextConfigReq(ctx *zedagentContext) bool {
	return traceNextReq(ctx, ctx.lastConfigNetdumpPub)
}

// Publish netdump containing traces of executed config requests.
func publishConfigNetdump(ctx *zedagentContext,
	configRV configProcessingRetval, tracedConfigReqs []netdump.TracedNetRequest) {
	netDumper := ctx.netDumper
	if netDumper == nil {
		return
	}
	var topic string
	switch configRV {
	case configOK:
		topic = netDumpConfigOKTopic
	case deferConfig:
		// There was no actual /config request so there is nothing interesting to publish.
		return
	default:
		topic = netDumpConfigFailTopic
	}

	filename, err := netDumper.Publish(topic, types.NetTraceFolder, tracedConfigReqs...)
	if err != nil {
		log.Warnf("Failed to publish netdump for topic %s: %v", topic, err)
	} else {
		log.Noticef("Published netdump for topic %s: %s", topic, filename)
	}
	ctx.lastConfigNetdumpPub = time.Now()
}

// Parses the ConfigItemValueMap from the lastconfig.
// Use the .bak if /persist/checkpoint/lastconfig is missing or bad
// If neither present it uses the default values.
// Does NOT publish to pubsub - just sets ctx.globalConfig
// Returns true if a checkpoint was found and parsed.
func initializeConfigItemValueMap(ctx *zedagentContext) bool {
	confName := "lastconfig"
	url := "dummy"
	var err error
	var config *zconfig.EdgeDevConfig
	var ts time.Time

	tmpCtrlClient := controllerconn.NewClient(log, controllerconn.ClientOptions{})
	for {
		config, ts, err = readSavedProtoMessageConfig(
			tmpCtrlClient, url, confName)
		if err == nil {
			break
		}
		log.Errorf("initializeConfigItemValueMap %s: %v", confName, err)
		if confName == "lastconfig" {
			confName = "lastconfig.bak"
			continue
		}
		// No checkpoint file exists - use defaults.
		// We use the parser with an empty config to do this since
		// the parse has special logic for first boot
		log.Notice("initializeConfigItemValueMap: Starting with default ConfigItemValueMap")
		config := zconfig.EdgeDevConfig{}
		parseConfigItems(ctx.getconfigCtx, &config, civmOnly)
		return false
	}
	if config == nil {
		config := zconfig.EdgeDevConfig{}
		parseConfigItems(ctx.getconfigCtx, &config, civmOnly)
		return false
	}
	log.Noticef("initializeConfigItemValueMap: Using saved config %s dated %s",
		confName, ts.Format(time.RFC3339Nano))
	cfgRetval := inhaleDeviceConfig(ctx.getconfigCtx, config, civmOnly)
	if cfgRetval != configOK {
		log.Errorf("inhaleDeviceConfig failed or skipped: %s",
			cfgRetval.String())
		config := zconfig.EdgeDevConfig{}
		parseConfigItems(ctx.getconfigCtx, &config, civmOnly)
		return false
	}
	log.Noticef("initializeConfigItemValueMap done parsing")
	return true
}
