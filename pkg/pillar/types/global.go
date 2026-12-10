// Copyright (c) 2018-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/sirupsen/logrus" // OK for logrus.Fatal
)

// SenderStatus - Enum to further clarify the reason for failed SendOnAllIntf/SendOnIntf
type SenderStatus uint8

// Enum of http extra status for 'rtf'
const (
	SenderStatusNone                      SenderStatus = iota
	SenderStatusRefused                                // ECNNREFUSED
	SenderStatusUpgrade                                // 503 indicating controller upgrade in progress
	SenderStatusCertInvalid                            // Server cert expired or NotBefore; device might have wrong time
	SenderStatusCertMiss                               // remote signed senderCertHash we don't have
	SenderStatusSignVerifyFail                         // envelope signature verify failed
	SenderStatusAlgoFail                               // hash algorithm we don't support
	SenderStatusHashSizeError                          // senderCertHash length error
	SenderStatusCertUnknownAuthority                   // device may miss proxy certificate for MiTM
	SenderStatusCertUnknownAuthorityProxy              // device configured proxy, may miss proxy certificate for MiTM
	SenderStatusNotFound                               // 404 indicating device might have been deleted in controller
	SenderStatusForbidden                              // 403 indicating integrity token might invalidated
	SenderStatusFailed                                 // Other failure
	SenderStatusDebug                                  // Not a failure
)

// String prints ASCII
func (status SenderStatus) String() string {
	switch status {
	case SenderStatusNone:
		return "SenderStatusNone"
	case SenderStatusRefused:
		return "SenderStatusRefused"
	case SenderStatusUpgrade:
		return "SenderStatusUpgrade"
	case SenderStatusCertInvalid:
		return "SenderStatusCertInvalid"
	case SenderStatusCertMiss:
		return "SenderStatusCertMiss"
	case SenderStatusSignVerifyFail:
		return "SenderStatusSignVerifyFail"
	case SenderStatusAlgoFail:
		return "SenderStatusAlgoFail"
	case SenderStatusHashSizeError:
		return "SenderStatusHashSizeError"
	case SenderStatusCertUnknownAuthority:
		return "SenderStatusCertUnknownAuthority"
	case SenderStatusCertUnknownAuthorityProxy:
		return "SenderStatusCertUnknownAuthorityProxy"
	case SenderStatusNotFound:
		return "SenderStatusNotFound"
	case SenderStatusForbidden:
		return "SenderStatusForbidden"
	case SenderStatusFailed:
		return "SenderStatusFailed"
	case SenderStatusDebug:
		return "SenderStatusDebug"
	default:
		return fmt.Sprintf("Unknown status %d", status)
	}
}

const (
	// MinuteInSec is number of seconds in a minute
	MinuteInSec = 60
	// HourInSec is number of seconds in an hour
	HourInSec = 60 * MinuteInSec
)

// ConfigItemStatus - Status of Config Items
type ConfigItemStatus struct {
	// Value - Current value of the item
	Value string
	// Err - Error from last config. nil if no error.
	Err error
}

// GlobalStatus - Status of Global Config Items.
type GlobalStatus struct {
	ConfigItems        map[string]ConfigItemStatus
	UnknownConfigItems map[string]ConfigItemStatus
}

// NewGlobalStatus - Creates a new global status
func NewGlobalStatus() *GlobalStatus {
	newGlobalStatus := GlobalStatus{}
	newGlobalStatus.ConfigItems = make(map[string]ConfigItemStatus)
	newGlobalStatus.UnknownConfigItems = make(map[string]ConfigItemStatus)
	return &newGlobalStatus
}

// setItemValue - Sets value for the key. Expects a valid key. asserts if
//
//	the key is not found.
func (gs *GlobalStatus) setItemValue(key, value string) {
	item := gs.ConfigItems[key]
	item.Value = value
	gs.ConfigItems[key] = item
}

func (gs *GlobalStatus) setItemValueInt(key string, intVal uint32) {
	value := strconv.FormatUint(uint64(intVal), 10)
	gs.setItemValue(key, value)
}

func (gs *GlobalStatus) setItemValueTriState(key string, state TriState) {
	value := FormatTriState(state)
	gs.setItemValue(key, value)
}

func (gs *GlobalStatus) setItemValueBool(key string, boolVal bool) {
	value := strconv.FormatBool(boolVal)
	gs.setItemValue(key, value)
}

// UpdateItemValuesFromGlobalConfig - Update values of ConfigItems from
// globalConfig
func (gs *GlobalStatus) UpdateItemValuesFromGlobalConfig(gc ConfigItemValueMap) {
	for key, val := range gc.GlobalSettings {
		gs.setItemValue(string(key), val.StringValue())
	}

	for agentName, agentSettingMap := range gc.AgentSettings {
		for setting, value := range agentSettingMap {
			key := "agent." + agentName + "." + string(setting)
			gs.setItemValue(key, value.StringValue())
		}
	}
}

// GlobalConfig is used for log levels and timer values which are preserved
// across reboots and baseimage-updates.

// Agents subscribe to this info to get at least the log levels
// A value of zero means we should use the default
// All times are in seconds.

// DefaultVolumemgrWorkerPoolSize is the default for VolumemgrWorkerPoolSize.
// It matches the previously hardcoded pool size, so the setting is
// behaviour-neutral until an operator raises it.
const DefaultVolumemgrWorkerPoolSize = 20

// DefaultDownloaderTransportHandlers is the default for
// DownloaderTransportHandlers. It matches the default of the zedUpload
// transport itself, so that the knob changes nothing until it is set.
const DefaultDownloaderTransportHandlers = 11

// GlobalSettingKey - Constants of all global setting keys
type GlobalSettingKey string

// Try to keep the GlobalSettingKey consts in the same order as in
// NewConfigItemSpecMap
const (

	// Int Items
	// ConfigInterval global setting key
	ConfigInterval GlobalSettingKey = "timer.config.interval"
	// CertInterval global setting key; check for controller cert update
	CertInterval GlobalSettingKey = "timer.cert.interval"
	// MetricInterval global setting key
	MetricInterval GlobalSettingKey = "timer.metric.interval"
	// HardwareHealthInterval global setting key
	HardwareHealthInterval GlobalSettingKey = "timer.hardwarehealth.interval"
	// DevInfoInterval global setting key
	DevInfoInterval GlobalSettingKey = "timer.deviceinfo.interval"
	// DiskScanMetricInterval global setting key
	DiskScanMetricInterval GlobalSettingKey = "timer.metric.diskscan.interval"
	// ResetIfCloudGoneTime global setting key
	ResetIfCloudGoneTime GlobalSettingKey = "timer.reboot.no.network"
	// FallbackIfCloudGoneTime global setting key
	FallbackIfCloudGoneTime GlobalSettingKey = "timer.update.fallback.no.network"
	// MintimeUpdateSuccess global setting key
	MintimeUpdateSuccess GlobalSettingKey = "timer.test.baseimage.update"
	// VdiskGCTime global setting key
	VdiskGCTime GlobalSettingKey = "timer.gc.vdisk"
	// DeferContentDelete global setting key
	DeferContentDelete GlobalSettingKey = "timer.defer.content.delete"
	// DownloadRetryTime global setting key
	DownloadRetryTime GlobalSettingKey = "timer.download.retry"
	// DownloadStalledTime global setting key
	DownloadStalledTime GlobalSettingKey = "timer.download.stalled"
	// DomainBootRetryTime global setting key
	DomainBootRetryTime GlobalSettingKey = "timer.boot.retry"
	// NetworkGeoRedoTime global setting key
	NetworkGeoRedoTime GlobalSettingKey = "timer.port.georedo"
	// NetworkGeoRetryTime global setting key
	NetworkGeoRetryTime GlobalSettingKey = "timer.port.georetry"
	// NetworkTestDuration global setting key
	NetworkTestDuration GlobalSettingKey = "timer.port.testduration"
	// NetworkTestInterval global setting key
	NetworkTestInterval GlobalSettingKey = "timer.port.testinterval"
	// NetworkTestFailInterval global setting key: minimum time a DPC must
	// wait after a verification failure before it is eligible to be
	// retested again (DpcManager.DpcMinTimeSinceFailure).
	NetworkTestFailInterval GlobalSettingKey = "timer.port.testfailinterval"
	// NetworkTestBetterInterval global setting key
	NetworkTestBetterInterval GlobalSettingKey = "timer.port.testbetterinterval"
	// NetworkTestTimeout global setting key
	NetworkTestTimeout GlobalSettingKey = "timer.port.timeout"
	// NetworkSendTimeout global setting key
	NetworkSendTimeout GlobalSettingKey = "timer.send.timeout"
	// NetworkDialTimeout global setting key
	NetworkDialTimeout GlobalSettingKey = "timer.dial.timeout"
	// LocationCloudInterval global setting key
	LocationCloudInterval GlobalSettingKey = "timer.location.cloud.interval"
	// LocationAppInterval global setting key
	LocationAppInterval GlobalSettingKey = "timer.location.app.interval"
	// NTPSourcesInterval global setting key
	NTPSourcesInterval GlobalSettingKey = "timer.ntpsources.interval"
	// Dom0MinDiskUsagePercent global setting key
	Dom0MinDiskUsagePercent GlobalSettingKey = "storage.dom0.disk.minusage.percent"
	// Dom0DiskUsageMaxBytes - Max disk usage for Dom0. Dom0 can use
	//  Dom0MinDiskUsagePercent up to a max of  Dom0DiskUsageMaxBytes
	Dom0DiskUsageMaxBytes GlobalSettingKey = "storage.dom0.disk.maxusagebytes"
	// StorageZfsReserved is the percentage reserved in a ZFS pool
	StorageZfsReserved GlobalSettingKey = "storage.zfs.reserved.percent"
	// LonghornDiskReservedGB is the number of GB reserved per disk on the local Longhorn node.
	// Overrides Longhorn's default 25% reservation. 0 sets storageReserved to 0 bytes (no
	// reservation). Set to LonghornDiskReservedGBDisabled to disable EVE's override entirely.
	LonghornDiskReservedGB GlobalSettingKey = "storage.longhorn.disk.reserved.gigabytes"
	// AppContainerStatsInterval - App Container Stats Collection
	AppContainerStatsInterval GlobalSettingKey = "timer.appcontainer.stats.interval"
	// VaultReadyCutOffTime global setting key
	VaultReadyCutOffTime GlobalSettingKey = "timer.vault.ready.cutoff"
	// VaultTrimMaxSecs is the maximum seconds per fstrim run on the vault
	// zvol. 0 means no timeout (run to completion). Note: the boot-time trim
	// runs before ConversionComplete is reported, which gates vaultmgr's
	// waitUnsealed and therefore k3s startup on EVE-k. With 0 (unbounded) a
	// slow first-boot trim can delay vault-ready reporting and block k3s
	// startup for as long as the trim takes; keep this non-zero to bound it.
	VaultTrimMaxSecs GlobalSettingKey = "timer.vault.trim.max.secs"
	// VaultTrimCron is the cron schedule for periodic fstrim of the vault and
	// zvol on EVE-k ZFS nodes. Empty string disables the timer.
	// Standard 5-field cron syntax; cronValidator enforced.
	VaultTrimCron GlobalSettingKey = "timer.vault.trim.cron"
	// VaultTrimCreditMarginPercent is the share of the disk size that the
	// free space of the ZFS pool must keep above the blocks volumemgr stops
	// counting as EVE overhead because a vault trim would release them.
	VaultTrimCreditMarginPercent GlobalSettingKey = "storage.vault.trim.credit.margin.percent"
	// ZFSPoolTrimCron is the cron schedule for periodic zpool trim of the
	// persist pool on EVE-k ZFS nodes. Empty string disables the timer.
	ZFSPoolTrimCron GlobalSettingKey = "timer.zfs.pool.trim.cron"
	// ZFSPoolTrimRate caps the average trim rate of each disk (leaf vdev) in
	// the persist pool on EVE-k ZFS nodes, in bytes/s.
	ZFSPoolTrimRate GlobalSettingKey = "storage.zfs.pool.trim.rate.bytespersec"
	// LogRemainToSendMBytes Max gzip log files remain on device to be sent in Mbytes
	LogRemainToSendMBytes GlobalSettingKey = "newlog.gzipfiles.ondisk.maxmegabytes"

	// ForceFallbackCounter global setting key
	ForceFallbackCounter = "force.fallback.counter"

	// DownloadMaxPortCost global setting key controls
	// how the EVE microservices will use free and non-free (e.g., WWAN)
	// ports for image downloads.
	DownloadMaxPortCost GlobalSettingKey = "network.download.max.cost"

	// BlobDownloadMaxRetries global setting key
	// how many times EVE will retry to download a blob if its checksum is not verified
	BlobDownloadMaxRetries GlobalSettingKey = "blob.download.max.retries"

	// VolumemgrWorkerPoolSize global setting key
	// maximum number of concurrent volumemgr background jobs: loading images
	// into the CAS, and preparing, creating and destroying volumes all draw
	// on this single pool. Work that cannot be submitted is deferred and
	// retried, so this bounds throughput rather than correctness. Raise it on
	// nodes running many app instances; each concurrent CAS ingest streams a
	// layer through pillar, so the practical ceiling is pillar's memory
	// cgroup and the disk.
	VolumemgrWorkerPoolSize GlobalSettingKey = "volumemgr.worker.pool.size"

	// DownloaderTransportHandlers global setting key
	// number of workers of the downloader's zedUpload transport, which is
	// also the depth of the request queue in front of them. A download whose
	// request finds the queue full retries the submission with a backoff, for
	// up to timer.download.stalled. The transport is sized once, when the
	// downloader starts, so a change takes effect at the next reboot.
	DownloaderTransportHandlers GlobalSettingKey = "downloader.transport.handlers"

	// Bool Items
	// UsbAccess global setting key
	UsbAccess GlobalSettingKey = "debug.enable.usb"
	// VgaAccess global setting to enable host VGA console if it is not assigned to an application
	VgaAccess GlobalSettingKey = "debug.enable.vga"
	// AllowAppVnc global setting key
	AllowAppVnc GlobalSettingKey = "app.allow.vnc"
	// EveMemoryLimitInMiB global setting key, memory limit for EVE in MiB
	EveMemoryLimitInMiB GlobalSettingKey = "memory.eve.limit.MiB"
	// EveMemoryLimitInBytes global setting key, memory limit for EVE in bytes
	// Deprecated: Use EveMemoryLimitInMiB. This config is limited to 4GB
	// as it is stored as uint32. Nevertheles, for backward compatibility,
	// this config is still supported and has higher priority than EveMemoryLimitInMiB.
	EveMemoryLimitInBytes GlobalSettingKey = "memory.eve.limit.bytes"
	// How much memory overhead is allowed for VMM needs
	VmmMemoryLimitInMiB GlobalSettingKey = "memory.vmm.limit.MiB"
	// GOGCMemoryLimitInBytes global setting key
	GOGCMemoryLimitInBytes GlobalSettingKey = "gogc.memory.limit.bytes"
	// GOGCPercent global setting key
	GOGCPercent GlobalSettingKey = "gogc.percent"
	// GOGCForcedIntervalInSec global setting key
	GOGCForcedIntervalInSec GlobalSettingKey = "gogc.forced.interval.seconds"
	// GOGCForcedGrowthMemInMiB global setting key
	GOGCForcedGrowthMemInMiB GlobalSettingKey = "gogc.forced.growth.memory.MiB"
	// GOGCForcedGrowthMemPerc global setting key
	GOGCForcedGrowthMemPerc GlobalSettingKey = "gogc.forced.growth.memory.percent"
	// IgnoreMemoryCheckForApps global setting key
	IgnoreMemoryCheckForApps GlobalSettingKey = "memory.apps.ignore.check"
	// IgnoreDiskCheckForApps global setting key
	IgnoreDiskCheckForApps GlobalSettingKey = "storage.apps.ignore.disk.check"
	// AllowLogFastupload global setting key
	AllowLogFastupload GlobalSettingKey = "newlog.allow.fastupload"
	// EnableARPSnoopOnNI global setting key
	EnableARPSnoop GlobalSettingKey = "network.switch.enable.arpsnoop"
	// ARPSnoopIPExpiry : how long (in seconds) an IP address learned from ARP packets
	// is still reported as assigned to an application interface after the last ARP
	// packet carrying this address was seen. After that EVE only stops reporting
	// the address, it is not removed from the application.
	ARPSnoopIPExpiry GlobalSettingKey = "network.switch.arpsnoop.expiry"
	// AppAllowAnySourceAddr : disable the per-VIF filters on Local NIs that drop
	// IP and ARP packets using an address of the bridge or of another application.
	AppAllowAnySourceAddr GlobalSettingKey = "network.app.allow.any.source.address"
	// WwanQueryVisibleProviders : periodically query visible cellular service providers
	WwanQueryVisibleProviders GlobalSettingKey = "wwan.query.visible.providers"
	// WwanModemRecoveryWatchdog : trigger watchdog when cellular modem crashes and fails to recover.
	WwanModemRecoveryWatchdog GlobalSettingKey = "wwan.modem.recovery.watchdog"
	// WwanModemRecoveryReloadDrivers : reload QMI/MBIM/MHI drivers when cellular modem crashes
	// and fails to recover. This occurs before the watchdog mechanism is triggered (if enabled
	// by WwanModemRecoveryWatchdog).
	WwanModemRecoveryReloadDrivers GlobalSettingKey = "wwan.modem.recovery.reload.drivers"
	// WwanModemRecoveryRestartModemManager : If a modem firmware crash occurs and ModemManager
	// fails to properly recognize or manage the restarted modem, EVE will attempt to restart
	// ModemManager as a recovery step. This occurs before the watchdog mechanism is triggered
	// (if enabled by WwanModemRecoveryWatchdog) and can be combined with driver reload recovery
	// mechanism (see WwanModemRecoveryReloadDrivers).
	WwanModemRecoveryRestartModemManager GlobalSettingKey = "wwan.modem.recovery.restart.modemmanager"
	// KubernetesVmiDescheduleEvents : Comma-separated list of events that trigger VMI
	// descheduling: "boot" and "periodic". When empty (default), no event-driven
	// descheduling is performed, except that "periodic" is always enabled in a
	// 2-node HA cluster.
	KubernetesVmiDescheduleEvents GlobalSettingKey = "kubernetes.vmi.deschedule.events"
	// KubernetesVmiDeschedulePeriodicSettle : seconds a node must have been ready to
	// receive apps before the periodic descheduler event moves the apps designated to
	// it back, and the minimum time between two such moves.
	KubernetesVmiDeschedulePeriodicSettle GlobalSettingKey = "kubernetes.vmi.deschedule.periodic.settle"
	// DnidOutageThresholdForUsage : how long an app's designated node has to
	// have been unhealthy (seconds) before another cluster node may act on
	// that app in its place. The effective delay is this plus the Kubernetes
	// node-monitor grace period, and is floored at the eve-app-op lease
	// duration: a threshold below the lease is bounded by how long the lease
	// takes to change hands, not by this value.
	DnidOutageThresholdForUsage GlobalSettingKey = "cluster.dnid.backupnode.threshold"

	// GoroutineLeakDetectionThreshold amount of goroutines, reaching which will trigger leak detection
	// regardless of growth rate.
	GoroutineLeakDetectionThreshold GlobalSettingKey = "goroutine.leak.detection.threshold"
	// GoroutineLeakDetectionCheckIntervalMinutes interval in minutes between the measurements of the
	// goroutine count.
	GoroutineLeakDetectionCheckIntervalMinutes GlobalSettingKey = "goroutine.leak.detection.check.interval.minutes"
	// GoroutineLeakDetectionCheckWindowMinutes interval in minutes for which the leak analysis is performed.
	// It should contain at least 10 measurements, so no less than 10 * GoroutineLeakDetectionCheckIntervalMinutes.
	GoroutineLeakDetectionCheckWindowMinutes GlobalSettingKey = "goroutine.leak.detection.check.window.minutes"
	// GoroutineLeakDetectionKeepStatsHours amount of hours to keep the stats for the leak detection. We keep more
	// stats than the check window to be able to react to settings a bigger check window via configuration.
	GoroutineLeakDetectionKeepStatsHours GlobalSettingKey = "goroutine.leak.detection.keep.stats.hours"
	// GoroutineLeakDetectionCooldownMinutes cooldown period in minutes after the leak detection is triggered. During
	// this period no stack traces are collected, only warning messages are logged.
	GoroutineLeakDetectionCooldownMinutes GlobalSettingKey = "goroutine.leak.detection.cooldown.minutes"

	// Internal Memory Monitor settings
	// InternalMemoryMonitorStoreEnabled - collect probes and store CSV
	InternalMemoryMonitorStoreEnabled GlobalSettingKey = "internal-memory-monitor.store.enabled"
	// InternalMemoryMonitorAnalyzeEnabled - run analysis and compute scores
	InternalMemoryMonitorAnalyzeEnabled GlobalSettingKey = "internal-memory-monitor.analyze.enabled"

	// TriState Items
	// NetworkFallbackAnyEth global setting key
	NetworkFallbackAnyEth GlobalSettingKey = "network.fallback.any.eth"

	// MaintenanceMode global setting key
	MaintenanceMode GlobalSettingKey = "maintenance.mode"
	// AirGapMode should be enabled when device is operated in an air-gapped network environment,
	// where connectivity to the main controller is not available.
	AirGapMode GlobalSettingKey = "airgap.mode"

	// String Items
	// SSHAuthorizedKeys global setting key
	SSHAuthorizedKeys GlobalSettingKey = "debug.enable.ssh"
	// ConsoleAccess global setting key
	ConsoleAccess GlobalSettingKey = "debug.enable.console"
	// Shim VM VNC access global setting key
	VncShimVMAccess GlobalSettingKey = "debug.enable.vnc.shim.vm"
	// DefaultLogLevel default level of logs produced by EVE microservices
	DefaultLogLevel GlobalSettingKey = "debug.default.loglevel"
	// DefaultRemoteLogLevel default level of logs sent by EVE microservices to the controller
	DefaultRemoteLogLevel GlobalSettingKey = "debug.default.remote.loglevel"
	// SyslogLogLevel level of the produced syslog messages
	SyslogLogLevel GlobalSettingKey = "debug.syslog.loglevel"
	// SyslogRemoteLogLevel level of the syslog messages sent to the controller
	SyslogRemoteLogLevel GlobalSettingKey = "debug.syslog.remote.loglevel"
	// KernelLogLevel level of the produced kernel messages
	KernelLogLevel GlobalSettingKey = "debug.kernel.loglevel"
	// KernelRemoteLogLevel level of the kernel messages sent to the controller
	KernelRemoteLogLevel GlobalSettingKey = "debug.kernel.remote.loglevel"
	// FmlCustomResolution global setting key
	FmlCustomResolution GlobalSettingKey = "app.fml.resolution"
	// AppBootOrder global setting key for device-wide default boot order for VMs
	// Supported values: "" (default), "usb" (prioritize USB), "nousb" (deprioritize USB)
	AppBootOrder GlobalSettingKey = "app.boot.order"
	// EdgeviewPublicKeys global setting key
	EdgeviewPublicKeys GlobalSettingKey = "edgeview.authen.publickey"

	// Log filtering and dedupliction
	// LogDedupWindowSize is a measure of how many log entries are saved to search for duplicates
	LogDedupWindowSize GlobalSettingKey = "log.dedup.window.size"
	// LogFilenamesToCount a comma-separated list of log filenames to count
	LogFilenamesToCount GlobalSettingKey = "log.count.filenames"
	// LogFilenamesToFilter a comma-separated list of log filenames to filter
	LogFilenamesToFilter GlobalSettingKey = "log.filter.filenames"
	// VectorEnabled is a global setting key to enable Vector
	VectorEnabled GlobalSettingKey = "vector.enabled"
	// VectorConfig is a full base64-encoded configuration for Vector in yaml format.
	VectorConfig GlobalSettingKey = "vector.config"

	// DisableDHCPAllOnesNetMask option is deprecated and has no effect.
	// Zedrouter no longer uses the all-ones netmask as it adds unnecessary complexity,
	// causes confusion for some applications, and is no longer required for any EVE
	// functionality (previously it was supposedly needed for ACLs and flow logging).
	// We keep the option defined to avoid reporting errors in ZInfoDevice.ConfigItemStatus
	// for older deployments where this option is still configured.
	DisableDHCPAllOnesNetMask GlobalSettingKey = "debug.disable.dhcp.all-ones.netmask"

	// ProcessCloudInitMultiPart to help VMs which do not handle mime multi-part themselves
	ProcessCloudInitMultiPart GlobalSettingKey = "process.cloud-init.multipart"

	// NetDumpEnable : enable publishing of network diagnostics (as tgz archives to /persist/netdump).
	NetDumpEnable GlobalSettingKey = "netdump.enable"
	// NetDumpTopicPreOnboardInterval : how frequently (in seconds) can be netdumps
	// of the same topic published.
	// This interval applies *only until* device is onboarded.
	NetDumpTopicPreOnboardInterval GlobalSettingKey = "netdump.topic.preonboard.interval"
	// NetDumpTopicPostOnboardInterval : how frequently (in seconds) can be netdumps
	// of the same topic published.
	// This interval applies *after* device is onboarded.
	NetDumpTopicPostOnboardInterval GlobalSettingKey = "netdump.topic.postonboard.interval"
	// NetDumpTopicMaxCount : maximum number of netdumps that can be published (persisted)
	// for each topic. The oldest netdump is unpublished should a new netdump exceed the limit.
	NetDumpTopicMaxCount GlobalSettingKey = "netdump.topic.maxcount"
	// NetDumpDownloaderPCAP : Enable to include packet captures inside netdumps for
	// download requests. However, even if enabled, TCP segments carrying non-empty payload
	// (i.e. content which is being downloaded) are excluded.
	NetDumpDownloaderPCAP GlobalSettingKey = "netdump.downloader.with.pcap"
	// NetDumpDownloaderHTTPWithFieldValue : Enable to include HTTP header field values in captured
	// network traces for download requests.
	// Beware: may contain secrets, such as datastore credentials.
	NetDumpDownloaderHTTPWithFieldValue GlobalSettingKey = "netdump.downloader.http.with.fieldvalue"
	// NetworkLocalLegacyMACAddress : Enables legacy MAC address generation for
	// local network instances. The legacy generation is not "that" random and
	// probability of repeating MAC addresses across nodes is high. Later the
	// algorithm was changed and more randomness was introduced, but some
	// applications may be already configured with already allocated MAC
	// address, and MAC address change on EVE node upgrade (switch from old
	// generation logic to new one) can cause problems with the guest network.
	NetworkLocalLegacyMACAddress GlobalSettingKey = "network.local.legacy.mac.address"
	// KubernetesDrainTimeout : how long in hours is allowed for a node drain before a failure is returned
	KubernetesDrainTimeout GlobalSettingKey = "kubernetes.drain.timeout"
	// DrainSkipK8sApiTimeout : specifies the time duration in seconds which the drain request handler
	// will continue retrying the k8s api before declaring the node is unavailable and continuing
	// device operations (reboot/shutdown/upgrade)
	// This covers the following k8s.io/apimachinery/pkg/api/errors
	// IsInternalError
	// IsServerTimeout
	// IsServiceUnavailable
	// IsTimeout
	// IsTooManyRequests
	DrainSkipK8sAPINotReachableTimeout GlobalSettingKey = "drain.skip.k8sapinotreachable.timeout"
	// KubernetesDrainAllNodesConfigMultiple : multiplier applied to timer.config.interval to
	// derive the cluster-wide simultaneous-drain detection window.  After cordoning this node,
	// zedkube waits up to (multiple × config-interval) for all peer nodes to also become
	// unschedulable before deciding whether to skip pod eviction.  Increase this value if nodes
	// fetch config at widely staggered intervals.  Min 1, Max 1000, default 2.
	KubernetesDrainAllNodesConfigMultiple GlobalSettingKey = "kubernetes.drain.allnodes.config.multiple"
	// KubernetesDrainQuorumWaitTimeout : how long in seconds a node drain waits in total for
	// another node to take the workloads and for etcd to keep quorum without this node.
	KubernetesDrainQuorumWaitTimeout GlobalSettingKey = "kubernetes.drain.quorum.wait.timeout"

	// MemoryMonitorEnabled : Enable memory monitor
	MemoryMonitorEnabled GlobalSettingKey = "memory-monitor.enabled"

	// TUIMonitorLogLevel: log level for TUI monitor
	TUIMonitorLogLevel GlobalSettingKey = "debug.tui.loglevel"

	// IGPUGOPFile: filename (basename only) of a proprietary Intel GOP
	// Option ROM placed under /persist/vault/gop/.  Used for iGPU
	// passthrough to provide a pre-OS UEFI framebuffer.  Empty (default)
	// or a missing file falls back to the bundled VfioIgdPkg ROM (OS
	// display still works; just no pre-OS framebuffer).
	IGPUGOPFile GlobalSettingKey = "igpu.gop"

	// EnableEFIDebug: when true, OVMF DEBUG() output is captured to
	// /run/hypervisor/kvm/<dom>/efi-debug.log via QEMU's isa-debugcon at
	// I/O port 0x402.  Off by default.  Note that DEBUG() macros are
	// compiled out in a TARGET=RELEASE OVMF build (EVE's current
	// default); enabling this knob on a RELEASE OVMF creates the log
	// file but it stays empty.  Useful primarily for diagnosing iGPU
	// passthrough firmware-side issues with a TARGET=DEBUG OVMF rebuild.
	EnableEFIDebug GlobalSettingKey = "debug.enable.efi"

	// QemuProcessCore: when true (default), the qemu process gets a large
	// RLIMIT_CORE and the host kernel core_pattern points at the encrypted
	// vault, so if qemu dies on a fatal signal (SIGBUS/SIGSEGV/SIGABRT — the
	// "mode B" case) the kernel writes a process core that pillar then
	// compresses and rotates.
	QemuProcessCore GlobalSettingKey = "debug.qemu.process.core"

	// QemuGuestCore: when true (default), pillar dumps the guest's physical RAM
	// (QMP dump-guest-memory, ELF) when qemu enters RUN_STATE_INTERNAL_ERROR
	// after KVM_RUN -EFAULT (the "mode A" case).
	QemuGuestCore GlobalSettingKey = "debug.qemu.guest.core"

	// QemuProcessCoreGuestRAM: when true, qemu sets `dump-guest-core = "on"` on
	// the machine config so a qemu process core (QemuProcessCore) *includes*
	// the guest's RAM.  Off by default: it makes the core as large as the VM's
	// RAM and it can hold guest secrets, and the guest RAM is already captured
	// far more cheaply by the mode-A guest core (QemuGuestCore).
	QemuProcessCoreGuestRAM GlobalSettingKey = "debug.qemu.process.core.guest.ram"

	// QemuPauseOnCrash: when true, on a mode-A crash domainmgr holds the domain
	// (keeps qemu alive, freezes reconcile) for live inspection instead of
	// tearing it down, until an operator releases it or a timeout expires. Off
	// by default — an opt-in inspection aid layered on top of the always-on
	// guest-core dump.
	QemuPauseOnCrash GlobalSettingKey = "debug.qemu.pause.on.crash"

	// QemuTraceEvents: a comma-separated list of qemu trace-event names/globs
	// and/or @<preset> macros (e.g. "@vfio,@iommu,vfio_pci_write_config"). When
	// non-empty, qemu runs with -trace writing a binary simpletrace log per VM
	// to the encrypted vault. Empty (default) disables tracing. Presets are
	// expanded by qemuTracePresets in kvm.go.
	QemuTraceEvents GlobalSettingKey = "debug.qemu.trace.events"

	// QemuGdb: when true, qemu exposes a per-domain gdbstub UNIX socket for live
	// vCPU inspection (and for a pause-on-crash hold). Off by default.
	QemuGdb GlobalSettingKey = "debug.qemu.gdb"

	// QemuIgpuNoMmap: when true, add x-no-mmap=on to the Intel iGPU vfio-pci
	// device so every BAR access traps into qemu instead of being mmap'd direct
	// to hardware. Debug-only: it makes the guest's iGPU MMIO writes visible in
	// the qemu trace (and lets us test whether the scanout corruption is an
	// mmap/BAR-remap fast-path race). Large performance cost; off by default.
	// Only affects the iGPU device.
	QemuIgpuNoMmap GlobalSettingKey = "debug.qemu.igpu.no.mmap"

	// MsrvPrometheusMetricsRequestPerSecond: limit the number of requests per second
	MsrvPrometheusMetricsRequestPerSecond GlobalSettingKey = "msrv.prometheus.metrics.rps"
	// MsrvPrometheusMetricsBurst: limit the burst of requests
	MsrvPrometheusMetricsBurst GlobalSettingKey = "msrv.prometheus.metrics.burst"
	// MsrvPrometheusMetricsIdleTimeoutSeconds: idle timeout for the connection
	MsrvPrometheusMetricsIdleTimeoutSeconds GlobalSettingKey = "msrv.prometheus.metrics.idletimeout.seconds"

	// DiagProbeRemoteHTTPEndpoint : remote endpoint queried over **HTTP** to assess
	// the state of network connectivity whenever the controller is not reachable.
	DiagProbeRemoteHTTPEndpoint GlobalSettingKey = "diag.probe.remote.http.endpoint"
	// DiagProbeRemoteHTTPSEndpoint : remote endpoint queried over **HTTPS** to assess
	// the state of network connectivity whenever the controller is not reachable.
	DiagProbeRemoteHTTPSEndpoint GlobalSettingKey = "diag.probe.remote.https.endpoint"

	// EnableTCPMSSClamping : Configuration property to enable or disable TCP MSS clamping
	// for application traffic forwarded by EVE.
	EnableTCPMSSClamping GlobalSettingKey = "app.enable.tcp.mss.clamping"

	// K3s Config Overrides: To properly override existing config settings, the following rules must be followed:
	// - config merge: https://docs.k3s.io/installation/configuration#value-merge-behavior
	// - server config spec: https://docs.k3s.io/cli/server
	// - agent config spec: https://docs.k3s.io/cli/agent
	K3sConfigOverride GlobalSettingKey = "k3s.config.override"
	// K3sVersionOverride : user override k3s version.  This version will take priority
	// over any EVE-OS baseos version defined k3s version (pkg/kube/cluster-update.sh)
	K3sVersionOverride GlobalSettingKey = "k3s.version"

	// LonghornSnapshotCron is the cron expression for the Longhorn recurring snapshot job
	// used as delta-rebuild baselines after node power loss. Empty string disables recurring
	// snapshots. Default "0 0 * * *" (daily at midnight UTC). Standard 5-field cron syntax.
	LonghornSnapshotCron GlobalSettingKey = "storage.longhorn.snapshot.cron"

	// LonghornNodeDrainPolicy sets the Longhorn cluster-wide node-drain-policy setting.
	// Valid values: "block-for-eviction", "block-for-eviction-if-contains-last-replica",
	// "allow-if-replica-is-stopped", "always-allow".
	// Default "block-for-eviction-if-contains-last-replica". EVE-k only.
	LonghornNodeDrainPolicy GlobalSettingKey = "storage.longhorn.node-drain-policy"

	// SCEPRetryInterval defines the time interval between retry attempts
	// for certificates that previously failed to enroll or returned PENDING
	// from the SCEP server.
	SCEPRetryInterval GlobalSettingKey = "scep.retry.interval"

	// PnacDHCPReacquireMaxRetries defines the maximum number of DHCP reacquire
	// retries after a PNAC (802.1X) port authentication state change.
	// When the network switch reassigns the port to a different access VLAN
	// based on the authentication result, EVE retries the DHCP lease acquisition
	// with exponential backoff (2s, 4s, 8s, ...) until the IP subnet changes
	// or the retry limit is reached. Setting this value to 0 disables DHCP reacquire.
	PnacDHCPReacquireMaxRetries GlobalSettingKey = "pnac.dhcp.reacquire.max.retries"

	// DHCPEnableVendorClassID controls whether the DHCP client sends a Vendor Class
	// Identifier (Option 60) to identify the device as EVE OS.
	// When enabled, "LFEDGE-EVE" is sent in DHCP requests, allowing networks or DHCP
	// servers to apply policies such as VLAN assignment or granting access to the
	// EVE controller.
	// However, some badly configured DHCP servers may reject unknown vendor class IDs.
	// Set this to false to disable sending a vendor class ID.
	DHCPEnableVendorClassID GlobalSettingKey = "dhcp.enable.vendorclassid"

	// LpsProfileInterval defines interval between LPS local profile GETs.
	LpsProfileInterval GlobalSettingKey = "timer.lps.profile.interval"
	// LpsRadioInterval defines interval between LPS radio status POSTs.
	LpsRadioInterval GlobalSettingKey = "timer.lps.radio.interval"
	// LpsAppInfoInterval defines interval between LPS app info POSTs.
	LpsAppInfoInterval GlobalSettingKey = "timer.lps.appinfo.interval"
	// LpsDevInfoInterval defines interval between LPS device info POSTs.
	LpsDevInfoInterval GlobalSettingKey = "timer.lps.devinfo.interval"
	// LpsNetworkInterval defines interval between LPS network config POSTs.
	LpsNetworkInterval GlobalSettingKey = "timer.lps.network.interval"
	// LpsAppBootInfoInterval defines interval between LPS app boot info POSTs.
	LpsAppBootInfoInterval GlobalSettingKey = "timer.lps.appbootinfo.interval"

	// DataStoreAllowInsecureAuth allows authentication header via http
	DataStoreAllowInsecureAuth GlobalSettingKey = "datastore.http.security.allowinsecureauth"
)

// LonghornDiskReservedGBDisabled is the sentinel value for LonghornDiskReservedGB that
// disables EVE's override, leaving the current Longhorn storageReserved value untouched.
const LonghornDiskReservedGBDisabled uint32 = 1024 * 1024

// Valid values for LonghornNodeDrainPolicy.
// https://longhorn.io/docs/1.12.2/maintenance/maintenance/#node-drain-policy-recommendations
// Please update above if Longhorn in pkg/kube/kube-init/versions/versions.go changes.
const (
	LonghornNodeDrainPolicyBlockForEviction           = "block-for-eviction"
	LonghornNodeDrainPolicyBlockIfContainsLastReplica = "block-for-eviction-if-contains-last-replica"
	LonghornNodeDrainPolicyAllowIfReplicaIsStopped    = "allow-if-replica-is-stopped"
	LonghornNodeDrainPolicyAlwaysAllow                = "always-allow"
)

// AgentSettingKey - keys for per-agent settings
type AgentSettingKey string

const (
	// LogLevel agent setting key
	LogLevel AgentSettingKey = "debug.loglevel"
	// RemoteLogLevel agent setting key
	RemoteLogLevel AgentSettingKey = "debug.remote.loglevel"
)

const (
	agentSettingKeyPattern       = `^agent\.([0-9A-Za-z_]+)\.([0-9A-Za-z_.]+)$`
	legacyAgentSettingKeyPattern = `^debug\.([0-9A-Za-z_]+)\.([0-9A-Za-z_.]+)$`
)

// ConfigItemType - Defines what type of item we are storing
type ConfigItemType uint8

const (
	// ConfigItemTypeInvalid - Invalid type. Never use it for a valid entry
	ConfigItemTypeInvalid ConfigItemType = iota
	// ConfigItemTypeInt - for config item's who's value is an integer
	ConfigItemTypeInt
	// ConfigItemTypeBool - for config item's who's value is a boolean
	ConfigItemTypeBool
	// ConfigItemTypeString - for config item's who's value is a string
	ConfigItemTypeString
	// ConfigItemTypeTriState - for config item's who's value is a tristate
	ConfigItemTypeTriState
)

var (
	// SyslogKernelLogLevelStr is a string representation of syslog/kernel
	// loglevels.
	SyslogKernelLogLevelStr = [8]string{
		"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
	}
	// SyslogKernelLogLevelNum is a number representation of syslog/kernel
	// loglevels.
	SyslogKernelLogLevelNum = map[string]uint32{
		"none":     0,
		"emerg":    1,
		"alert":    2,
		"crit":     3,
		"critical": 3,
		"err":      4,
		"error":    4,
		"warning":  5,
		"warn":     5,
		"notice":   6,
		"info":     7,
		"debug":    8,
		"all":      99,
	}
	// SyslogKernelDefaultLogLevel is a default loglevel for syslog and kernel.
	SyslogKernelDefaultLogLevel = "info"
)

var (
	// FmlResolutionUnset is a string to indicate that custom resolution is not set
	FmlResolutionUnset = ""
	// FmlResolution800x600 is a string to indicate 800x600 resolution
	FmlResolution800x600 = "800x600"
	// FmlResolution1024x768 is a string to indicate 1024x768 resolution
	FmlResolution1024x768 = "1024x768"
	// FmlResolution1280x800 is a string to indicate 1280x720 resolution
	FmlResolution1280x800 = "1280x800"
	// FmlResolution1920x1080 is a string to indicate 1280x720 resolution
	FmlResolution1920x1080 = "1920x1080"
)

// ConfigItemSpec - Defines what a specification for a configuration should be
type ConfigItemSpec struct {
	Key      string
	ItemType ConfigItemType

	IntMin     uint32
	IntMax     uint32
	IntDefault uint32

	StringValidator Validator
	StringDefault   string
	BoolDefault     bool
	TriStateDefault TriState
}

// DefaultValue - Creates default value from a spec
func (configSpec ConfigItemSpec) DefaultValue() ConfigItemValue {
	var item ConfigItemValue
	item.Key = configSpec.Key
	item.ItemType = configSpec.ItemType
	switch configSpec.ItemType {
	case ConfigItemTypeBool:
		item.BoolValue = configSpec.BoolDefault
	case ConfigItemTypeInt:
		item.IntValue = configSpec.IntDefault
	case ConfigItemTypeString:
		item.StrValue = configSpec.StringDefault
	case ConfigItemTypeTriState:
		item.TriStateValue = configSpec.TriStateDefault
	}
	return item
}

// Validator - pass in function to validate a string
type Validator func(string) error

// ConfigItemSpecMap - Map of all specifications
type ConfigItemSpecMap struct {
	// GlobalSettings - Map Key: GlobalSettingKey, ConfigItemValue.Key: GlobalSettingKey
	GlobalSettings map[GlobalSettingKey]ConfigItemSpec
	// AgentSettingKey - Map Key: AgentSettingKey, ConfigItemValue.Key: AgentSettingKey
	AgentSettings map[AgentSettingKey]ConfigItemSpec
}

// AddIntItem - Adds integer item to specMap
func (specMap *ConfigItemSpecMap) AddIntItem(key GlobalSettingKey,
	defaultInt uint32, min uint32, max uint32) {
	if defaultInt < min || defaultInt > max {
		logrus.Fatalf("Adding int item %s failed. Value does not meet given min/max criteria", key)
	}
	configItem := ConfigItemSpec{
		ItemType:   ConfigItemTypeInt,
		Key:        string(key),
		IntDefault: defaultInt,
		IntMin:     min,
		IntMax:     max,
	}
	specMap.GlobalSettings[key] = configItem
}

// AddBoolItem - Adds boolean item to specMap
func (specMap *ConfigItemSpecMap) AddBoolItem(key GlobalSettingKey, defaultBool bool) {
	configItem := ConfigItemSpec{
		ItemType:    ConfigItemTypeBool,
		Key:         string(key),
		BoolDefault: defaultBool,
	}
	specMap.GlobalSettings[key] = configItem
}

// AddStringItem - Adds string item to specMap
func (specMap *ConfigItemSpecMap) AddStringItem(key GlobalSettingKey, defaultString string, validator Validator) {
	err := validator(defaultString)
	if err != nil {
		defaultString = "failed validation"
		logrus.Fatalf("AddStringItem: key %s, default (%s) Failed "+
			"validator. err: %s", key, defaultString, err)
	}
	configItem := ConfigItemSpec{
		ItemType:        ConfigItemTypeString,
		Key:             string(key),
		StringDefault:   defaultString,
		StringValidator: validator,
	}
	specMap.GlobalSettings[key] = configItem
}

// AddTriStateItem - Adds tristate item to specMap
func (specMap *ConfigItemSpecMap) AddTriStateItem(key GlobalSettingKey, defaultTriState TriState) {
	configItem := ConfigItemSpec{
		Key:             string(key),
		ItemType:        ConfigItemTypeTriState,
		TriStateDefault: defaultTriState,
	}
	specMap.GlobalSettings[key] = configItem
}

// AddAgentSettingStringItem - Adds string item for a per-agent setting
func (specMap *ConfigItemSpecMap) AddAgentSettingStringItem(key AgentSettingKey,
	defaultString string, validator Validator) {
	err := validator(defaultString)
	if err != nil {
		defaultString = "failed validation"
		logrus.Fatalf("AddAgentSettingStringItem: key %s, default (%s) Failed "+
			"validator. err: %s", key, defaultString, err)
	}
	configItem := ConfigItemSpec{
		ItemType:        ConfigItemTypeString,
		Key:             string(key),
		StringDefault:   defaultString,
		StringValidator: validator,
	}
	specMap.AgentSettings[key] = configItem
}

// parseAgentSettingKey
//
//	Returns AgentName, AgentSettingKey, error ( nil if success )
func parseAgentSettingKey(key string) (string, AgentSettingKey, error) {
	// Check new Agent Key Setting
	re := regexp.MustCompile(agentSettingKeyPattern)
	if re.MatchString(key) {
		parsedStrings := re.FindStringSubmatch(key)
		return parsedStrings[1], AgentSettingKey(parsedStrings[2]), nil
	}
	// Check if Legacy Agent Setting
	re = regexp.MustCompile(legacyAgentSettingKeyPattern)
	if re.MatchString(key) {
		parsedStrings := re.FindStringSubmatch(key)
		return parsedStrings[1], AgentSettingKey("debug." + parsedStrings[2]), nil
	}
	// Neither New or Legacy.. Return Error
	err := fmt.Errorf("parseAgentSettingKey: Key %s Doesn't match agent "+
		"Setting Key Pattern", key)
	return "", "", err
}

func (specMap *ConfigItemSpecMap) parseAgentItem(
	newConfigMap *ConfigItemValueMap, oldConfigMap *ConfigItemValueMap,
	key string, value string) (ConfigItemValue, error) {
	agentName, asKey, err := parseAgentSettingKey(key)
	if err != nil {
		return ConfigItemValue{}, err
	}
	itemSpec, ok := specMap.AgentSettings[asKey]
	if !ok {
		err := fmt.Errorf("cannot find key (%s) in AgentSettings. asKey: %s",
			key, asKey)
		return ConfigItemValue{}, err
	}
	val, err := itemSpec.parseValue(value)
	if err == nil {
		newConfigMap.setAgentSettingValue(agentName, asKey, val)
		return val, nil
	}
	// Parse Error. Get the Value from old config
	val, asErr := oldConfigMap.agentConfigItemValue(agentName, asKey)
	if asErr == nil {
		newConfigMap.setAgentSettingValue(agentName, asKey, val)
		err := fmt.Errorf("ParseItem: Invalid Value for agent Setting - "+
			"agentName: %s, Key: %s. Err: %s. Using Existing Value: %+v",
			agentName, key, err, val)
		return val, err
	}
	// No Existing Value for Agent. It will use the default value.
	val = itemSpec.DefaultValue()
	return val, err
}

// ParseItem - Parses the Key/Value pair into a ConfigItem and updates
//
//	newConfigMap. If there is a Parse error, it copies the corresponding value
//	from oldConfigMap
func (specMap *ConfigItemSpecMap) ParseItem(newConfigMap *ConfigItemValueMap,
	oldConfigMap *ConfigItemValueMap,
	key string, value string) (ConfigItemValue, error) {

	// First check if this is a Global Setting
	gsKey := GlobalSettingKey(key)
	itemSpec, ok := specMap.GlobalSettings[gsKey]
	if !ok {
		// Not a Global Setting. Check if this is a per-agent setting
		return specMap.parseAgentItem(newConfigMap, oldConfigMap, key, value)
	}
	// Global Setting
	val, err := itemSpec.parseValue(value)
	if err != nil {
		// Parse Error. Get the Value from old config
		val, ok = oldConfigMap.GlobalSettings[gsKey]
		if ok {
			err = fmt.Errorf("***ParseItem: Error in parsing Item. Replacing it "+
				"with existing Value. key: %s, value: %s, Existing Value: %+v. "+
				"Err: %s", key, value, val, err)
		} else {
			val = itemSpec.DefaultValue()
			err = fmt.Errorf("***ParseItem: Error in parsing Item. No Existing "+
				"Value Found. Using Default Value. key: %s, value: %s, "+
				"Default Value: %+v. Err: %s", key, value, val, err)
		}
	}
	newConfigMap.GlobalSettings[gsKey] = val
	return val, err
}

// ConfigItemValue - Stores the value of a setting
type ConfigItemValue struct {
	Key      string
	ItemType ConfigItemType

	IntValue      uint32
	StrValue      string
	BoolValue     bool
	TriStateValue TriState
}

// StringValue - Returns the value in String Format
func (val ConfigItemValue) StringValue() string {
	switch val.ItemType {
	case ConfigItemTypeBool:
		return fmt.Sprintf("%t", val.BoolValue)
	case ConfigItemTypeInt:
		return fmt.Sprintf("%d", val.IntValue)
	case ConfigItemTypeString:
		return val.StrValue
	case ConfigItemTypeTriState:
		return FormatTriState(val.TriStateValue)
	default:
		return fmt.Sprintf("UnknownType(%d)", val.ItemType)
	}
}

// ConfigItemValueMap - Maps both agent and global settings
type ConfigItemValueMap struct {
	// GlobalSettings - Map Key: GlobalSettingKey, ConfigItemValue.Key: GlobalSettingKey
	GlobalSettings map[GlobalSettingKey]ConfigItemValue
	// AgentSettings - Map Outer Key: agentName, Map Inner Key: AgentSettingKey ConfigItemValue.Key: AgentSettingKey
	AgentSettings map[string]map[AgentSettingKey]ConfigItemValue
}

func (configPtr *ConfigItemValueMap) globalConfigItemValue(
	key GlobalSettingKey) ConfigItemValue {
	val, okVal := configPtr.GlobalSettings[key]
	if okVal {
		return val
	}
	// Return Default Value
	specMap := NewConfigItemSpecMap()
	spec, ok := specMap.GlobalSettings[key]
	if ok {
		return spec.DefaultValue()
	}
	logrus.Fatalf("globalConfigItemValue - Invalid key: %s", key)
	return spec.DefaultValue()
}

func (configPtr *ConfigItemValueMap) agentConfigItemValue(agentName string,
	key AgentSettingKey) (ConfigItemValue, error) {
	agent, ok := configPtr.AgentSettings[agentName]
	var blankValue = ConfigItemValue{}
	if ok {
		val, ok := agent[key]
		if ok {
			return val, nil
		}
		return blankValue, fmt.Errorf("failed to find %s settings for %s", string(key), agentName)
	}
	return blankValue, fmt.Errorf("failed to find any per-agent settings for agent %s", agentName)
}

// AgentSettingStringValue - Gets the value of a per-agent setting for a certain agentname and per-agent key
func (configPtr *ConfigItemValueMap) AgentSettingStringValue(agentName string, agentSettingKey AgentSettingKey) string {
	val, err := configPtr.agentConfigItemValue(agentName, agentSettingKey)
	if err != nil {
		return ""
	}
	if val.ItemType != ConfigItemTypeString {
		logrus.Fatalf("Agent setting is not of type string. agent-name %s, agentSettingKey %s",
			agentName, string(agentSettingKey))
	}
	return val.StrValue
}

// GlobalValueInt - Gets a int global setting value
func (configPtr *ConfigItemValueMap) GlobalValueInt(key GlobalSettingKey) uint32 {
	val := configPtr.globalConfigItemValue(key)
	if val.ItemType == ConfigItemTypeInt {
		return val.IntValue
	} else {
		logrus.Fatalf("***Key(%s) is of Type(%d) NOT Int", key, val.ItemType)
		return 0
	}
}

// GlobalValueString - Gets a string global setting value
func (configPtr *ConfigItemValueMap) GlobalValueString(key GlobalSettingKey) string {
	val := configPtr.globalConfigItemValue(key)
	if val.ItemType == ConfigItemTypeString {
		return val.StrValue
	} else {
		logrus.Fatalf("***Key(%s) is of Type(%d) NOT String", key, val.ItemType)
		return ""
	}
}

// GlobalValueTriState - Gets a tristate global setting value
func (configPtr *ConfigItemValueMap) GlobalValueTriState(key GlobalSettingKey) TriState {
	val := configPtr.globalConfigItemValue(key)
	if val.ItemType == ConfigItemTypeTriState {
		return val.TriStateValue
	} else {
		logrus.Fatalf("***Key(%s) is of Type(%d) NOT TriState", key, val.ItemType)
		return TS_NONE
	}
}

// GlobalValueBool - Gets a boolean global setting value
func (configPtr *ConfigItemValueMap) GlobalValueBool(key GlobalSettingKey) bool {
	val := configPtr.globalConfigItemValue(key)
	if val.ItemType == ConfigItemTypeBool {
		return val.BoolValue
	} else {
		logrus.Fatalf("***Key(%s) is of Type(%d) NOT Bool", key, val.ItemType)
		return false
	}
}

// setAgentSettingValue - Sets an agent value for a certain key and agent name
func (configPtr *ConfigItemValueMap) setAgentSettingValue(
	agentName string, key AgentSettingKey, value ConfigItemValue) {
	_, ok := configPtr.AgentSettings[agentName]
	if !ok {
		// Agent Map not yet set. Create the map
		configPtr.AgentSettings[agentName] =
			make(map[AgentSettingKey]ConfigItemValue)
	}
	configPtr.AgentSettings[agentName][key] = value
}

// SetAgentSettingStringValue - Sets an agent value for a certain key and agent name
func (configPtr *ConfigItemValueMap) SetAgentSettingStringValue(
	agentName string, key AgentSettingKey, newValue string) {
	configItemValue := ConfigItemValue{
		Key:      string(key),
		ItemType: ConfigItemTypeString,
		StrValue: newValue,
	}
	configPtr.setAgentSettingValue(agentName, key, configItemValue)
}

// DelAgentValue - Deletes agent settings for an agent name and agent setting key
func (configPtr *ConfigItemValueMap) DelAgentValue(key AgentSettingKey, agentName string) {
	settingMap, ok := configPtr.AgentSettings[agentName]
	if !ok {
		return
	}
	delete(settingMap, key)
	if len(settingMap) > 0 {
		configPtr.AgentSettings[agentName] = settingMap
	} else {
		// No more settings for Agent.. So delete it from AgentSettings
		delete(configPtr.AgentSettings, agentName)
	}
}

// SetGlobalValueInt - sets a int value for a key
func (configPtr *ConfigItemValueMap) SetGlobalValueInt(key GlobalSettingKey, value uint32) {
	if configPtr.GlobalSettings == nil {
		configPtr.GlobalSettings = make(map[GlobalSettingKey]ConfigItemValue)
	}
	configPtr.GlobalSettings[key] = ConfigItemValue{
		Key:      string(key),
		ItemType: ConfigItemTypeInt,
		IntValue: value,
	}
}

// SetGlobalValueBool - sets a bool value for a key
func (configPtr *ConfigItemValueMap) SetGlobalValueBool(key GlobalSettingKey, value bool) {
	if configPtr.GlobalSettings == nil {
		configPtr.GlobalSettings = make(map[GlobalSettingKey]ConfigItemValue)
	}
	configPtr.GlobalSettings[key] = ConfigItemValue{
		Key:       string(key),
		ItemType:  ConfigItemTypeBool,
		BoolValue: value,
	}
}

// SetGlobalValueTriState - sets a tristate value for a key
func (configPtr *ConfigItemValueMap) SetGlobalValueTriState(key GlobalSettingKey, value TriState) {
	if configPtr.GlobalSettings == nil {
		configPtr.GlobalSettings = make(map[GlobalSettingKey]ConfigItemValue)
	}
	configPtr.GlobalSettings[key] = ConfigItemValue{
		Key:           string(key),
		ItemType:      ConfigItemTypeTriState,
		TriStateValue: value,
	}
}

// SetGlobalValueString - sets a string value for a key
func (configPtr *ConfigItemValueMap) SetGlobalValueString(key GlobalSettingKey, value string) {
	if configPtr.GlobalSettings == nil {
		configPtr.GlobalSettings = make(map[GlobalSettingKey]ConfigItemValue)
	}
	configPtr.GlobalSettings[key] = ConfigItemValue{
		Key:      string(key),
		ItemType: ConfigItemTypeString,
		StrValue: value,
	}
}

// ResetGlobalValue - resets global value to default
func (configPtr *ConfigItemValueMap) ResetGlobalValue(key GlobalSettingKey) {
	specMap := NewConfigItemSpecMap()
	configPtr.GlobalSettings[key] = specMap.GlobalSettings[key].DefaultValue()
}

func (configSpec ConfigItemSpec) parseValue(itemValue string) (ConfigItemValue, error) {
	value := configSpec.DefaultValue()
	var retErr error
	switch configSpec.ItemType {
	case ConfigItemTypeInt:
		i64, err := strconv.ParseUint(itemValue, 10, 32)
		if err == nil {
			val := uint32(i64)
			if val > configSpec.IntMax || val < configSpec.IntMin {
				retErr = fmt.Errorf("value out of bounds. Parsed value: %d, Max: %d, Min: %d",
					val, configSpec.IntMax, configSpec.IntMin)
			} else {
				value.IntValue = val
			}
		} else {
			value.IntValue = configSpec.IntDefault
			retErr = err
		}
	case ConfigItemTypeTriState:
		newTs, err := ParseTriState(itemValue)
		if err == nil {
			value.TriStateValue = newTs
		} else {
			value.TriStateValue = configSpec.TriStateDefault
			retErr = err
		}
	case ConfigItemTypeBool:
		newBool, err := strconv.ParseBool(itemValue)
		if err == nil {
			value.BoolValue = newBool
		} else {
			value.BoolValue = configSpec.BoolDefault
			retErr = err
		}
	case ConfigItemTypeString:
		err := configSpec.StringValidator(itemValue)
		if err == nil {
			value.StrValue = itemValue
		} else {
			retErr = err
		}
	}
	return value, retErr
}

// NewConfigItemSpecMap - Creates a specmap based on default values
func NewConfigItemSpecMap() ConfigItemSpecMap {
	eveMemoryLimitInBytes, err := GetEveMemoryLimitInBytes()
	if err != nil {
		logrus.Errorf("getEveMemoryLimitInBytes failed: %v", err)
	}
	// Round up to the nearest MiB
	eveMemoryLimitInMiB := base.ClampToUint32(base.RoundUpToMbytes(eveMemoryLimitInBytes))
	var configItemSpecMap ConfigItemSpecMap
	configItemSpecMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemSpec)
	configItemSpecMap.AgentSettings = make(map[AgentSettingKey]ConfigItemSpec)

	// timer.config.interval(seconds)
	// MaxValue needs to be limited. If configured too high, the device will wait
	// too long to get next config and is practically unreachable for any config
	// changes or reboot through cloud.
	configItemSpecMap.AddIntItem(ConfigInterval, MinuteInSec, 5, 24*HourInSec)
	// Additional safety to periodically fetch the controller certificate
	// Useful for odd cases when the triggered updates do not work.
	configItemSpecMap.AddIntItem(CertInterval, 24*HourInSec, MinuteInSec, 0xFFFFFFFF)
	// timer.metric.diskscan.interval (seconds)
	// Shorter interval can lead to device scanning the disk frequently which is a costly operation.
	configItemSpecMap.AddIntItem(DiskScanMetricInterval, 5*MinuteInSec, 5, HourInSec)
	// timer.metric.interval (seconds)
	// Need to be careful about max value. Controller may use metric message to
	// update status of device (online / suspect etc ).
	configItemSpecMap.AddIntItem(MetricInterval, MinuteInSec, 5, HourInSec)
	// timer.metric.hardwarehealth.interval (seconds)
	// Default value 12 hours minimum value 6 hours.
	configItemSpecMap.AddIntItem(HardwareHealthInterval, 12*HourInSec, 6*HourInSec, 0xFFFFFFFF)
	// timer.deviceinfo.interval (seconds)
	// Forces the device to send device info to the controller at least once in a while.
	// Default value 10 minutes, minimum value 30 seconds
	configItemSpecMap.AddIntItem(DevInfoInterval, 10*MinuteInSec, 30, 0xFFFFFFFF)
	// timer.reboot.no.network (seconds) - reboot after no controller connectivity
	// Max designed to allow the option of never rebooting even if device
	//  can't connect to the cloud
	configItemSpecMap.AddIntItem(ResetIfCloudGoneTime, 7*24*HourInSec, 2*MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(FallbackIfCloudGoneTime, 5*MinuteInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(MintimeUpdateSuccess, 10*MinuteInSec, 30, HourInSec)
	configItemSpecMap.AddIntItem(VdiskGCTime, HourInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(DeferContentDelete, 0, 0, 24*HourInSec)
	configItemSpecMap.AddIntItem(DownloadRetryTime, 10*MinuteInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(DownloadStalledTime, 10*MinuteInSec, 20, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(DomainBootRetryTime, 10*MinuteInSec, 10, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetworkGeoRedoTime, HourInSec, 60, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetworkGeoRetryTime, 10*MinuteInSec, 5, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetworkTestDuration, 30, 10, HourInSec)
	configItemSpecMap.AddIntItem(NetworkTestInterval, 5*MinuteInSec, MinuteInSec, HourInSec)
	configItemSpecMap.AddIntItem(NetworkTestFailInterval, 5*MinuteInSec, MinuteInSec, HourInSec)
	configItemSpecMap.AddIntItem(NetworkTestBetterInterval, 10*MinuteInSec, 0, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetworkTestTimeout, 15, 0, HourInSec)
	configItemSpecMap.AddIntItem(NetworkSendTimeout, 2*MinuteInSec, 0, HourInSec)
	configItemSpecMap.AddIntItem(NetworkDialTimeout, 10, 0, HourInSec)
	configItemSpecMap.AddIntItem(LocationCloudInterval, HourInSec, 5*MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(LocationAppInterval, 20, 5, HourInSec)
	configItemSpecMap.AddIntItem(NTPSourcesInterval, 10*MinuteInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(Dom0MinDiskUsagePercent, 20, 20, 80)
	configItemSpecMap.AddIntItem(AppContainerStatsInterval, 5*MinuteInSec, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(VaultReadyCutOffTime, 5*MinuteInSec, MinuteInSec, 0xFFFFFFFF)
	// VaultTrimMaxSecs: default 30 min; 0 = unlimited (run to completion)
	configItemSpecMap.AddIntItem(VaultTrimMaxSecs, 30*MinuteInSec, 0, 0xFFFFFFFF)
	// VaultTrimCron / ZFSPoolTrimCron: weekends at 02:00 / 03:00 (staggered)
	configItemSpecMap.AddStringItem(VaultTrimCron, "0 2 * * 6,0", cronValidator)
	configItemSpecMap.AddStringItem(ZFSPoolTrimCron, "0 3 * * 6,0", cronValidator)
	// ZFSPoolTrimRate: default 1.5 MiB/s per disk, one pass over 1 TB of free
	// space on a disk in about a week
	configItemSpecMap.AddIntItem(ZFSPoolTrimRate, 1536*1024, 64*1024, 0xFFFFFFFF)
	// Dom0DiskUsageMaxBytes - Default is 2GB, min is 100MB
	configItemSpecMap.AddIntItem(Dom0DiskUsageMaxBytes, 2*1024*1024*1024,
		100*1024*1024, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(StorageZfsReserved, 20, 1, 99)
	// VaultTrimCreditMarginPercent: default 5%; 100 disables the credit
	configItemSpecMap.AddIntItem(VaultTrimCreditMarginPercent, 5, 0, 100)
	// LonghornDiskReservedGB - Default 2 GB. 0 = no reservation. LonghornDiskReservedGBDisabled = disable override.
	configItemSpecMap.AddIntItem(LonghornDiskReservedGB, 2, 0, LonghornDiskReservedGBDisabled)
	configItemSpecMap.AddIntItem(ForceFallbackCounter, 0, 0, 0xFFFFFFFF)
	//
	// Go garbage collector configuration section
	//
	// Default GOGC memory limit is 0
	configItemSpecMap.AddIntItem(GOGCMemoryLimitInBytes, 0, 0, 0xFFFFFFFF)
	// Default GOGC target percentage is 100, 0 means disable GC
	configItemSpecMap.AddIntItem(GOGCPercent, 100, 0, 500)
	// Default forced GOGC interval in seconds, 0 means disable forced GC
	configItemSpecMap.AddIntItem(GOGCForcedIntervalInSec, 10, 0, 1000)
	// Default forced GOGC growth memory in MiB
	configItemSpecMap.AddIntItem(GOGCForcedGrowthMemInMiB, 50, 10, 1024)
	// Default forced GOGC growth memory percent
	configItemSpecMap.AddIntItem(GOGCForcedGrowthMemPerc, 20, 5, 300)
	//
	configItemSpecMap.AddIntItem(EveMemoryLimitInBytes, base.ClampToUint32(eveMemoryLimitInBytes),
		base.ClampToUint32(eveMemoryLimitInBytes), 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(EveMemoryLimitInMiB, eveMemoryLimitInMiB,
		eveMemoryLimitInMiB, 0xFFFFFFFF)
	// Limit manual vmm overhead override to 1 PiB
	configItemSpecMap.AddIntItem(VmmMemoryLimitInMiB, 0, 0, base.ClampToUint32(1024*1024*1024))
	// LogRemainToSendMBytes - Default is 2 Gbytes, minimum is 10 Mbytes
	configItemSpecMap.AddIntItem(LogRemainToSendMBytes, 2048, 10, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(DownloadMaxPortCost, 0, 0, 255)
	configItemSpecMap.AddIntItem(BlobDownloadMaxRetries, 5, 1, 10)
	configItemSpecMap.AddIntItem(VolumemgrWorkerPoolSize, DefaultVolumemgrWorkerPoolSize, 1, 200)
	configItemSpecMap.AddIntItem(DownloaderTransportHandlers, DefaultDownloaderTransportHandlers, 1, 1024)

	// Goroutine Leak Detection section
	configItemSpecMap.AddIntItem(GoroutineLeakDetectionThreshold, 5000, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(GoroutineLeakDetectionCheckIntervalMinutes, 1, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(GoroutineLeakDetectionCheckWindowMinutes, 10, 10, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(GoroutineLeakDetectionKeepStatsHours, 24, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(GoroutineLeakDetectionCooldownMinutes, 5, 1, 0xFFFFFFFF)

	// Kubernetes Drain Section
	configItemSpecMap.AddIntItem(KubernetesDrainTimeout, DefaultDrainTimeoutHours, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(DrainSkipK8sAPINotReachableTimeout, DefaultDrainSkipK8sAPINotReachableTimeoutSeconds, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(KubernetesDrainAllNodesConfigMultiple, DefaultClusterWideDetectWindowMultiple, 1, 1000)
	configItemSpecMap.AddIntItem(KubernetesDrainQuorumWaitTimeout, DefaultDrainQuorumWaitTimeoutSeconds, 1, 0xFFFFFFFF)
	// Internal Memory Monitoring section
	configItemSpecMap.AddBoolItem(InternalMemoryMonitorStoreEnabled, true)
	configItemSpecMap.AddBoolItem(InternalMemoryMonitorAnalyzeEnabled, true)

	// Add Bool Items
	configItemSpecMap.AddBoolItem(UsbAccess, true) // Controller likely default to false
	configItemSpecMap.AddBoolItem(VgaAccess, true) // Controller likely default to false
	configItemSpecMap.AddBoolItem(AllowAppVnc, false)
	configItemSpecMap.AddBoolItem(IgnoreMemoryCheckForApps, false)
	configItemSpecMap.AddBoolItem(IgnoreDiskCheckForApps, false)
	configItemSpecMap.AddBoolItem(AllowLogFastupload, false)
	configItemSpecMap.AddBoolItem(DisableDHCPAllOnesNetMask, false)
	configItemSpecMap.AddBoolItem(ProcessCloudInitMultiPart, false)
	configItemSpecMap.AddBoolItem(ConsoleAccess, true) // Controller likely default to false
	configItemSpecMap.AddBoolItem(VncShimVMAccess, false)
	configItemSpecMap.AddBoolItem(EnableARPSnoop, true)
	configItemSpecMap.AddIntItem(ARPSnoopIPExpiry, 10*MinuteInSec, 5, 24*HourInSec)
	configItemSpecMap.AddBoolItem(AppAllowAnySourceAddr, false)
	configItemSpecMap.AddBoolItem(WwanQueryVisibleProviders, false)
	configItemSpecMap.AddBoolItem(WwanModemRecoveryWatchdog, false)
	configItemSpecMap.AddBoolItem(WwanModemRecoveryReloadDrivers, false)
	configItemSpecMap.AddBoolItem(WwanModemRecoveryRestartModemManager, false)
	configItemSpecMap.AddBoolItem(NetworkLocalLegacyMACAddress, false)
	configItemSpecMap.AddBoolItem(MemoryMonitorEnabled, false)
	configItemSpecMap.AddBoolItem(DHCPEnableVendorClassID, true)
	configItemSpecMap.AddBoolItem(EnableEFIDebug, false)
	configItemSpecMap.AddBoolItem(QemuProcessCore, true)
	configItemSpecMap.AddBoolItem(QemuGuestCore, true)
	configItemSpecMap.AddBoolItem(QemuProcessCoreGuestRAM, false)
	configItemSpecMap.AddBoolItem(QemuPauseOnCrash, false)
	configItemSpecMap.AddStringItem(QemuTraceEvents, "", blankValidator)
	configItemSpecMap.AddBoolItem(QemuGdb, false)
	configItemSpecMap.AddBoolItem(QemuIgpuNoMmap, false)
	configItemSpecMap.AddBoolItem(DataStoreAllowInsecureAuth, false)

	// Add TriState Items
	configItemSpecMap.AddTriStateItem(NetworkFallbackAnyEth, TS_DISABLED)
	configItemSpecMap.AddTriStateItem(MaintenanceMode, TS_NONE)
	configItemSpecMap.AddTriStateItem(AirGapMode, TS_NONE)

	// Add String Items
	configItemSpecMap.AddStringItem(SSHAuthorizedKeys, "", blankValidator)
	configItemSpecMap.AddStringItem(DefaultLogLevel, "info", validateLogLevel)
	configItemSpecMap.AddStringItem(DefaultRemoteLogLevel, "info", validateLogLevel)
	configItemSpecMap.AddStringItem(SyslogLogLevel, "info", validateSyslogKernelLevel)
	configItemSpecMap.AddStringItem(KernelLogLevel, "info", validateSyslogKernelLevel)
	configItemSpecMap.AddStringItem(SyslogRemoteLogLevel, "info", validateSyslogKernelLevel)
	configItemSpecMap.AddStringItem(KernelRemoteLogLevel, "info", validateSyslogKernelLevel)
	configItemSpecMap.AddStringItem(FmlCustomResolution, FmlResolutionUnset, blankValidator)
	configItemSpecMap.AddStringItem(AppBootOrder, "", validateBootOrder)
	configItemSpecMap.AddStringItem(TUIMonitorLogLevel, "info", blankValidator)
	configItemSpecMap.AddStringItem(IGPUGOPFile, "", validateGOPRomFilename)
	configItemSpecMap.AddStringItem(EdgeviewPublicKeys, "", blankValidator)

	// Log deduplication and filtering settings
	configItemSpecMap.AddIntItem(LogDedupWindowSize, 0, 0, 0xFFFFFFFF)
	configItemSpecMap.AddStringItem(LogFilenamesToCount, "", blankValidator)
	configItemSpecMap.AddStringItem(LogFilenamesToFilter, "", blankValidator)

	// Vector
	configItemSpecMap.AddBoolItem(VectorEnabled, true)
	configItemSpecMap.AddStringItem(VectorConfig, "", base64Validator)

	// Add Agent Settings
	configItemSpecMap.AddAgentSettingStringItem(LogLevel, "info", validateLogLevel)
	configItemSpecMap.AddAgentSettingStringItem(RemoteLogLevel, "info", validateLogLevel)

	// Add NetDump settings
	configItemSpecMap.AddBoolItem(NetDumpEnable, true)
	configItemSpecMap.AddIntItem(NetDumpTopicPreOnboardInterval, HourInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetDumpTopicPostOnboardInterval, 24*HourInSec, MinuteInSec, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(NetDumpTopicMaxCount, 10, 1, 0xFFFFFFFF)
	configItemSpecMap.AddBoolItem(NetDumpDownloaderPCAP, false)
	configItemSpecMap.AddBoolItem(NetDumpDownloaderHTTPWithFieldValue, false)

	// Add Metadata Server Prometheus metrics limits settings
	configItemSpecMap.AddIntItem(MsrvPrometheusMetricsRequestPerSecond, 1, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(MsrvPrometheusMetricsBurst, 10, 1, 0xFFFFFFFF)
	configItemSpecMap.AddIntItem(MsrvPrometheusMetricsIdleTimeoutSeconds, 4*MinuteInSec, 1, 0xFFFFFFFF)

	// Add diag probing settings
	configItemSpecMap.AddStringItem(DiagProbeRemoteHTTPEndpoint, "www.google.com", makeURLValidator("http", true))
	configItemSpecMap.AddStringItem(DiagProbeRemoteHTTPSEndpoint, "www.google.com", makeURLValidator("https", false))

	// TCP MSS Clamping
	configItemSpecMap.AddBoolItem(EnableTCPMSSClamping, true)

	//K3s Settings
	configItemSpecMap.AddStringItem(K3sConfigOverride, "", base64Validator)
	configItemSpecMap.AddStringItem(K3sVersionOverride, "", k3sVersionValidator)
	configItemSpecMap.AddStringItem(KubernetesVmiDescheduleEvents, "", blankValidator)
	// KubernetesVmiDeschedulePeriodicSettle - three minutes by default, so that a
	// node that keeps failing does not pull apps back and forth, each move
	// restarting them. The minimum is the app-status tick the check runs on.
	configItemSpecMap.AddIntItem(KubernetesVmiDeschedulePeriodicSettle, 3*MinuteInSec,
		10, 24*HourInSec)
	// DnidOutageThresholdForUsage - ten minutes by default. The minimum is a
	// minute rather than zero: at zero a backup would take over as soon as
	// the node-monitor grace period elapsed, which defeats the point of
	// requiring a sustained outage, and anything under the eve-app-op lease
	// duration is floored by lease handover anyway.
	configItemSpecMap.AddIntItem(DnidOutageThresholdForUsage, 10*MinuteInSec,
		MinuteInSec, 24*HourInSec)
	// LonghornSnapshotCron - Default daily at midnight. Empty string = disable recurring snapshots.
	configItemSpecMap.AddStringItem(LonghornSnapshotCron, "0 0 * * *", cronValidator)
	configItemSpecMap.AddStringItem(LonghornNodeDrainPolicy,
		LonghornNodeDrainPolicyBlockIfContainsLastReplica, validateLonghornNodeDrainPolicy)

	// SCEP settings
	configItemSpecMap.AddIntItem(SCEPRetryInterval, 5*MinuteInSec, MinuteInSec, HourInSec)

	// PNAC settings
	configItemSpecMap.AddIntItem(PnacDHCPReacquireMaxRetries, 4, 0, 8)

	// LPS settings
	configItemSpecMap.AddIntItem(LpsProfileInterval, MinuteInSec, 3, HourInSec)
	configItemSpecMap.AddIntItem(LpsRadioInterval, 5, 3, HourInSec)
	configItemSpecMap.AddIntItem(LpsAppInfoInterval, MinuteInSec, 3, HourInSec)
	configItemSpecMap.AddIntItem(LpsDevInfoInterval, MinuteInSec, 3, HourInSec)
	configItemSpecMap.AddIntItem(LpsNetworkInterval, MinuteInSec, 3, HourInSec)
	configItemSpecMap.AddIntItem(LpsAppBootInfoInterval, MinuteInSec, 3, HourInSec)

	return configItemSpecMap
}

// validateLogLevel - make sure the log level has one of the supported values
func validateLogLevel(level string) error {
	switch level {
	case "none", "all":
		return nil
	default:
		_, err := logrus.ParseLevel(level)
		return err
	}
}

// validateBootOrder - make sure the boot order has one of the supported values
func validateBootOrder(bootOrder string) error {
	switch bootOrder {
	case "", "usb", "nousb":
		return nil
	default:
		return fmt.Errorf("validateBootOrder: invalid boot order '%s', must be '', 'usb', or 'nousb'", bootOrder)
	}
}

func validateLonghornNodeDrainPolicy(policy string) error {
	switch policy {
	case LonghornNodeDrainPolicyBlockForEviction,
		LonghornNodeDrainPolicyBlockIfContainsLastReplica,
		LonghornNodeDrainPolicyAllowIfReplicaIsStopped,
		LonghornNodeDrainPolicyAlwaysAllow:
		return nil
	default:
		return fmt.Errorf("validateLonghornNodeDrainPolicy: invalid value %q", policy)
	}
}

// validateGOPRomFilename - require a plain basename with no path separators
// or traversal components.  Empty is allowed and means "use the bundled
// VfioIgdPkg ROM".  The file is loaded from /persist/vault/gop/ at runtime.
func validateGOPRomFilename(filename string) error {
	if filename == "" {
		return nil
	}
	if strings.ContainsAny(filename, `/\`) || filename == ".." || filename == "." {
		return fmt.Errorf("validateGOPRomFilename: %q must be a basename under /persist/vault/gop (no path separators)", filename)
	}
	return nil
}

// validateSyslogKernelLevel - Wrapper for validating syslog and kernel
// loglevels.
func validateSyslogKernelLevel(level string) error {
	_, ok := SyslogKernelLogLevelNum[level]
	if !ok {
		return fmt.Errorf("validateSyslogKernelLevel: unknown loglevel '%v'", level)
	}
	return nil
}

// makeURLValidator returns a validator that checks if an address is either empty,
// a hostname with no scheme, or a valid URL using the specified allowed scheme.
// If allowIP is false, bare or scheme-prefixed IP addresses are rejected.
func makeURLValidator(allowedScheme string, allowIP bool) func(addr string) error {
	return func(addr string) error {
		if addr == "" {
			// Accept empty value.
			return nil
		}
		u, err := parseURL(addr, allowedScheme)
		if err != nil {
			return err
		}
		if !allowIP && net.ParseIP(u.Hostname()) != nil {
			return fmt.Errorf("IP addresses are not allowed: %q", u.Hostname())
		}
		if strings.ToLower(u.Scheme) != strings.ToLower(allowedScheme) {
			return fmt.Errorf("invalid URL scheme: %q (expected %q)",
				u.Scheme, allowedScheme)
		}
		return nil
	}
}

// parseURL parses the provided address into a *url.URL.
// If no scheme is provided, it prepends the default scheme.
func parseURL(address, defaultScheme string) (*url.URL, error) {
	if address == "" {
		return nil, fmt.Errorf("address cannot be empty")
	}
	if !strings.Contains(address, "://") {
		address = defaultScheme + "://" + address
	}
	return url.Parse(address)
}

// GetDiagRemoteEndpointURLs returns diagnostic probe endpoint URLs configured
// in the provided ConfigItemValueMap. It looks up both HTTP and HTTPS endpoints,
// parses them into *url.URL values with the correct scheme enforced, and
// returns a slice containing all successfully parsed URLs.
func GetDiagRemoteEndpointURLs(log *base.LogObject, gcp *ConfigItemValueMap) []*url.URL {
	if gcp == nil {
		return nil
	}
	var diagURLs []*url.URL
	httpEp := gcp.GlobalValueString(DiagProbeRemoteHTTPEndpoint)
	if httpEp != "" {
		httpEpURL, err := parseURL(httpEp, "http")
		if err != nil {
			log.Errorf("Failed to build URL for %s: %v",
				DiagProbeRemoteHTTPEndpoint, err)
		} else {
			diagURLs = append(diagURLs, httpEpURL)
		}
	}
	httpsEp := gcp.GlobalValueString(DiagProbeRemoteHTTPSEndpoint)
	if httpsEp != "" {
		httpsEpURL, err := parseURL(httpsEp, "https")
		if err != nil {
			log.Errorf("Failed to build URL for %s: %v",
				DiagProbeRemoteHTTPSEndpoint, err)
		} else {
			diagURLs = append(diagURLs, httpsEpURL)
		}
	}
	return diagURLs
}

// blankValidator - A validator that accepts any string
func blankValidator(s string) error {
	return nil
}

// CronMatch reports whether t matches a 5-field cron spec that has already
// passed cronValidator. Supports *, numeric values, comma lists, and ranges.
// Weekday field treats both 0 and 7 as Sunday.
func CronMatch(spec string, t time.Time) bool {
	if spec == "" {
		return false
	}
	fields := strings.Fields(spec)
	if len(fields) != 5 {
		return false
	}
	vals := [5]int{t.Minute(), t.Hour(), t.Day(), int(t.Month()), int(t.Weekday())}
	// [lo, hi] inclusive range per field; used as the base/bound for "*" and
	// "*/n" so a step starts at the field minimum (1 for day-of-month/month),
	// matching standard cron. Must stay in sync with cronValidator.
	fieldRanges := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		if !cronFieldMatch(f, vals[i], fieldRanges[i][0], fieldRanges[i][1], i == 4) {
			return false
		}
	}
	return true
}

// CronShouldFire reports whether a scheduled action should fire at time t.
// It combines CronMatch with single-minute deduplication: the action fires
// only when the spec matches AND the truncated minute differs from *lastFired.
// On a match, *lastFired is updated. Designed for use inside a
// time.NewTicker(time.Minute) loop; spec="" is always false.
func CronShouldFire(spec string, t time.Time, lastFired *time.Time) bool {
	tMin := t.Truncate(time.Minute)
	if CronMatch(spec, t) && tMin != *lastFired {
		*lastFired = tMin
		return true
	}
	return false
}

// cronFieldMatch reports whether val matches a single cron field token.
// fieldLo/fieldHi are the field's inclusive valid range, used as the base and
// bound for "*"/"*/n". isWeekday causes both 0 and 7 to match Sunday (val
// always 0-6 from time).
func cronFieldMatch(field string, val, fieldLo, fieldHi int, isWeekday bool) bool {
	for _, atom := range strings.Split(field, ",") {
		if cronAtomMatch(atom, val, fieldLo, fieldHi, isWeekday) {
			return true
		}
	}
	return false
}

func cronAtomMatch(atom string, val, fieldLo, fieldHi int, isWeekday bool) bool {
	if atom == "*" {
		return true
	}
	// Step: */n or lo-hi/n
	step := 1
	if idx := strings.Index(atom, "/"); idx >= 0 {
		s, err := strconv.Atoi(atom[idx+1:])
		if err != nil || s <= 0 {
			return false
		}
		step = s
		atom = atom[:idx]
	}
	// Range: lo-hi or single value
	var lo, hi int
	if idx := strings.Index(atom, "-"); idx >= 0 {
		var err1, err2 error
		lo, err1 = strconv.Atoi(atom[:idx])
		hi, err2 = strconv.Atoi(atom[idx+1:])
		if err1 != nil || err2 != nil {
			return false
		}
	} else if atom == "*" {
		// Bare "*" (with a step): iterate the full field range so "*/n"
		// starts at the field minimum, matching standard cron.
		lo, hi = fieldLo, fieldHi
	} else {
		n, err := strconv.Atoi(atom)
		if err != nil {
			return false
		}
		if isWeekday && n == 7 {
			n = 0
		}
		lo, hi = n, n
	}
	for v := lo; v <= hi; v += step {
		check := v
		if isWeekday && check == 7 {
			check = 0
		}
		if check == val {
			return true
		}
	}
	return false
}

// cronValidator accepts empty (feature disabled) or standard 5-field cron expressions.
// It rejects non-5-field forms (@hourly, 6-field, etc.), fields with invalid characters,
// and field values that fall outside each position's valid numeric range.
func cronValidator(s string) error {
	if s == "" {
		return nil
	}
	fields := strings.Fields(s)
	if len(fields) != 5 {
		return fmt.Errorf("cronValidator: %q must be empty or a 5-field cron expression (got %d fields)", s, len(fields))
	}
	// [lo, hi] inclusive range for minute, hour, day-of-month, month, day-of-week.
	fieldRanges := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		for _, c := range f {
			if !strings.ContainsRune("0123456789*/-,", c) {
				return fmt.Errorf("cronValidator: %q contains invalid character %q in field %q", s, c, f)
			}
		}
		lo, hi := fieldRanges[i][0], fieldRanges[i][1]
		for _, atom := range strings.Split(f, ",") {
			// Strip step suffix: "*/5" → "*", "1-31/7" → "1-31".
			valuePart := strings.SplitN(atom, "/", 2)[0]
			if valuePart == "*" {
				continue
			}
			for _, token := range strings.Split(valuePart, "-") {
				if token == "" || token == "*" {
					continue
				}
				n, err := strconv.Atoi(token)
				if err != nil {
					return fmt.Errorf("cronValidator: %q contains non-numeric token %q in field %q", s, token, f)
				}
				if n < lo || n > hi {
					return fmt.Errorf("cronValidator: %q field %d value %d out of range [%d, %d]", s, i+1, n, lo, hi)
				}
			}
		}
	}
	return nil
}

func base64Validator(s string) error {
	_, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("base64Validator: %s is not a valid base64 string: %w", s, err)
	}
	return nil
}

func makeSemverValidator(metadataPrefix string, constraintStrings []string) func(destVer string) error {
	return func(destVer string) error {
		if destVer == "" {
			// Accept empty value.
			return nil
		}
		v, err := semver.NewVersion(destVer)
		if err != nil {
			return fmt.Errorf("semverValidator: %s is not a valid version format: %w", destVer, err)
		}

		for _, constraintStr := range constraintStrings {
			c, err := semver.NewConstraint(constraintStr)
			if err != nil {
				return err
			}
			if !c.Check(v) {
				return fmt.Errorf("Requested version denied due to constraint %s", constraintStr)
			}
		}

		if metadataPrefix != "" {
			metadata := v.Metadata()
			if metadata == "" || !strings.HasPrefix(metadata, metadataPrefix) {
				return fmt.Errorf("Version has invalid metadata format")
			}
		}
		return nil
	}
}

func k3sVersionValidator(destVer string) error {
	if !base.IsHVTypeKube() {
		return nil
	}
	if destVer == "" {
		// Accept empty value.
		return nil
	}
	if _, err := os.Stat(K3sInitialVersionPath); err != nil {
		return fmt.Errorf("kube has not yet initialized k3s")
	}
	initialK3sVersionBytes, err := os.ReadFile(K3sInitialVersionPath)
	if err != nil {
		return fmt.Errorf("Unable to read %s:%v", K3sInitialVersionPath, err)
	}
	initialK3sDowngradeConstraint := ">=" + string(initialK3sVersionBytes)

	return makeSemverValidator("k3s", []string{"~1.x", initialK3sDowngradeConstraint})(destVer)
}

// NewConfigItemValueMap - Create new instance of ConfigItemValueMap
func NewConfigItemValueMap() *ConfigItemValueMap {
	var valueMap ConfigItemValueMap
	valueMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemValue)
	valueMap.AgentSettings = make(map[string]map[AgentSettingKey]ConfigItemValue)
	return &valueMap
}

// DefaultConfigItemValueMap - converts default specmap into value map
func DefaultConfigItemValueMap() *ConfigItemValueMap {
	configMap := NewConfigItemSpecMap()
	valueMapPtr := NewConfigItemValueMap()

	for key, configItemSpec := range configMap.GlobalSettings {
		valueMapPtr.GlobalSettings[key] = configItemSpec.DefaultValue()
	}
	// By default there are no per-agent settings.
	return valueMapPtr
}

// UpdateItemValues brings in any of the source items into the ConfigItemValueMap
func (configPtr *ConfigItemValueMap) UpdateItemValues(source *ConfigItemValueMap) {

	for key, val := range source.GlobalSettings {
		configPtr.GlobalSettings[key] = val
	}

	for agentName, agentSettingMap := range source.AgentSettings {
		if _, ok := configPtr.AgentSettings[agentName]; !ok {
			configPtr.AgentSettings[agentName] = make(map[AgentSettingKey]ConfigItemValue)
		}
		for setting, value := range agentSettingMap {
			configPtr.AgentSettings[agentName][setting] = value
		}
	}
}

func agentSettingKeyFromLegacyKey(key string) string {
	components := strings.Split(key, ".")
	if len(components) < 3 {
		return ""
	}
	agentKey := components[0] + "." + strings.Join(components[2:], ".")
	return agentKey
}
