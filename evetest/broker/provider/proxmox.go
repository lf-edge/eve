// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lf-edge/eve/evetest/constants"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/lf-edge/eve/evetest/logger"
	"github.com/lf-edge/eve/evetest/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/luthermonson/go-proxmox"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// ProxmoxProvider manages the lifecycle of VMs on a Proxmox VE host purely
// through the Proxmox REST API (using github.com/luthermonson/go-proxmox).
type ProxmoxProvider struct {
	conf ProxmoxProviderConf

	// devMutex guards only the bookkeeping maps below (devices, pending, watchers)
	// -- never a Proxmox API call, waitTask, or retry/sleep. This broker
	// process is shared by every client session, so a devMutex held across a slow
	// or hung Proxmox call would stall every other session's device operations
	// for as long as that call takes. Methods instead take devMutex only to
	// look up/reserve/commit a *proxmoxDevice map entry, do the actual Proxmox
	// work unlocked, and take devMutex again only to persist the small bits of
	// resulting state (map membership, dev.status, console logger handles)
	// that other methods also read under devMutex.
	//
	// Lock ordering invariant: sdnMutex is always acquired before devMutex, never
	// the reverse (see teardownUnusedNetworks) -- keep this one-directional to
	// avoid an AB-BA deadlock.
	devMutex sync.Mutex

	// sdnMutex serializes the cluster-wide SDN zone/VNet check-then-create
	// (ensureXConnectNetwork/ensureZone/createVNet) and delete+apply
	// (teardownUnusedNetworks) paths, and the networks map they maintain.
	// Unlike per-device VM state, SDN zones/VNets are genuine cluster-wide
	// Proxmox resources shared by every session, so concurrent check-then-act
	// sequences against them need serialization for correctness, not just to
	// avoid contention -- this is deliberately a separate lock from devMutex so
	// it never blocks unrelated per-device operations (or vice versa). See
	// devMutex's doc comment for the lock ordering invariant between the two.
	sdnMutex sync.Mutex

	// vmIDMutex serializes VMID allocation with VM creation in SetupDevice:
	// Proxmox's "next free ID" endpoint doesn't reserve anything, so two
	// concurrent callers can get the same ID and the second create then
	// fails with "VM <id> already exists". It covers allocation,
	// buildVMOptions (bakes the ID into tap names) and the create call, and
	// also every stop or delete of a VM by its VMID (see callOwnedVM), so
	// that a VMID cannot be allocated again between the check that the VM is
	// still ours and the call. It never covers the disk/firmware uploads,
	// waitTask or the pauses between retries. The periodic orphan sweep holds
	// it while it lists the VMs, so that every VM it lists is either owned by
	// a device already, or not at all (see listVMsAndOwnedIDs). It is
	// acquired before devMutex, never after.
	vmIDMutex sync.Mutex

	// uploadSeq numbers the device setups, to give the import volumes of each
	// setup unique names (see proxmoxDevice.uploadName).
	uploadSeq atomic.Uint64

	// stopSweep, closed by Close, stops the periodic orphan sweep.
	stopSweep chan struct{}
	closeOnce sync.Once

	// sdnApplyMutex keeps VM starts from overlapping an SDN apply. Applying
	// SDN restarts the zone's dnsmasq, and a VM starting meanwhile fails: PVE's
	// network script reloads that same dnsmasq to add the VM's DHCP mapping,
	// fails while dnsmasq is stopped, and QEMU exits. applySDN holds it for
	// writing, VM starts for reading. It is a leaf lock: nothing else is
	// acquired while holding it.
	sdnApplyMutex sync.RWMutex

	client *proxmox.Client

	// supportedArchs is the node architecture, learned at construction time.
	supportedArchs []api.ArchType

	// watchers holds all registered watchers for device lifecycle events.
	// The key is device name (without prefix). Guarded by devMutex.
	watchers map[string][]chan DeviceStatus

	// devices created by SetupDevice (and not yet removed by TeardownDevice).
	// The key is device name (without prefix). Guarded by devMutex.
	devices map[string]*proxmoxDevice

	// pending holds devices currently inside SetupDevice, not yet committed to
	// devices. A name is reserved with a nil value before the *proxmoxDevice
	// exists (so a concurrent SetupDevice call for the same name fails fast
	// instead of racing to create two VMs under one name), then updated to
	// the real pointer once constructed. teardownUnusedNetworks reads these
	// pending devices' ifaces too, not just devices': resolveDeviceNetworks
	// can create and start using a network well before the device is
	// committed to devices, and that network must not look unused in the
	// meantime. Guarded by devMutex.
	pending map[string]*proxmoxDevice

	// networks (SDN VNets) created by SetupDevice and used by at least one
	// device. The key is the unprefixed evetest network name. Guarded by
	// sdnMutex, not devMutex.
	networks map[string]*proxmoxNetwork

	// sshClient is the SSH connection to the PVE host through which the
	// devices' evetest QMP monitors are reached (see deviceQMP). Dialed on
	// first use and dropped after a failure so the next use redials. Guarded
	// by sshMutex.
	sshMutex  sync.Mutex
	sshClient *ssh.Client
}

// ProxmoxProviderConf : configuration for the Proxmox provider.
type ProxmoxProviderConf struct {
	CommonProviderConf

	// APIURL is the Proxmox VE REST API base URL,
	// e.g. "https://192.168.1.50:8006/api2/json".
	APIURL string
	// Password is the password for the "root@pam" Proxmox user. An API token
	// cannot be used here: Proxmox hardcodes several VM config options (e.g.
	// "hookscript", "args") as settable only by a real "root@pam" session,
	// regardless of a token's assigned privileges/ACLs.
	Password string
	// Node is the Proxmox node name on which to create VMs (e.g. "pve"). If
	// empty, it is auto-detected on single-node installations (required only for
	// multi-node clusters).
	Node string
	// Storage is the storage ID used for VM disks (e.g. "local-lvm").
	Storage string
	// ImportStorage is the storage ID (with the "import" content type enabled,
	// e.g. "local") that disk images are uploaded to before being imported into
	// Storage. Defaults to "local".
	ImportStorage string
	// TLSSkipVerify disables TLS certificate verification (self-signed PVE cert).
	TLSSkipVerify bool
}

type proxmoxDevice struct {
	name string
	spec DeviceSpec
	vmID int

	ifaces []proxmoxIface
	// baseArgs holds the non-NIC part of the QEMU "args" option (firmware
	// pflash, -global tweaks), so that PowerOnDevice can rebuild the full
	// args value when lifting the netboot MTU cap from the args-defined
	// NICs (see nicOptions).
	baseArgs string
	status   DeviceStatus

	// netbootMTUCapped: NICs still carry the netboot MTU cap (see buildVMOptions).
	netbootMTUCapped bool
	// netbootCompleted: the device's one network boot has already happened.
	// PowerOnDevice lifts the cap once it sees both set, i.e. from the second
	// call onward. Both stay false for a device that was never NetworkBootFallback.
	netbootCompleted bool

	// uploadSeq is the number of the setup that created this device (see
	// uploadName).
	uploadSeq uint64

	// teardownFailed: a TeardownDevice of this device failed, leaving it in
	// p.devices for SetupDevice to remove (see removeLeftoverDevice).
	// Guarded by devMutex.
	teardownFailed bool

	// firmwareVolIDs holds the import-storage volume IDs of the uploaded custom
	// OVMF CODE/VARS files (empty unless custom UEFI firmware is used). Unlike
	// disk import sources, these are read live by QEMU for the VM's lifetime and
	// are removed only on teardown.
	firmwareVolIDs []string

	// qmpClient is the connection to the VM's evetest QMP monitor (see
	// deviceQMP): nil until ExecuteQMP first needs it, and again once the VM
	// stopped or the connection failed. Guarded by devMutex.
	qmpClient *qmpClient
	// scratchVolIDs maps the names of the device's scratch images
	// (CreateScratchImage) to their import-storage volume IDs; "" marks an
	// upload in progress. Leftovers are removed with the device. Guarded by
	// devMutex.
	scratchVolIDs map[string]string

	consoleLog    string
	consoleCancel context.CancelFunc
	consoleDone   chan struct{}
	// consoleMux multiplexes the single underlying console connection the
	// background logger holds open for the device's whole powered-on
	// lifetime (see startConsoleLogger) between that logger and any
	// interactively attached client (AttachToDeviceConsole). PVE's serial0
	// chardev socket does not support multiple simultaneous independent
	// termproxy sessions on the same VM cleanly, so both must share the one
	// connection rather than each opening their own.
	consoleMux *consoleMux
}

type proxmoxIface struct {
	name     string
	mac      net.HardwareAddr
	netName  string // unprefixed evetest network name
	vnet     string // SDN VNet / bridge the interface attaches to
	model    string // PVE config key, e.g. "net0"
	isUplink bool
	sriov    bool // SR-IOV capable NIC (see nicOptions); xconnect only
}

// uploadName returns the name of the device's import volume with the given
// suffix. It starts with the number of the setup, which is unique, so that
// removeOrphanedImportVolumes can tell the volumes of each device apart
// exactly (see uploadPrefix), and so that a setup never reuses the name of a
// volume that an earlier setup of the same device name left behind, and that
// removeOrphanedImportVolumes may be removing.
func (dev *proxmoxDevice) uploadName(suffix string) string {
	return fmt.Sprintf("%s%s-%s", dev.uploadPrefix(), dev.name, suffix)
}

// uploadPrefix returns the prefix of the names of the device's import volumes.
func (dev *proxmoxDevice) uploadPrefix() string {
	return fmt.Sprintf("%s%d-", namePrefix, dev.uploadSeq)
}

type proxmoxNetwork struct {
	name     string // unprefixed evetest network name
	vnet     string // SDN VNet name (also the Linux bridge VMs attach to)
	isUplink bool
}

// sdnZone is the name of the SDN simple zone used for all evetest networks.
// Proxmox SDN zone names are limited to 8 characters.
const sdnZone = "evetest"

// proxmoxIPAMName is the name of PVE's built-in "pve" IPAM plugin, which is what
// the broker installer configures for the "evetest" zone (see
// deploy/proxmox/installer.sh.tmpl).
const proxmoxIPAMName = "pve"

// proxmoxIPAMEntry mirrors the subset of go-proxmox's IPAM struct GetDeviceUplinkIPs
// actually needs. It's declared locally instead of reusing proxmox.IPAM because that
// type's VMID field is typed string, while PVE's /cluster/sdn/ipams/<name>/status
// endpoint returns vmid as a JSON number for VM-owned entries (and omits it entirely
// for gateway entries), which fails to unmarshal into a string field.
type proxmoxIPAMEntry struct {
	Mac string `json:"mac"`
	IP  string `json:"ip"`
}

// proxmoxHookscriptVolID is the fixed storage volume ID of the host hookscript
// that applies link-local L2 forwarding tweaks (LACP/EAPOL/LLDP/ARP) on the
// xconnect VNet bridges. It is always attached to VMs created by this provider
// and is installed on the Proxmox host by the broker installer (see
// evetest/deploy/proxmox).
const proxmoxHookscriptVolID = "local:snippets/evetest-hook.pl"

// proxmoxTaskPollInterval / proxmoxTaskTimeout bound how long we wait for
// asynchronous Proxmox tasks (VM start/stop, SDN apply, ...) to complete.
const (
	proxmoxTaskTimeout      = 5 * time.Minute
	proxmoxStatusPollPeriod = 2 * time.Second
	proxmoxConnectTimeout   = 30 * time.Second
	// proxmoxOrphanSweepTimeout bounds removeOrphans, which stops and deletes
	// each leftover VM in turn, and each periodic sweep of orphaned VMs.
	proxmoxOrphanSweepTimeout = 15 * time.Minute
	// proxmoxOrphanSweepInterval is how often the VMs that no device owns
	// (e.g. one whose failed create could not be removed) are swept while the
	// broker runs, besides at its start.
	proxmoxOrphanSweepInterval = 30 * time.Minute
	// proxmoxTaskMaxPollErrors is how many task status polls in a row may
	// fail before waitTask gives up: one lost response must not abort the
	// wait for an operation that is still running, or already succeeded.
	proxmoxTaskMaxPollErrors = 5
)

// proxmoxTaskPollInterval is a variable only so that tests can shorten it.
var proxmoxTaskPollInterval = 1 * time.Second

// errTaskFailed is wrapped by the error of waitTask for a task that PVE ran to
// completion and reported as failed, as opposed to one whose status could not
// be read.
var errTaskFailed = errors.New("task failed on Proxmox")

// waitTask waits for task to complete, and fails if PVE reports that the task
// failed. go-proxmox's own Task.Wait cannot be used: it reports every finished
// task as a success, failed ones included, and gives up at the first status
// poll that fails. A nil task, which go-proxmox returns with a nil error when
// PVE completed the operation without queuing an async task, is already done.
func waitTask(ctx context.Context, task *proxmox.Task) error {
	if task == nil {
		return nil
	}
	timeout := time.NewTimer(proxmoxTaskTimeout)
	defer timeout.Stop()
	pollErrors := 0
	for {
		err := task.Ping(ctx)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			pollErrors++
			if pollErrors >= proxmoxTaskMaxPollErrors {
				return fmt.Errorf("failed to read the status of Proxmox task %s: %w",
					task.UPID, err)
			}
		case task.IsCompleted:
			if task.IsFailed {
				return fmt.Errorf("%w: %s (task %s)", errTaskFailed, task.ExitStatus, task.UPID)
			}
			return nil
		default:
			pollErrors = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C:
			return fmt.Errorf("timed out after %v waiting for Proxmox task %s",
				proxmoxTaskTimeout, task.UPID)
		case <-time.After(proxmoxTaskPollInterval):
		}
	}
}

// NewProxmoxProvider creates a new Proxmox provider instance, verifies
// connectivity to the configured Proxmox node and removes whatever a previous
// broker run left behind on it (see removeOrphans). ctx carries the logger.
func NewProxmoxProvider(ctx context.Context, conf ProxmoxProviderConf) (*ProxmoxProvider, error) {
	if conf.APIURL == "" {
		return nil, fmt.Errorf("proxmox API URL is not configured (%s)",
			constants.EnvPrefix+constants.BrokerProxmoxAPIURLEnv)
	}
	if conf.Password == "" {
		return nil, fmt.Errorf("proxmox root@pam password is not configured (%s)",
			constants.EnvPrefix+constants.BrokerProxmoxPasswordEnv)
	}
	if conf.Storage == "" {
		return nil, fmt.Errorf("proxmox storage is not configured (%s)",
			constants.EnvPrefix+constants.BrokerProxmoxStorageEnv)
	}
	if conf.ImportStorage == "" {
		conf.ImportStorage = "local"
	}

	// Must be the literal root@pam user, not an API token -- see Password's doc
	// comment on ProxmoxProviderConf.
	opts := []proxmox.Option{
		proxmox.WithCredentials(&proxmox.Credentials{
			Username: "root@pam",
			Password: conf.Password,
		}),
	}
	if conf.TLSSkipVerify {
		opts = append(opts, proxmox.WithInsecureSkipVerify())
	}
	client := proxmox.NewClient(conf.APIURL, opts...)

	// Query the node architecture. This also verifies API connectivity and that
	// the configured node exists.
	connectCtx, cancel := context.WithTimeout(ctx, proxmoxConnectTimeout)
	defer cancel()
	archs, err := nodeArchs(connectCtx, client, conf.Node)
	if err != nil {
		return nil, err
	}

	// Resolve the target node. If none is configured, auto-detect it: a
	// single-node installation has exactly one node, so no configuration is
	// needed; a multi-node cluster requires the node to be specified explicitly.
	if conf.Node == "" {
		connectCtx, cancel := context.WithTimeout(ctx, proxmoxConnectTimeout)
		defer cancel()
		node, err := autoDetectNode(connectCtx, client)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to Proxmox API at %s: %w",
				conf.APIURL, err)
		}
		conf.Node = node
	}

	p := &ProxmoxProvider{
		conf:           conf,
		client:         client,
		supportedArchs: archs,
		watchers:       make(map[string][]chan DeviceStatus),
		devices:        make(map[string]*proxmoxDevice),
		pending:        make(map[string]*proxmoxDevice),
		networks:       make(map[string]*proxmoxNetwork),
		stopSweep:      make(chan struct{}),
	}
	sweepCtx, cancel := context.WithTimeout(ctx, proxmoxOrphanSweepTimeout)
	defer cancel()
	if err := p.removeOrphans(sweepCtx); err != nil {
		logger.FromContext(ctx).Warnf(
			"Failed to remove some resources orphaned by a previous broker run: %v", err)
	}
	go p.runOrphanSweepLoop(context.WithoutCancel(ctx))
	return p, nil
}

// runOrphanSweepLoop calls removeOrphans every proxmoxOrphanSweepInterval until
// Close, so that what a failed setup or teardown leaves behind, e.g. a VM whose
// failed create could not be removed, does not stay until the next broker run.
func (p *ProxmoxProvider) runOrphanSweepLoop(ctx context.Context) {
	log := logger.FromContext(ctx)
	ticker := time.NewTicker(proxmoxOrphanSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopSweep:
			return
		case <-ticker.C:
		}
		sweepCtx, cancel := context.WithTimeout(ctx, proxmoxOrphanSweepTimeout)
		err := p.removeOrphans(sweepCtx)
		cancel()
		if err != nil {
			log.Warnf("Failed to remove some orphaned resources: %v", err)
		}
	}
}

// retryFailedTeardowns finishes the teardown of the devices whose
// TeardownDevice failed. Nothing needs such a device anymore, and if its
// session ended, no SetupDevice of the same name will ever remove it (see
// removeLeftoverDevice). Each name is reserved in p.pending while its teardown
// runs, so that a concurrent SetupDevice of it fails instead of destroying the
// same VM.
func (p *ProxmoxProvider) retryFailedTeardowns(
	ctx context.Context, log *logrus.Entry) error {
	var leftovers []*proxmoxDevice
	p.devMutex.Lock()
	for name, dev := range p.devices {
		if _, isPending := p.pending[name]; dev.teardownFailed && !isPending {
			p.pending[name] = dev
			leftovers = append(leftovers, dev)
		}
	}
	p.devMutex.Unlock()
	if len(leftovers) == 0 {
		return nil
	}

	var errs []error
	for _, dev := range leftovers {
		log.Infof("Retrying the failed teardown of device %q", dev.name)
		err := p.destroyDeviceWithRetry(ctx, log, dev)
		p.devMutex.Lock()
		if err == nil {
			delete(p.devices, dev.name)
		}
		delete(p.pending, dev.name)
		p.devMutex.Unlock()
		if err != nil {
			errs = append(errs,
				fmt.Errorf("failed to tear down device %q: %w", dev.name, err))
		}
	}
	return errors.Join(errs...)
}

// autoDetectNode returns the single node of a single-node Proxmox installation.
// It errors if there are zero nodes, or more than one (in which case the node
// must be configured explicitly via BROKER_PROXMOX_NODE).
func autoDetectNode(ctx context.Context, client *proxmox.Client) (string, error) {
	nodes, err := client.Nodes(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to list Proxmox nodes: %w", err)
	}
	var names []string
	for _, n := range nodes {
		name := n.Node
		if name == "" {
			name = n.Name
		}
		if name != "" {
			names = append(names, name)
		}
	}
	switch len(names) {
	case 0:
		return "", fmt.Errorf("no Proxmox nodes found")
	case 1:
		return names[0], nil
	default:
		return "", fmt.Errorf("multiple Proxmox nodes found (%s); set %s to choose one",
			strings.Join(names, ", "), constants.BrokerProxmoxNodeEnv)
	}
}

// GetSupportedDeviceArchs returns the node architecture learned at construction
// time. VMs use host-CPU passthrough, so the node architecture is the only one
// supported.
func (p *ProxmoxProvider) GetSupportedDeviceArchs() ([]api.ArchType, error) {
	return p.supportedArchs, nil
}

// nodeArchs reads the architecture of the given Proxmox node from its
// running-kernel machine type (uname -m) in the node status.
// It is also used by the constructor for API connectivity and node-existence check.
//
// The go-proxmox Node struct does not model the "current-kernel" field that
// carries the machine type, so the node status is fetched directly.
func nodeArchs(ctx context.Context, client *proxmox.Client,
	node string) ([]api.ArchType, error) {
	var status struct {
		CurrentKernel struct {
			Machine string `json:"machine"`
		} `json:"current-kernel"`
	}
	if err := client.Get(ctx,
		fmt.Sprintf("/nodes/%s/status", node), &status); err != nil {
		return nil, fmt.Errorf("failed to query status of Proxmox node %q: %w",
			node, err)
	}
	switch status.CurrentKernel.Machine {
	case "x86_64":
		return []api.ArchType{api.ArchType_ARCH_AMD64}, nil
	case "aarch64", "arm64":
		return []api.ArchType{api.ArchType_ARCH_ARM64}, nil
	default:
		return nil, fmt.Errorf(
			"unrecognized architecture %q reported by Proxmox node %q",
			status.CurrentKernel.Machine, node)
	}
}

// Capabilities returns the full capability set (link-local L2 forwarding + TPM),
// same as qemu/libvirt. The host hookscript (proxmoxHookscriptVolID, a deployment
// prerequisite installed by the Proxmox broker installer) applies the link-local
// L2 forwarding tweaks on the xconnect bridges, and TPM is supported via tpmstate0.
// It also supports network boot.
func (p *ProxmoxProvider) Capabilities() []api.Capability {
	// Plus QMP access: this provider has a QMP monitor of every device VM that
	// the broker can reach (see ExecuteQMP). And QEMU emulates a NIC with
	// SR-IOV (see nicOptions).
	return append(commonCapabilities(), api.Capability_CAPABILITY_QMP,
		api.Capability_CAPABILITY_SRIOV_NIC)
}

// DiskImageStrategy returns DiskImageStandalone: uploadDiskImages ships each
// device's disk to the PVE node, where a backing file would not exist, so an
// overlay is out -- but a standalone copy of a cached template is self-contained
// and still skips the per-device container build.
func (p *ProxmoxProvider) DiskImageStrategy() DiskImageStrategy {
	return DiskImageStandalone
}

// SetupDevice creates a VM in a powered-off state with the given configuration.
//
// Only the reservation of name (against p.devices/p.pending) and the final
// commit into p.devices are done under p.devMutex; the VM build itself (disk/
// firmware upload, VM creation, waitTask) runs unlocked so a slow build for
// one device never blocks other sessions' device operations on this provider.
func (p *ProxmoxProvider) SetupDevice(
	ctx context.Context, name string, spec DeviceSpec) error {
	log := logger.FromContext(ctx)
	if len(spec.TPMPCRBanks) != 0 {
		return fmt.Errorf("TPM PCR bank selection is not supported by Proxmox")
	}

	p.devMutex.Lock()
	leftover, exists := p.devices[name]
	_, isPending := p.pending[name]
	if isPending || (exists && !leftover.teardownFailed) {
		p.devMutex.Unlock()
		err := fmt.Errorf("device %q already exists", name)
		log.Error(err)
		return err
	}
	p.pending[name] = nil
	p.devMutex.Unlock()

	if exists {
		if err := p.removeLeftoverDevice(ctx, log, leftover); err != nil {
			p.unreserve(name)
			log.Error(err)
			return err
		}
	}

	node, err := p.client.Node(ctx, p.conf.Node)
	if err != nil {
		p.unreserve(name)
		return fmt.Errorf("failed to get Proxmox node %q: %w", p.conf.Node, err)
	}

	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		p.unreserve(name)
		return fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}

	consoleLog := p.getDeviceConsoleLogFile(name)
	if err := os.MkdirAll(filepath.Dir(consoleLog), 0o755); err != nil {
		p.unreserve(name)
		return fmt.Errorf("failed to create console log directory for device %q: %w",
			name, err)
	}

	// vmID is allocated later, right before VM creation (see vmIDMutex).
	dev := &proxmoxDevice{
		name:             name,
		spec:             spec,
		consoleLog:       consoleLog,
		consoleMux:       newConsoleMux(),
		netbootMTUCapped: spec.NetworkBootFallback,
		uploadSeq:        p.uploadSeq.Add(1),
	}
	// Replace the nil placeholder so teardownUnusedNetworks can see this
	// device's networks (via dev.ifaces) once resolveDeviceNetworks below
	// populates them, even though dev isn't committed to p.devices yet.
	p.devMutex.Lock()
	p.pending[name] = dev
	p.devMutex.Unlock()

	// Clean up anything already uploaded if the function returns before
	// reaching the success path below: otherwise a failure partway through
	// (e.g. firmware upload or VM creation) leaks multi-GB disk/firmware images
	// on the import storage, with no other code path that removes them (dev is
	// only added to p.devices -- and so reachable from destroyDevice -- on
	// success). A VM whose creation failed is removed by createAndWaitVM.
	var diskVolIDs []string
	success := false
	defer func() {
		p.unreserve(name)
		if success {
			return
		}
		if len(diskVolIDs) > 0 {
			p.deleteImportVolumes(ctx, log, node, diskVolIDs)
		}
		if len(dev.firmwareVolIDs) > 0 {
			p.deleteImportVolumes(ctx, log, node, dev.firmwareVolIDs)
		}
	}()

	// Ensure all SDN networks exist and resolve interface -> VNet (bridge).
	if err := p.resolveDeviceNetworks(ctx, log, dev, spec); err != nil {
		return err
	}

	// Upload disk images to the import storage; the returned volume IDs are used
	// both as import-from references and as cleanup targets afterwards.
	diskVolIDs, err = p.uploadDiskImages(ctx, node, dev)
	if err != nil {
		return err
	}

	// Upload custom UEFI firmware (if any) and build the pflash args referencing
	// it. These volumes persist for the VM lifetime (removed on teardown).
	firmwareArgs, err := p.uploadFirmware(ctx, node, dev)
	if err != nil {
		return err
	}

	_, err = retryProxmoxCall(ctx, log,
		fmt.Sprintf("failed to create VM for device %q", name), proxmoxCreateRetryWindow,
		func(callCtx context.Context) (struct{}, error) {
			return struct{}{}, p.createAndWaitVM(callCtx, ctx, log, node, cluster, dev,
				diskVolIDs, firmwareArgs)
		})
	if err != nil {
		return err
	}

	// The import-from sources have been copied into the VM disks during creation;
	// remove the uploaded images to avoid accumulating them on the import storage.
	p.deleteImportVolumes(ctx, log, node, diskVolIDs)
	diskVolIDs = nil

	p.devMutex.Lock()
	p.devices[name] = dev
	p.updateDeviceStatus(dev, DeviceStatusStopped)
	p.devMutex.Unlock()
	success = true
	log.Infof("Device %q prepared as Proxmox VM %d in powered-off state", name, dev.vmID)
	return nil
}

// createAndWaitVM creates dev's VM (see createVM) and waits for PVE to complete
// the creation, which imports the disks. A VM whose creation failed is removed.
//
// The API calls are bounded by callCtx, which ends with the retry window of
// the create. The wait and the cleanup run on setupCtx, the deadline of the
// whole device setup: the import can take a while, and the cleanup must not
// run on the context that just expired.
//
// A create task that PVE ran to completion and reported as failed is returned
// as a retryable error once its VM is removed: such a failure is a runtime
// problem on the host (e.g. a timeout on the storage lock, which PVE holds
// while it allocates or frees a disk, and which a busy storage can hold for
// longer than PVE waits for it), as PVE rejects invalid options already in the
// create call. The failure is permanent when the VM cannot be removed, or when
// the wait itself failed (e.g. it timed out client-side), as PVE may still be
// creating the VM.
func (p *ProxmoxProvider) createAndWaitVM(callCtx, setupCtx context.Context,
	log *logrus.Entry, node *proxmox.Node, cluster *proxmox.Cluster, dev *proxmoxDevice,
	diskVolIDs []string, firmwareArgs string) error {
	task, err := p.createVM(
		callCtx, setupCtx, log, node, cluster, dev, diskVolIDs, firmwareArgs)
	if err != nil {
		return err
	}
	err = waitTask(setupCtx, task)
	if err == nil {
		return nil
	}
	err = fmt.Errorf("failed waiting for VM %d creation: %w", dev.vmID, err)
	rmErr := p.removeFailedVM(setupCtx, log, node, dev, dev.vmID)
	if rmErr != nil || !errors.Is(err, errTaskFailed) {
		return permanent(err)
	}
	return err
}

// createVM allocates a VMID for dev and creates its VM, atomically under
// vmIDMutex: buildVMOptions needs dev.vmID for the tap device names (see
// nicOptions). A failed create is cleaned up, so the caller can retry it, with
// a newly allocated VMID.
//
// The API calls are bounded by callCtx, which ends with the retry window of
// the create. The cleanup runs on setupCtx, the deadline of the whole device
// setup, as callCtx may be the one that just expired and failed the create.
func (p *ProxmoxProvider) createVM(callCtx, setupCtx context.Context, log *logrus.Entry,
	node *proxmox.Node, cluster *proxmox.Cluster, dev *proxmoxDevice,
	diskVolIDs []string, firmwareArgs string) (*proxmox.Task, error) {
	p.vmIDMutex.Lock()
	vmID, err := cluster.NextID(callCtx)
	if err != nil {
		p.vmIDMutex.Unlock()
		return nil, fmt.Errorf("failed to allocate VMID for device %q: %w", dev.name, err)
	}
	p.devMutex.Lock()
	dev.vmID = vmID
	p.devMutex.Unlock()
	options, err := p.buildVMOptions(dev, diskVolIDs, firmwareArgs)
	if err != nil {
		p.vmIDMutex.Unlock()
		return nil, permanent(err)
	}
	task, err := node.NewVirtualMachine(callCtx, vmID, options...)
	p.vmIDMutex.Unlock()
	if err != nil {
		// The create call can fail even though PVE created the VM, or at
		// least its config. Both have been observed: a fully created VM
		// after a truncated API response ("unexpected end of JSON input"),
		// and a placeholder config holding "lock: create" after PVE failed
		// to fork the create worker on a host out of memory ("got no
		// worker upid - start worker failed"). dev keeps the VMID, so that
		// the removal can tell whether it was allocated again in the
		// meantime (see callOwnedVM).
		_ = p.removeFailedVM(setupCtx, log, node, dev, vmID)
		return nil, fmt.Errorf("failed to create VM %d for device %q: %w",
			vmID, dev.name, err)
	}
	return task, nil
}

// removeLeftoverDevice finishes the teardown of a device that a failed
// TeardownDevice left in p.devices. Only such a device is removed: SetupDevice
// still rejects the name of a device that was never torn down, so a broker bug
// that sets up a live device again fails instead of destroying its VM. The VM
// of a leftover is often gone already: PVE may complete a delete after the
// client-side wait for it timed out.
func (p *ProxmoxProvider) removeLeftoverDevice(
	ctx context.Context, log *logrus.Entry, dev *proxmoxDevice) error {
	log.Warnf("Device %q is left over from a failed teardown, removing it first",
		dev.name)
	if err := p.destroyDeviceWithRetry(ctx, log, dev); err != nil {
		return fmt.Errorf(
			"failed to remove device %q left over from a failed teardown: %w",
			dev.name, err)
	}
	p.devMutex.Lock()
	delete(p.devices, dev.name)
	p.devMutex.Unlock()
	return nil
}

// removeFailedVM removes VM vmID of dev, whose setup failed, retrying
// transient failures. It is best-effort: a VM it fails to remove is logged,
// and its error returned, and left for the periodic orphan sweep (see
// runOrphanSweepLoop).
func (p *ProxmoxProvider) removeFailedVM(ctx context.Context, log *logrus.Entry,
	node *proxmox.Node, dev *proxmoxDevice, vmID int) error {
	removed, err := retryProxmoxCall(ctx, log,
		fmt.Sprintf("remove VM %d of failed setup", vmID), proxmoxCleanupRetryWindow,
		func(ctx context.Context) (bool, error) {
			return p.removeVM(ctx, log, node, dev, vmID, "")
		})
	switch {
	case err != nil:
		log.Warnf("Failed to remove VM %d of failed setup, leaking it: %v", vmID, err)
	case removed:
		log.Infof("Removed VM %d of failed setup", vmID)
	}
	return err
}

// unreserve removes name from p.pending. Safe to call even if name was never
// reserved or was already removed.
func (p *ProxmoxProvider) unreserve(name string) {
	p.devMutex.Lock()
	delete(p.pending, name)
	p.devMutex.Unlock()
}

// resolveDeviceNetworks ensures every SDN network referenced by spec exists
// and appends the resulting proxmoxIface entries to dev.ifaces. Held under
// sdnMutex for its entire body, so it can't run concurrently with
// teardownUnusedNetworks (see that method's doc comment) or with another
// resolveDeviceNetworks call racing to create the same shared SDN state.
func (p *ProxmoxProvider) resolveDeviceNetworks(
	ctx context.Context, log *logrus.Entry, dev *proxmoxDevice, spec DeviceSpec) error {
	p.sdnMutex.Lock()
	defer p.sdnMutex.Unlock()

	sdnChanged := false
	for i, iface := range spec.NetworkInterfaces {
		var network *proxmoxNetwork
		var err error
		switch {
		case iface.Connection.Uplink != nil:
			network, err = p.ensureUplinkNetwork(ctx)
		case iface.Connection.XConnect != nil:
			xc := iface.Connection.XConnect
			netName := xconnectNetworkName(
				dev.name, iface.Name, xc.PeerDeviceName, xc.PeerInterfaceName)
			network, err = p.ensureXConnectNetwork(ctx, log, netName, &sdnChanged)
		default:
			err = fmt.Errorf("missing ConnectionSpec for interface %q in device %q",
				iface.Name, dev.name)
		}
		if err != nil {
			log.Error(err)
			return err
		}
		mac := iface.MACAddress
		if len(mac) == 0 {
			mac = utils.GenerateMAC(dev.name, iface.Name)
		}
		dev.ifaces = append(dev.ifaces, proxmoxIface{
			name:     iface.Name,
			mac:      mac,
			netName:  network.name,
			vnet:     network.vnet,
			model:    fmt.Sprintf("net%d", i),
			isUplink: network.isUplink,
			sriov:    iface.SRIOV,
		})
	}

	// Apply pending SDN changes so the bridges exist before the VM references them.
	if sdnChanged {
		if err := p.applySDN(ctx, log); err != nil {
			return err
		}
	}
	return nil
}

// destroyDeviceWithRetry calls destroyDevice, retrying on failure.
// destroyDevice itself checks the VM's current state before acting (only
// stopping it if still running), so a retry picks up wherever the previous
// attempt left off rather than repeating already-completed steps. Safe to
// call without holding p.devMutex -- intentionally so: the whole point is
// that a slow/hung Proxmox call during one device's teardown must not block
// every other session's device operations on this provider while it retries
// and sleeps.
//
// Without this retry, a device left behind by a transient failure keeps its
// entry in p.devices until the next SetupDevice for the same name (the same
// client session reuses one SDN device name for its whole lifetime) removes
// it, and if no such SetupDevice comes, its VM stays until removeOrphans of
// the next broker run.
func (p *ProxmoxProvider) destroyDeviceWithRetry(
	ctx context.Context, log *logrus.Entry, dev *proxmoxDevice) error {
	_, err := retryProxmoxCall(ctx, log,
		fmt.Sprintf("failed to destroy device %q", dev.name), proxmoxChangeRetryWindow,
		func(ctx context.Context) (struct{}, error) {
			return struct{}{}, p.destroyDevice(ctx, log, dev)
		})
	return err
}

// TeardownDevice stops (if running) and removes the VM, then garbage-collects
// any SDN networks that are no longer in use.
//
// Only the initial lookup and the final delete from p.devices are done under
// p.devMutex; destroyDeviceWithRetry's Proxmox calls, retries and inter-attempt
// sleeps run unlocked so a slow or hung destroy for one device never blocks
// other sessions' device operations on this provider. On failure dev is left
// in p.devices, so that a later TeardownDevice, or SetupDevice (see
// removeLeftoverDevice), for the same name can retry rather than orphaning the
// VM.
func (p *ProxmoxProvider) TeardownDevice(ctx context.Context, name string) error {
	log := logger.FromContext(ctx)

	p.devMutex.Lock()
	dev, ok := p.devices[name]
	p.devMutex.Unlock()
	if !ok {
		err := fmt.Errorf("failed to lookup device %q: %w", name, ErrNotFound)
		log.Error(err)
		return err
	}

	if err := p.destroyDeviceWithRetry(ctx, log, dev); err != nil {
		p.devMutex.Lock()
		dev.teardownFailed = true
		p.devMutex.Unlock()
		return err
	}

	p.devMutex.Lock()
	delete(p.devices, name)
	p.devMutex.Unlock()

	p.teardownUnusedNetworks(ctx, log)
	return nil
}

// PowerOnDevice starts a previously created VM. For a NetworkBootFallback
// device, the first call boots it for its network install with the NICs'
// MTU still capped (see buildVMOptions); every call after that lifts the cap
// first, since by then the device already did its one network boot and only
// ever boots from disk from here on (see netbootMTUCapped/netbootCompleted).
//
// The VM Config/Start calls and their waitTask runs are unlocked; p.devMutex is
// only taken briefly to write back the resulting dev/status changes, matching
// updateDeviceStatus/startConsoleLogger/stopConsoleLogger's own locking
// requirement.
func (p *ProxmoxProvider) PowerOnDevice(ctx context.Context, name string) error {
	log := logger.FromContext(ctx)
	dev, vm, err := p.lookupVM(ctx, name, proxmoxReadRetryWindow)
	if err != nil {
		return err
	}
	if dev.netbootMTUCapped && dev.netbootCompleted {
		// Lift the MTU cap but keep the netboot bootindex: the disk boots
		// first from here on, so the PXE fallback entry stays inert.
		options, nicArgs := p.nicOptions(dev, false, true)
		options = append(options, proxmox.VirtualMachineOption{
			Name: "args", Value: dev.baseArgs + nicArgs,
		})
		cfgTask, err := vm.Config(ctx, options...)
		if err != nil {
			return fmt.Errorf("failed to clear netboot MTU cap for device %q: %w",
				name, err)
		}
		if err := waitTask(ctx, cfgTask); err != nil {
			return fmt.Errorf(
				"failed waiting for netboot MTU cap removal on device %q: %w",
				name, err)
		}
		p.devMutex.Lock()
		dev.netbootMTUCapped = false
		p.devMutex.Unlock()
		log.Infof("Cleared netboot MTU cap for device %q", name)
	}

	err = p.setVMPowerState(ctx, dev, "start", vmRunning,
		func(ctx context.Context, vm *proxmox.VirtualMachine) error {
			p.sdnApplyMutex.RLock()
			defer p.sdnApplyMutex.RUnlock()
			task, err := vm.Start(ctx)
			if err != nil {
				return err
			}
			return waitTask(ctx, task)
		})
	if err != nil {
		return fmt.Errorf("failed to start VM %d for device %q: %w", dev.vmID, name, err)
	}

	p.devMutex.Lock()
	dev.netbootCompleted = true
	p.updateDeviceStatus(dev, DeviceStatusRunning)
	// The VM may have powered itself off from inside the guest (e.g. the EVE
	// installer, after writing the target disk) without going through
	// PowerOffDevice/ShutdownDevice, leaving a stuck logger from the previous
	// boot still "running". Always stop it before starting a fresh one.
	p.stopConsoleLogger(dev)
	p.startConsoleLogger(ctx, dev)
	p.devMutex.Unlock()
	return nil
}

// PowerOffDevice performs a hard power-off of the VM. The Stop call and its
// waitTask run unlocked; see PowerOnDevice's doc for why.
func (p *ProxmoxProvider) PowerOffDevice(ctx context.Context, name string) error {
	dev, err := p.lookupDevice(name)
	if err != nil {
		return err
	}
	err = p.setVMPowerState(ctx, dev, "stop", vmStopped,
		func(ctx context.Context, vm *proxmox.VirtualMachine) error {
			task, err := vm.Stop(ctx)
			if err != nil {
				return err
			}
			return waitTask(ctx, task)
		})
	if err != nil {
		return fmt.Errorf("failed to stop VM %d for device %q: %w", dev.vmID, name, err)
	}
	p.devMutex.Lock()
	p.stopConsoleLogger(dev)
	p.dropDeviceQMPLocked(dev)
	p.updateDeviceStatus(dev, DeviceStatusStopped)
	p.devMutex.Unlock()
	return nil
}

// ShutdownDevice performs a graceful (ACPI) shutdown and waits for the guest.
// The Shutdown call and its waitTask run unlocked; see PowerOnDevice's doc for
// why.
func (p *ProxmoxProvider) ShutdownDevice(ctx context.Context, name string) error {
	dev, err := p.lookupDevice(name)
	if err != nil {
		return err
	}
	err = p.setVMPowerState(ctx, dev, "shut down", vmStopped,
		func(ctx context.Context, vm *proxmox.VirtualMachine) error {
			task, err := vm.Shutdown(ctx)
			if err != nil {
				return err
			}
			// A failed shutdown task means the guest ignored the ACPI
			// request until PVE gave up; asking again won't change that.
			err = waitTask(ctx, task)
			if errors.Is(err, errTaskFailed) {
				return permanent(err)
			}
			return err
		})
	if err != nil {
		return fmt.Errorf("failed to shut down VM %d for device %q: %w",
			dev.vmID, name, err)
	}
	p.devMutex.Lock()
	p.stopConsoleLogger(dev)
	p.dropDeviceQMPLocked(dev)
	p.updateDeviceStatus(dev, DeviceStatusStopped)
	p.devMutex.Unlock()
	return nil
}

// RebootDevice performs a hard reset of the VM. The Reset call and its
// waitTask run unlocked; it touches no shared state, so no lock is needed at
// all here (unlike PowerOnDevice/PowerOffDevice/ShutdownDevice).
func (p *ProxmoxProvider) RebootDevice(ctx context.Context, name string) error {
	dev, err := p.lookupDevice(name)
	if err != nil {
		return err
	}
	err = p.setVMPowerState(ctx, dev, "reset", nil,
		func(ctx context.Context, vm *proxmox.VirtualMachine) error {
			task, err := vm.Reset(ctx)
			if err != nil {
				return err
			}
			return waitTask(ctx, task)
		})
	if err != nil {
		return fmt.Errorf("failed to reset VM %d for device %q: %w", dev.vmID, name, err)
	}
	return nil
}

func vmRunning(vm *proxmox.VirtualMachine) bool { return vm.Status == "running" }
func vmStopped(vm *proxmox.VirtualMachine) bool { return vm.Status == "stopped" }

// setVMPowerState runs op, a power operation on the device's VM that also
// waits for its task, retrying failures. Each attempt first reads the VM, and
// skips op if inTarget reports the VM already is in the state op leads to: a
// retry after an attempt that succeeded but whose response was lost then
// counts as done, and so does starting a VM that already runs. A nil
// inTarget (reset) always runs op. op returns permanent(err) for a failure
// that a retry cannot fix.
func (p *ProxmoxProvider) setVMPowerState(ctx context.Context, dev *proxmoxDevice,
	desc string, inTarget func(*proxmox.VirtualMachine) bool,
	op func(context.Context, *proxmox.VirtualMachine) error) error {
	log := logger.FromContext(ctx)
	_, err := retryProxmoxCall(ctx, log,
		fmt.Sprintf("%s VM %d of device %q", desc, dev.vmID, dev.name),
		proxmoxChangeRetryWindow,
		func(ctx context.Context) (struct{}, error) {
			vm, err := p.getVM(ctx, dev.vmID)
			if err != nil {
				return struct{}{}, err
			}
			if inTarget != nil && inTarget(vm) {
				return struct{}{}, nil
			}
			return struct{}{}, op(ctx, vm)
		})
	return err
}

// GetDeviceConsoleOutput returns the serial console output captured so far.
func (p *ProxmoxProvider) GetDeviceConsoleOutput(
	ctx context.Context, name string) (string, error) {
	log := logger.FromContext(ctx)
	p.devMutex.Lock()
	dev, ok := p.devices[name]
	p.devMutex.Unlock()
	if !ok {
		err := fmt.Errorf("failed to lookup device %q: %w", name, ErrNotFound)
		log.Error(err)
		return "", err
	}
	data, err := os.ReadFile(dev.consoleLog)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("failed to read console log %q: %w", dev.consoleLog, err)
	}
	return string(data), nil
}

// AttachToDeviceConsole returns a stream attached to the VM serial console.
//
// It subscribes to the single console connection the background logger holds
// open for the device's whole powered-on lifetime (see startConsoleLogger)
// rather than opening a second, independent termproxy session: PVE's serial0
// chardev socket does not support multiple simultaneous readers/writers on
// the same VM cleanly, and a competing session starves both of usable data.
func (p *ProxmoxProvider) AttachToDeviceConsole(_ context.Context,
	name string) (stream io.ReadWriteCloser, echoed, telnet bool, err error) {
	p.devMutex.Lock()
	defer p.devMutex.Unlock()
	dev, ok := p.devices[name]
	if !ok {
		err = fmt.Errorf("failed to lookup device %q: %w", name, ErrNotFound)
		return nil, false, false, err
	}
	if dev.consoleCancel == nil {
		err = fmt.Errorf("device %q is not powered on", name)
		return nil, false, false, err
	}
	// The guest serial getty echoes input; termproxy is not the telnet protocol.
	return dev.consoleMux.subscribe(), true, false, nil
}

// GetDeviceStatus returns the current status of the VM.
func (p *ProxmoxProvider) GetDeviceStatus(
	ctx context.Context, name string) (DeviceStatus, error) {
	return p.deviceStatus(ctx, name, proxmoxReadRetryWindow)
}

// deviceStatus reads the status of the device, retrying a failed read for
// retryWindow. WatchDeviceStatus reads it without retries: it polls it anyway,
// and a retry would hold up the poll.
func (p *ProxmoxProvider) deviceStatus(ctx context.Context, name string,
	retryWindow time.Duration) (DeviceStatus, error) {
	log := logger.FromContext(ctx)
	_, vm, err := p.lookupVM(ctx, name, retryWindow)
	if err != nil {
		return DeviceStatusUnknown, err
	}
	return mapProxmoxStatus(vm.Status, vm.QMPStatus, log), nil
}

// GetDeviceUplinkIPs returns the IP addresses assigned to the uplink interfaces,
// looked up from the Proxmox SDN IPAM by MAC address. dev.ifaces is only read
// here, never mutated after SetupDevice populates it, so it's safe to read
// without p.devMutex once the device lookup itself is done.
func (p *ProxmoxProvider) GetDeviceUplinkIPs(
	ctx context.Context, name string) ([]net.IP, error) {
	log := logger.FromContext(ctx)
	dev, err := p.lookupDevice(name)
	if err != nil {
		log.Error(err)
		return nil, err
	}

	var ipamEntries []proxmoxIPAMEntry
	if err := p.client.Get(ctx,
		fmt.Sprintf("/cluster/sdn/ipams/%s/status", proxmoxIPAMName), &ipamEntries,
	); err != nil {
		return nil, fmt.Errorf("failed to query SDN IPAM: %w", err)
	}

	var ips []net.IP
	for _, iface := range dev.ifaces {
		if !iface.isUplink {
			continue
		}
		ifaceMAC := strings.ToLower(iface.mac.String())
		for _, entry := range ipamEntries {
			if strings.ToLower(entry.Mac) != ifaceMAC {
				continue
			}
			ip := net.ParseIP(entry.IP)
			if ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	return ips, nil
}

// WatchDeviceStatus returns a channel that receives status updates for a device.
// The first value sent is always the current status. Proxmox has no per-VM event
// push, so the status is polled.
func (p *ProxmoxProvider) WatchDeviceStatus(
	ctx context.Context, name string) <-chan DeviceStatus {
	ch := make(chan DeviceStatus, 10)

	p.devMutex.Lock()
	p.watchers[name] = append(p.watchers[name], ch)
	p.devMutex.Unlock()

	go func() {
		defer func() {
			p.devMutex.Lock()
			defer p.devMutex.Unlock()
			wlist := p.watchers[name]
			for i, c := range wlist {
				if c == ch {
					p.watchers[name] = append(wlist[:i], wlist[i+1:]...)
					close(ch)
					break
				}
			}
		}()

		last, err := p.deviceStatus(ctx, name, 0)
		if err != nil {
			// All device/VM lookups (via lookupVM and the map lookups) wrap
			// ErrNotFound with %w, so errors.Is detects a missing device.
			if errors.Is(err, ErrNotFound) {
				ch <- DeviceStatusUnknown
			}
			return
		}
		ch <- last

		ticker := time.NewTicker(proxmoxStatusPollPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				st, err := p.deviceStatus(ctx, name, 0)
				if err != nil {
					// Same reasoning as the initial read above: a device torn
					// down while being watched must produce a terminal status
					// and close the channel, or the poll loop spins on the
					// missing VM until ctx.Done() (which may be a long time,
					// or never, for a long-lived watcher).
					if errors.Is(err, ErrNotFound) {
						ch <- DeviceStatusUnknown
						return
					}
					continue
				}
				if st != last {
					last = st
					ch <- st
				}
			}
		}
	}()

	return ch
}

// proxmoxNodeStatus is the part of /nodes/<node>/status that HostStatus
// reports. go-proxmox's Node lacks memory.available (PVE 9+).
type proxmoxNodeStatus struct {
	LoadAvg []string `json:"loadavg"`
	CPUInfo struct {
		CPUs int `json:"cpus"`
	} `json:"cpuinfo"`
	Memory struct {
		Total     uint64 `json:"total"`
		Used      uint64 `json:"used"`
		Available uint64 `json:"available"`
	} `json:"memory"`
	Swap struct {
		Total uint64 `json:"total"`
		Used  uint64 `json:"used"`
	} `json:"swap"`
}

// proxmoxNodeResource is a node in /cluster/resources. Its cpu is the
// utilization pvestatd last measured, unlike the cpu of /nodes/<node>/status,
// which PVE 9.1 reports as 0.
type proxmoxNodeResource struct {
	Node string  `json:"node"`
	CPU  float64 `json:"cpu"`
}

// proxmoxVMResource is a VM in /cluster/resources.
type proxmoxVMResource struct {
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Node   string `json:"node"`
	Status string `json:"status"`
	Lock   string `json:"lock"`
	MaxMem uint64 `json:"maxmem"`
}

// listNodeVMs lists the QEMU VMs of the node from /cluster/resources. Unlike
// /nodes/<node>/qemu, which reads /proc/<pid>/smaps_rollup of every running
// VM (up to a few seconds per large VM, so tens of seconds on a busy host),
// it takes most fields from what pvestatd last collected. Which VMs exist and
// their lock are current, but their name, status and memory are as of the
// last pass of pvestatd (normally under a minute, longer if it stalls): a
// VMID allocated again may still show the name of the VM that had it before.
func (p *ProxmoxProvider) listNodeVMs(ctx context.Context) ([]proxmoxVMResource, error) {
	var all []proxmoxVMResource
	if err := p.client.Get(ctx, "/cluster/resources?type=vm", &all); err != nil {
		return nil, fmt.Errorf("failed to list VMs of node %s: %w", p.conf.Node, err)
	}
	var vms []proxmoxVMResource
	for _, vm := range all {
		if vm.Type == "qemu" && vm.Node == p.conf.Node {
			vms = append(vms, vm)
		}
	}
	return vms, nil
}

// HostStatus describes the Proxmox node the devices run on, all its VMs,
// and the storages for device disks and image uploads. The VM counts and the
// memory of the running VMs are as of the last pass of pvestatd, so they can
// be up to about a minute old: they are for display, not for capacity or
// admission decisions.
func (p *ProxmoxProvider) HostStatus(ctx context.Context) (*api.HostStatus, error) {
	node := p.conf.Node
	var ns proxmoxNodeStatus
	if err := p.client.Get(ctx, fmt.Sprintf("/nodes/%s/status", node), &ns); err != nil {
		return nil, fmt.Errorf("failed to get status of node %s: %w", node, err)
	}
	st := &api.HostStatus{
		Name:                 node,
		Cpus:                 uint32(ns.CPUInfo.CPUs),
		MemoryTotalBytes:     ns.Memory.Total,
		MemoryAvailableBytes: ns.Memory.Available,
		SwapTotalBytes:       ns.Swap.Total,
		SwapUsedBytes:        ns.Swap.Used,
	}
	if st.MemoryAvailableBytes == 0 && ns.Memory.Total >= ns.Memory.Used {
		// PVE before 9 reports no "available"; its "used" excludes the
		// page cache, so this is close.
		st.MemoryAvailableBytes = ns.Memory.Total - ns.Memory.Used
	}
	if loads, err := parseLoadAverage(ns.LoadAvg); err == nil {
		st.LoadAverage = loads
	}
	var nodes []proxmoxNodeResource
	if err := p.client.Get(ctx, "/cluster/resources?type=node", &nodes); err == nil {
		for _, n := range nodes {
			if n.Node == node {
				st.CpuUsage = &n.CPU
			}
		}
	}

	var version proxmox.Version
	if err := p.client.Get(ctx, "/version", &version); err == nil {
		st.Description = "Proxmox VE " + version.Version
	}

	vms, err := p.listNodeVMs(ctx)
	if err != nil {
		return nil, err
	}
	for _, vm := range vms {
		st.Vms++
		if vm.Status == "running" {
			st.VmsRunning++
			st.VmsRunningMemoryBytes += vm.MaxMem
		}
	}

	storages := []struct{ name, usage string }{{p.conf.Storage, "VM disks"}}
	if p.conf.ImportStorage == p.conf.Storage {
		storages[0].usage = "VM disks, image uploads"
	} else {
		storages = append(storages, struct{ name, usage string }{p.conf.ImportStorage, "image uploads"})
	}
	for _, s := range storages {
		var ss struct {
			Total uint64 `json:"total"`
			Avail uint64 `json:"avail"`
		}
		if err := p.client.Get(ctx,
			fmt.Sprintf("/nodes/%s/storage/%s/status", node, s.name), &ss); err != nil {
			return nil, fmt.Errorf("failed to get status of storage %s: %w", s.name, err)
		}
		st.Storages = append(st.Storages, &api.StorageStatus{
			Name: s.name, Usage: s.usage, TotalBytes: ss.Total, AvailableBytes: ss.Avail,
		})
	}
	return st, nil
}

// ListDevices returns the names of all devices created by this provider.
func (p *ProxmoxProvider) ListDevices(ctx context.Context) ([]string, error) {
	p.devMutex.Lock()
	defer p.devMutex.Unlock()
	var devices []string
	for devName := range p.devices {
		devices = append(devices, devName)
	}
	return devices, nil
}

// TeardownAll removes all VMs and SDN networks created by this provider.
//
// The device map is only snapshotted (and later updated) under p.devMutex; each
// device's destroyDeviceWithRetry call runs unlocked, same as TeardownDevice,
// so tearing down N devices here never blocks other sessions on this
// provider for longer than a single device's own destroy would.
func (p *ProxmoxProvider) TeardownAll(ctx context.Context) error {
	log := logger.FromContext(ctx)

	p.devMutex.Lock()
	devs := make(map[string]*proxmoxDevice, len(p.devices))
	for name, dev := range p.devices {
		devs[name] = dev
	}
	p.devMutex.Unlock()

	var errs []error
	for name, dev := range devs {
		if err := p.destroyDeviceWithRetry(ctx, log, dev); err != nil {
			errs = append(errs, err)
			continue
		}
		p.devMutex.Lock()
		delete(p.devices, name)
		p.devMutex.Unlock()
	}
	p.teardownUnusedNetworks(ctx, log)
	return errors.Join(errs...)
}

// removeOrphans removes the Proxmox resources of this broker that no device
// owns: those left behind by a previous broker run that did not tear down its
// devices, typically because it crashed, and those of failed setups and
// teardowns in this run. It finishes the failed teardowns first (see
// retryFailedTeardowns), then removes the VMs named with namePrefix, the
// xconnect VNets of the evetest SDN zone and the volumes uploaded to the
// import storage under namePrefix, sparing those of the devices set up or
// being set up. It also removes the nameless placeholder VMs, holding "lock:
// create", that PVE leaves behind when it fails to start a create worker (see
// SetupDevice).
//
// This relies on the broker owning every such resource on its Proxmox host,
// i.e. on running a single broker per host, as the broker installer sets up.
// NewProxmoxProvider calls it before anyone can use the provider, and
// runOrphanSweepLoop periodically after that. It is best-effort and returns
// all failures joined.
func (p *ProxmoxProvider) removeOrphans(ctx context.Context) error {
	log := logger.FromContext(ctx)
	node, err := p.client.Node(ctx, p.conf.Node)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox node %q: %w", p.conf.Node, err)
	}
	errs := []error{p.retryFailedTeardowns(ctx, log)}
	// VMs go first: the VNets and the firmware volumes may be in use by them.
	errs = append(errs, p.removeOrphanedVMs(ctx, log, node))
	errs = append(errs, p.removeOrphanedVNets(ctx, log))
	p.teardownUnusedNetworks(ctx, log)
	errs = append(errs, p.removeOrphanedImportVolumes(ctx, log, node))
	return errors.Join(errs...)
}

// removeOrphanedVMs removes the VMs of this broker that no device owns: those
// named with namePrefix, and the placeholders of creates that PVE failed to
// start a worker for (see isAbandonedPlaceholderVM). Safe to call while the
// provider is in use: the VMs of devices, set up or being set up, are spared.
func (p *ProxmoxProvider) removeOrphanedVMs(
	ctx context.Context, log *logrus.Entry, node *proxmox.Node) error {
	vms, owned, err := p.listVMsAndOwnedIDs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, vm := range vms {
		vmID := vm.VMID
		if owned[vmID] {
			continue
		}
		// The listed name is the one pvestatd last saw for this VMID (see
		// listNodeVMs): removeVM removes the VM only if it still has it.
		expectedName := ""
		switch {
		case strings.HasPrefix(vm.Name, namePrefix):
			expectedName = vm.Name
		case vm.Lock == "create":
			isPlaceholder, err := p.isAbandonedPlaceholderVM(ctx, node, vmID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if !isPlaceholder {
				continue
			}
		default:
			continue
		}
		removed, err := retryProxmoxCall(ctx, log,
			fmt.Sprintf("remove orphaned VM %d", vmID), proxmoxCleanupRetryWindow,
			func(ctx context.Context) (bool, error) {
				return p.removeVM(ctx, log, node, nil, vmID, expectedName)
			})
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to remove orphaned VM %d (%q): %w",
				vmID, vm.Name, err))
			continue
		}
		if removed {
			log.Infof("Removed orphaned Proxmox VM %d (%q)", vmID, vm.Name)
		}
	}
	return errors.Join(errs...)
}

// listVMsAndOwnedIDs lists the VMs of the node and returns them together with
// the VMIDs of the devices, set up or being set up. A VM missing from the
// latter is owned by no device, and never will be: the VMIDs are collected
// under vmIDMutex, which every create holds while it allocates the VMID,
// records it in its pending device and creates the VM, and the VMID of an
// existing VM is never allocated again. A VM may still be listed under the
// name of the VM that had its VMID before (see listNodeVMs), so its current
// name is checked before it is removed.
func (p *ProxmoxProvider) listVMsAndOwnedIDs(ctx context.Context) (
	[]proxmoxVMResource, map[int]bool, error) {
	p.vmIDMutex.Lock()
	defer p.vmIDMutex.Unlock()
	listCtx, cancel := context.WithTimeout(ctx, proxmoxVMIDLockedCallTimeout)
	defer cancel()
	vms, err := p.listNodeVMs(listCtx)
	if err != nil {
		return nil, nil, err
	}
	owned := make(map[int]bool)
	p.devMutex.Lock()
	for _, devs := range []map[string]*proxmoxDevice{p.devices, p.pending} {
		for _, dev := range devs {
			if dev != nil && dev.vmID != 0 {
				owned[dev.vmID] = true
			}
		}
	}
	p.devMutex.Unlock()
	return vms, owned, nil
}

// isAbandonedPlaceholderVM reports whether the VM holding "lock: create" is
// a placeholder whose create worker never ran: its config holds nothing but
// the lock (so no name either), and no task is running for it. The task
// check spares a VM that is being created right now, e.g. from the PVE UI.
func (p *ProxmoxProvider) isAbandonedPlaceholderVM(
	ctx context.Context, node *proxmox.Node, vmID int) (bool, error) {
	vm, err := node.VirtualMachine(ctx, vmID)
	if err != nil {
		if isVMNotFoundErr(err) {
			return false, nil
		}
		return false, fmt.Errorf("failed to look up VM %d: %w", vmID, err)
	}
	if vm.VirtualMachineConfig == nil || vm.VirtualMachineConfig.Name != "" {
		return false, nil
	}
	tasks, err := node.Tasks(ctx, &proxmox.NodeTasksOptions{Source: "active", VMID: vmID})
	if err != nil {
		return false, fmt.Errorf("failed to list active tasks of VM %d: %w", vmID, err)
	}
	return len(tasks) == 0, nil
}

// removeOrphanedVNets removes the xconnect VNets that p.networks does not
// track. The VNets it tracks, used or not, are left to teardownUnusedNetworks.
// Holding sdnMutex keeps resolveDeviceNetworks from creating a VNet between
// the listing and the check against p.networks.
func (p *ProxmoxProvider) removeOrphanedVNets(ctx context.Context, log *logrus.Entry) error {
	p.sdnMutex.Lock()
	defer p.sdnMutex.Unlock()
	tracked := make(map[string]bool, len(p.networks))
	for _, network := range p.networks {
		tracked[network.vnet] = true
	}
	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}
	vnets, err := cluster.SDNVNets(ctx)
	if err != nil {
		return fmt.Errorf("failed to list SDN VNets: %w", err)
	}
	var errs []error
	var removed []string
	for _, vnet := range vnets {
		// The uplink VNet is installer-owned and must stay.
		if vnet.Zone != sdnZone || !strings.HasPrefix(vnet.Name, xconnectBridgePrefix) ||
			tracked[vnet.Name] {
			continue
		}
		if err := cluster.DeleteSDNVNet(ctx, vnet.Name); err != nil {
			errs = append(errs, fmt.Errorf("failed to delete orphaned SDN VNet %q: %w",
				vnet.Name, err))
			continue
		}
		removed = append(removed, vnet.Name)
	}
	if len(removed) > 0 {
		if err := p.applySDN(ctx, log); err != nil {
			errs = append(errs, err)
		} else {
			log.Infof("Removed %d orphaned SDN VNets: %s", len(removed),
				strings.Join(removed, ", "))
		}
	}
	return errors.Join(errs...)
}

// removeOrphanedImportVolumes removes the volumes uploaded to the import
// storage under namePrefix, except those of the devices set up or being set
// up, whose names start with the number of the device's setup (see
// proxmoxDevice.uploadName). A setup records its device, with that number, in
// p.pending before it uploads anything, and the storage is listed before the
// devices are, so a volume of a device that is still there is never removed.
func (p *ProxmoxProvider) removeOrphanedImportVolumes(
	ctx context.Context, log *logrus.Entry, node *proxmox.Node) error {
	storage, err := p.getStorageWithRetry(ctx, log, node, p.conf.ImportStorage)
	if err != nil {
		return fmt.Errorf("failed to get import storage %q: %w", p.conf.ImportStorage, err)
	}
	content, err := storage.GetContent(ctx)
	if err != nil {
		return fmt.Errorf("failed to list import storage %q: %w", p.conf.ImportStorage, err)
	}
	prefix := fmt.Sprintf("%s:import/%s", p.conf.ImportStorage, namePrefix)
	var ownedPrefixes []string
	p.devMutex.Lock()
	for _, devs := range []map[string]*proxmoxDevice{p.devices, p.pending} {
		for _, dev := range devs {
			if dev != nil {
				ownedPrefixes = append(ownedPrefixes,
					fmt.Sprintf("%s:import/%s", p.conf.ImportStorage, dev.uploadPrefix()))
			}
		}
	}
	p.devMutex.Unlock()
	isOwned := func(volID string) bool {
		for _, owned := range ownedPrefixes {
			if strings.HasPrefix(volID, owned) {
				return true
			}
		}
		return false
	}
	var errs []error
	removed := 0
	for _, item := range content {
		if !strings.HasPrefix(item.Volid, prefix) || isOwned(item.Volid) {
			continue
		}
		if err := p.deleteImportVolume(ctx, log, node, item.Volid); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	if removed > 0 {
		log.Infof("Removed %d orphaned volumes from import storage %q",
			removed, p.conf.ImportStorage)
	}
	return errors.Join(errs...)
}

// ReconfigureDeviceDisks updates the disk list of a stopped VM in place by
// removing the disks that are no longer in newDisks (matched by image path) and
// re-pointing the boot order at the first remaining disk. It does NOT re-import
// the kept disks, so data written to them (e.g. EVE installed by the installer
// VM) is preserved. newDisks must be a subset of the current disk list.
//
// This backs the installer two-step: the device is set up with
// [installer, target] and, after EVE is written onto the imported target disk,
// reconfigured to [target] -- which detaches/removes the installer disk and
// boots the target.
//
// The UnlinkDisk/Config calls and their waitTask runs are unlocked; p.devMutex is
// only taken briefly to write back dev.spec.Disks at the end.
func (p *ProxmoxProvider) ReconfigureDeviceDisks(
	ctx context.Context, name string, newDisks []DiskImage) error {
	log := logger.FromContext(ctx)
	dev, vm, err := p.lookupVM(ctx, name, proxmoxReadRetryWindow)
	if err != nil {
		return err
	}
	if mapProxmoxStatus(vm.Status, vm.QMPStatus, log) == DeviceStatusRunning {
		err = fmt.Errorf("device %q is running; stop it before reconfiguring disks", name)
		return err
	}

	// Detach and remove the dropped disks; PVE keeps the remaining disks on their
	// original virtioN slots.
	firstKept := -1
	for i, old := range dev.spec.Disks {
		if generics.ContainsItem(newDisks, old) {
			if firstKept < 0 {
				firstKept = i
			}
			continue
		}
		task, err := vm.UnlinkDisk(ctx, fmt.Sprintf("virtio%d", i), true)
		if err != nil {
			return fmt.Errorf("failed to detach disk virtio%d from device %q: %w",
				i, name, err)
		}
		if err := waitTask(ctx, task); err != nil {
			return fmt.Errorf("failed waiting for detach of disk virtio%d: %w", i, err)
		}
	}
	if firstKept < 0 {
		return fmt.Errorf("device %q: no disks remain after reconfigure", name)
	}

	// Boot from the first remaining disk.
	task, err := vm.Config(ctx, proxmox.VirtualMachineOption{
		Name: "boot", Value: fmt.Sprintf("order=virtio%d", firstKept),
	})
	if err != nil {
		return fmt.Errorf("failed to set boot order for device %q: %w", name, err)
	}
	if err := waitTask(ctx, task); err != nil {
		err = fmt.Errorf("failed waiting for boot-order update of device %q: %w",
			name, err)
		return err
	}

	p.devMutex.Lock()
	dev.spec.Disks = newDisks
	p.devMutex.Unlock()
	log.Infof("Reconfigured disks for device %q: kept %d disk(s), boot=virtio%d",
		name, len(newDisks), firstKept)
	return nil
}

// Close releases resources associated with the provider.
func (p *ProxmoxProvider) Close() error {
	p.closeOnce.Do(func() {
		if p.stopSweep != nil {
			close(p.stopSweep)
		}
	})
	p.sshMutex.Lock()
	defer p.sshMutex.Unlock()
	if p.sshClient != nil {
		err := p.sshClient.Close()
		p.sshClient = nil
		return err
	}
	return nil
}

// --------- helpers ---------

// lookupDevice returns the tracked device or ErrNotFound. It takes p.devMutex
// itself only for the map read, so it's safe to call without holding it.
func (p *ProxmoxProvider) lookupDevice(name string) (*proxmoxDevice, error) {
	p.devMutex.Lock()
	dev, ok := p.devices[name]
	p.devMutex.Unlock()
	if !ok {
		return nil, fmt.Errorf("failed to lookup device %q: %w", name, ErrNotFound)
	}
	return dev, nil
}

// lookupVM returns the device and a fresh VirtualMachine handle, retrying a
// failed read for retryWindow (see retryProxmoxCall). Safe to call without
// holding p.devMutex; see lookupDevice.
func (p *ProxmoxProvider) lookupVM(ctx context.Context, name string,
	retryWindow time.Duration) (*proxmoxDevice, *proxmox.VirtualMachine, error) {
	dev, err := p.lookupDevice(name)
	if err != nil {
		return nil, nil, err
	}
	vm, err := retryProxmoxCall(ctx, logger.FromContext(ctx),
		fmt.Sprintf("get VM %d for device %q", dev.vmID, name), retryWindow,
		func(ctx context.Context) (*proxmox.VirtualMachine, error) {
			return p.getVM(ctx, dev.vmID)
		})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get VM %d for device %q: %w",
			dev.vmID, name, err)
	}
	return dev, vm, nil
}

// getVM reads VM vmID once, marking a VM that does not exist as a permanent
// failure for retryProxmoxCall.
func (p *ProxmoxProvider) getVM(ctx context.Context, vmID int) (*proxmox.VirtualMachine, error) {
	node, err := p.client.Node(ctx, p.conf.Node)
	if err != nil {
		return nil, fmt.Errorf("failed to get Proxmox node %q: %w", p.conf.Node, err)
	}
	vm, err := node.VirtualMachine(ctx, vmID)
	if isVMNotFoundErr(err) {
		return nil, permanent(err)
	}
	return vm, err
}

// destroyDevice stops the VM (if running) and deletes it. Safe to call
// without holding p.devMutex; it takes the lock itself only around
// stopConsoleLogger, per that method's own locking requirement.
func (p *ProxmoxProvider) destroyDevice(
	ctx context.Context, log *logrus.Entry, dev *proxmoxDevice) error {
	p.devMutex.Lock()
	p.stopConsoleLogger(dev)
	p.dropDeviceQMPLocked(dev)
	p.devMutex.Unlock()

	node, err := p.client.Node(ctx, p.conf.Node)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox node %q: %w", p.conf.Node, err)
	}
	removed, err := p.removeVM(ctx, log, node, dev, dev.vmID, "")
	if err != nil {
		return fmt.Errorf("failed to remove VM %d for device %q: %w", dev.vmID, dev.name, err)
	}
	if removed {
		log.Infof("Removed Proxmox VM %d for device %q", dev.vmID, dev.name)
	} else {
		log.Warnf("VM %d for device %q not found during teardown", dev.vmID, dev.name)
	}
	// Remove the uploaded custom-firmware and scratch image volumes now that
	// the VM is gone.
	p.deleteImportVolumes(ctx, log, node, p.volumesToRemove(dev))
	return nil
}

// isVMNotFoundErr reports whether err, returned by a VM lookup, means that the
// VM does not exist. PVE reports that as an HTTP 500, like any other
// server-side failure ("500 Configuration file
// 'nodes/<node>/qemu-server/<vmid>.conf' does not exist"), so only the message
// tells it apart from e.g. a failure to fork an API worker on a host that is
// out of memory. Mistaking such a failure for a missing VM leaks the VM.
func isVMNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "qemu-server/") && strings.Contains(msg, "does not exist")
}

// errVMRenamed tells removeVM that the VM no longer has the expected name.
var errVMRenamed = errors.New("VM no longer has the expected name")

// removeVM stops VM vmID of owner if it is running, then deletes it together
// with its disks. It returns false, and no error, if the VM does not exist, if
// its VMID was allocated again to another device (see callOwnedVM), or if
// expectedName is set and the VM no longer has that name: the VMID then
// belongs to a VM created since, by someone else. The name is checked on the
// lookup that precedes the stop and the delete, under vmIDMutex. A nil owner
// stands for a VM that no device owns. Any lock left on the VM is overridden.
// In particular, a create that PVE accepted but failed to start a worker for
// leaves behind a placeholder config holding "lock: create", which a plain
// delete refuses to touch. The caller handles retries.
func (p *ProxmoxProvider) removeVM(ctx context.Context, log *logrus.Entry,
	node *proxmox.Node, owner *proxmoxDevice, vmID int, expectedName string) (bool, error) {
	checkName := func(vm *proxmox.VirtualMachine) error {
		if expectedName == "" || (vm.VirtualMachineConfig != nil &&
			vm.VirtualMachineConfig.Name == expectedName) {
			return nil
		}
		return errVMRenamed
	}
	// Stop on PVE status, not mapProxmoxStatus: a paused VM is "running" too,
	// and PVE refuses to delete it.
	task, found, err := p.callOwnedVM(ctx, node, owner, vmID,
		func(ctx context.Context, vm *proxmox.VirtualMachine) (*proxmox.Task, error) {
			if err := checkName(vm); err != nil {
				return nil, err
			}
			if vm.Status != "running" {
				return nil, nil
			}
			return vm.Stop(ctx)
		})
	if errors.Is(err, errVMRenamed) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to stop VM %d: %w", vmID, err)
	}
	if !found {
		return false, nil
	}
	if task != nil {
		if err := waitTask(ctx, task); err != nil {
			return false, fmt.Errorf("failed waiting for VM %d to stop: %w", vmID, err)
		}
	}
	task, found, err = p.callOwnedVM(ctx, node, owner, vmID,
		func(ctx context.Context, vm *proxmox.VirtualMachine) (*proxmox.Task, error) {
			if err := checkName(vm); err != nil {
				return nil, err
			}
			return vm.Delete(ctx, &proxmox.VirtualMachineDeleteOptions{
				Purge:                    true,
				DestroyUnreferencedDisks: true,
				SkipLock:                 vm.Lock != "",
			})
		})
	if errors.Is(err, errVMRenamed) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to delete VM %d: %w", vmID, err)
	}
	if !found {
		return false, nil
	}
	if err := waitTask(ctx, task); err != nil {
		return false, fmt.Errorf("failed waiting for VM %d deletion: %w", vmID, err)
	}
	return true, nil
}

// callOwnedVM looks up VM vmID and makes call, which issues a task on it,
// under vmIDMutex, unless the VMID belongs to a device other than owner (or
// to any device, for a nil owner): the VM of owner is then gone, and its VMID
// allocated again. It returns found=false in that case, and when the VM does
// not exist. Every VMID is recorded in its device, in p.pending, under
// vmIDMutex before its VM is created (see createVM), and holding vmIDMutex
// keeps the VMID from being allocated again between the check and the call.
// The caller waits for the task without it: the VM exists until the task
// completes, so its VMID cannot be allocated meanwhile. The lookup and the
// call are bounded by proxmoxVMIDLockedCallTimeout, so that a hung call
// cannot block VM creates for long.
func (p *ProxmoxProvider) callOwnedVM(ctx context.Context, node *proxmox.Node,
	owner *proxmoxDevice, vmID int,
	call func(context.Context, *proxmox.VirtualMachine) (*proxmox.Task, error)) (
	task *proxmox.Task, found bool, err error) {
	p.vmIDMutex.Lock()
	defer p.vmIDMutex.Unlock()
	if p.vmIDOwnedByOther(owner, vmID) {
		return nil, false, nil
	}
	callCtx, cancel := context.WithTimeout(ctx, proxmoxVMIDLockedCallTimeout)
	defer cancel()
	vm, err := node.VirtualMachine(callCtx, vmID)
	if err != nil {
		if isVMNotFoundErr(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to look up VM %d: %w", vmID, err)
	}
	task, err = call(callCtx, vm)
	return task, true, err
}

// vmIDOwnedByOther reports whether a device other than owner, set up or being
// set up, has VMID vmID.
func (p *ProxmoxProvider) vmIDOwnedByOther(owner *proxmoxDevice, vmID int) bool {
	p.devMutex.Lock()
	defer p.devMutex.Unlock()
	for _, devs := range []map[string]*proxmoxDevice{p.devices, p.pending} {
		for _, dev := range devs {
			if dev != nil && dev != owner && dev.vmID == vmID {
				return true
			}
		}
	}
	return false
}

// nicOptions builds the per-interface VM options and the QEMU args fragment
// for the device's NICs.
//
// Uplink interfaces become regular PVE netX devices: PVE registers their MAC
// in the SDN zone's IPAM and serves them a DHCP reservation, which
// GetDeviceUplinkIPs relies on. XConnect interfaces are built through QEMU
// args instead, each behind its own dedicated pcie-root-port: PVE's fixed
// q35 layout would place them all behind one conventional PCI bridge,
// merging them into a single IOMMU group and making passthrough of an
// individual NIC from EVE to an application impossible (EVE refuses with
// CheckBadAssignmentGroup). PVE knows nothing about these taps, so the host
// hookscript enslaves them to their VNet bridges at post-start (see
// evetest-hook.pl); it discovers the tap-to-bridge mapping from the netdev
// ids in the args line of the VM config (id=evn_<bridge>_<index>, with the
// ifname adjacent).
//
// PVE advertises a netX bridge's own MTU to the guest via VIRTIO_NET_F_MTU,
// which hard-caps any MTU the guest configures; the evetest VNet bridges
// are created with a high MTU by the installer, and the args-built NICs set
// host_mtu to the same value explicitly. mtuCapped pins all MTUs to 1500
// instead, for a NetworkBootFallback device's first (network) boot: iPXE
// sizes its TFTP block requests off the NIC's advertised MTU, and the high
// ceiling makes it negotiate blocks far bigger than the real end-to-end
// path (the SDN's uplink and the gRPC tunnel to evetest are both fixed at
// 1500) can carry, which silently black-holes the transfer. PowerOnDevice
// lifts the cap again after the one network boot (see
// netbootMTUCapped/netbootCompleted), so jumbo-frame testing remains
// possible afterward.
//
// netboot puts the first xconnect NIC into the guest's firmware boot order
// via a qemu-native bootindex (the args equivalent of listing net0 in the
// PVE "boot: order=" option, which can only name netX devices). PVE starts
// qemu with -boot strict=on, so the firmware attempts ONLY devices present
// in the fw_cfg boot order -- without a bootindex the NIC would never be
// tried and a NetworkBootFallback device would just loop on its blank disk.
// 300 is safely above the values PVE assigns to the "boot: order=" entries,
// preserving the disk-first fallthrough: PXE runs only while the target
// disk has nothing bootable, so the setting stays correct for the device's
// entire lifetime and survives the MTU-cap lift unchanged.
//
// An xconnect interface asked to be SR-IOV capable (NetworkInterfaceSpec.SRIOV)
// is an emulated Intel 82576 (igb) in place of the virtio NIC, on which the
// guest creates virtual functions. They show up behind the root port the NIC
// has anyway, where Linux puts each of them into an IOMMU group of its own,
// so that EVE can pass every one of them through to an app VM separately. It
// has none of the virtio-only settings (vhost, host_mtu, queue sizes).
func (p *ProxmoxProvider) nicOptions(dev *proxmoxDevice, mtuCapped, netboot bool) (
	options []proxmox.VirtualMachineOption, nicArgs string) {
	netIdx := 0
	bootNICAssigned := false
	for i, iface := range dev.ifaces {
		if iface.isUplink {
			value := fmt.Sprintf("virtio=%s,bridge=%s",
				strings.ToUpper(iface.mac.String()), iface.vnet)
			if mtuCapped {
				value += ",mtu=1500"
			}
			options = append(options, proxmox.VirtualMachineOption{
				Name:  fmt.Sprintf("net%d", netIdx),
				Value: value,
			})
			netIdx++
			continue
		}
		hostMTU := 65520
		if mtuCapped {
			hostMTU = 1500
		}
		bootIndex := ""
		if netboot && !bootNICAssigned {
			bootIndex = ",bootindex=300"
			bootNICAssigned = true
		}
		// "tap" prefix (not "evt") so these match ifupdown2's default
		// bridge-ports-condone-regex ("^(tap|veth|fwpr)"): without it, any
		// unrelated reloadnetworkall (e.g. from another VM's own SDN VNets
		// being created/deleted) prunes these taps from their bridge, since
		// ifupdown2 doesn't otherwise know about them (the VNets are
		// declared "bridge_ports none"). The "x" separator (not PVE's own
		// "i") keeps this from ever colliding with a real PVE-managed
		// "tap<vmid>i<netindex>".
		tap := fmt.Sprintf("tap%dx%d", dev.vmID, i)
		if iface.sriov {
			nicArgs += fmt.Sprintf(
				" -device pcie-root-port,id=evrp%d,bus=pcie.0,addr=0x%x,chassis=%d"+
					" -netdev type=tap,id=evn_%s_%d,ifname=%s,script=no,downscript=no"+
					" -device igb,netdev=evn_%s_%d,bus=evrp%d,addr=0x0,mac=%s%s",
				i, 0x10+i, 200+i,
				iface.vnet, i, tap,
				iface.vnet, i, i,
				strings.ToUpper(iface.mac.String()), bootIndex)
			continue
		}
		nicArgs += fmt.Sprintf(
			" -device pcie-root-port,id=evrp%d,bus=pcie.0,addr=0x%x,chassis=%d"+
				" -netdev type=tap,id=evn_%s_%d,ifname=%s,script=no,downscript=no,vhost=on"+
				" -device virtio-net-pci,netdev=evn_%s_%d,bus=evrp%d,addr=0x0,mac=%s,"+
				"host_mtu=%d,rx_queue_size=1024,tx_queue_size=256%s",
			i, 0x10+i, 200+i,
			iface.vnet, i, tap,
			iface.vnet, i, i,
			strings.ToUpper(iface.mac.String()), hostMTU, bootIndex)
	}
	return options, nicArgs
}

// buildVMOptions builds the full set of VirtualMachineOption used to create the
// VM in a powered-off state.
func (p *ProxmoxProvider) buildVMOptions(dev *proxmoxDevice, diskRefs []string,
	firmwareArgs string) ([]proxmox.VirtualMachineOption, error) {
	spec := dev.spec
	memMiB := spec.MemoryBytes >> 20
	cpus := spec.CPUs
	if cpus == 0 {
		cpus = 1
	}

	options := []proxmox.VirtualMachineOption{
		{Name: "name", Value: prefixedName(dev.name)},
		{Name: "cores", Value: int(cpus)},
		{Name: "memory", Value: int(memMiB)},
		{Name: "cpu", Value: "host"},
		// viommu=intel (PVE >= 8.1) makes qemu-server add an intel-iommu
		// device with interrupt remapping and caching mode, plus the split
		// irqchip it requires -- the vIOMMU EVE inside the VM needs to VFIO
		// pass PCI devices such as NICs through to application VMs.
		{Name: "machine", Value: "q35,viommu=intel"},
		{Name: "ostype", Value: "l26"},
		{Name: "scsihw", Value: "virtio-scsi-single"},
		// Expose a serial port for the console (consumed via termproxy) and an
		// enabled guest-agent channel.
		{Name: "serial0", Value: "socket"},
		{Name: "agent", Value: "1"},
		// Make the serial port the primary display: PVE then starts QEMU with
		// -nographic (the qemu provider's setup) and without what its default
		// "vga: std" brings along -- a VNC display, a USB tablet and SMM left
		// enabled -- under which EVE/SDN images (LinuxKit-based, "console=ttyS0"
		// only in their kernel cmdline) hung very early in boot (confirmed via
		// QMP screendump: frozen at "Booting the kernel.", near-0% guest CPU
		// usage) instead of ever reaching ttyS0 output. The VGA controller
		// itself is added through args below, as a bare PCI device with no
		// display attached, the way the qemu provider has always had one.
		{Name: "vga", Value: "serial0"},
		// Host hookscript that enables link-local L2 forwarding on xconnect
		// bridges at VM post-start (see proxmoxHookscriptVolID).
		{Name: "hookscript", Value: proxmoxHookscriptVolID},
	}

	// Set speed=1000 and duplex=full on all virtio-net NICs so the guest's
	// MII/bonding subsystem can determine link status. Additionally make
	// every NIC modern-only virtio honoring the vIOMMU (iommu_platform), so
	// that the NIC itself can be passed through to an app VM (same
	// virtio-net-pci flags as used by the qemu provider).
	extraArgs := "-global virtio-net-pci.speed=1000 -global virtio-net-pci.duplex=full" +
		" -global virtio-net-pci.disable-legacy=on" +
		" -global virtio-net-pci.disable-modern=off" +
		" -global virtio-net-pci.iommu_platform=on"

	// No KVM async page faults, as in the qemu provider: on an overcommitted
	// host, a guest task faulting on a page the host swapped out can wait
	// forever for KVM's "page ready" wakeup. PVE's "cpu" option rejects these
	// flags, so they go in as -global defaults of the host CPU model, which
	// leave PVE's own -cpu flags in effect. Async PF is x86-only.
	if dev.spec.Arch == api.ArchType_ARCH_AMD64 {
		extraArgs += " -global host-x86_64-cpu.kvm-asyncpf=off" +
			" -global host-x86_64-cpu.kvm-asyncpf-int=off"
	}

	// PVE has no threads-per-core option: from "cores" it starts QEMU with
	// "-smp N,sockets=1,cores=N,maxcpus=N", one thread per core. A requested
	// SMT layout goes in through args: QEMU merges a later -smp over the first,
	// key by key, so the guest gets the sockets/cores/threads the qemu and
	// libvirt providers give it (CPUTopology) for the same N CPUs.
	if _, _, threads := CPUTopology(cpus, spec.ThreadsPerCore); threads > 1 {
		extraArgs += " -smp " + smpArg(cpus, spec.ThreadsPerCore)
	}

	// A VGA controller and a USB 3.0 (xHCI) host controller, for tests that
	// pass either through to an application (EVE treats both classes
	// specially, see debug.enable.vga and debug.enable.usb). Through args
	// because PVE's own options cannot produce them bare: "vga" also attaches
	// a display (see above) and "usbN" adds a controller only along with a
	// host device or SPICE redirection. Directly on the root bus, so each
	// lands in an IOMMU group of its own (PVE's "bus 0" is a conventional PCI
	// bridge, see nicOptions), at the same slots the qemu provider uses: 0x1
	// is also where PVE itself places a q35 VGA, and PVE assigns nothing to
	// 0x2 on pcie.0. The "ev" ids keep clear of PVE's own vga/xhci device ids.
	// PVE's q35 layout (pve-q35-4.0.cfg) already gives the VM two ICH9 USB 2.0
	// controller sets at 0x1a and 0x1d, which the qemu provider replicates.
	extraArgs += " -device VGA,id=evvga,bus=pcie.0,addr=0x1" +
		" -device qemu-xhci,id=evxhci,bus=pcie.0,addr=0x2"

	// A second QMP monitor for evetest's own use (ExecuteQMP), next to the one
	// PVE gives every VM at /var/run/qemu-server/<vmid>.qmp. PVE's monitor is
	// single-client and used per command by pvestatd, qm and the API, so the
	// broker must not share it. The socket sits in PVE's own runtime directory,
	// which exists whenever PVE runs, so starting the VM depends on nothing
	// else; the broker reaches it over SSH (see deviceQMP).
	extraArgs += fmt.Sprintf(" -chardev socket,id=evqmp,path=%s,server=on,wait=off"+
		" -mon chardev=evqmp,mode=control", proxmoxQMPSocketPath(dev.vmID))

	// UEFI (OVMF) boot with the broker-supplied firmware. A non-empty
	// UEFIFirmwareDirPath signals UEFI boot. Proxmox's efidisk0 only manages the
	// EFI vars (not a custom CODE binary), so to boot the exact OVMF the broker
	// built (matching qemu/libvirt for measured-boot/attestation fidelity) we
	// disable PVE's OVMF (bios=seabios, no efidisk0) and attach the uploaded
	// CODE/VARS files as QEMU pflash via args. See uploadFirmware.
	if firmwareArgs != "" {
		extraArgs = firmwareArgs + " " + extraArgs
		options = append(options,
			proxmox.VirtualMachineOption{Name: "bios", Value: "seabios"},
		)
	}

	// The "args" option is appended further below, after the network
	// interfaces have contributed their QEMU arguments.

	// TPM.
	if spec.WithTPM {
		options = append(options, proxmox.VirtualMachineOption{
			Name:  "tpmstate0",
			Value: fmt.Sprintf("%s:0,version=v2.0", p.conf.Storage),
		})
	}

	// SMBIOS system serial number.
	if spec.SerialNumber != "" {
		enc := base64.StdEncoding.EncodeToString([]byte(spec.SerialNumber))
		options = append(options, proxmox.VirtualMachineOption{
			Name:  "smbios1",
			Value: fmt.Sprintf("serial=%s,base64=1", enc),
		})
	}

	// Disks, imported from the images uploaded to the import storage.
	options = append(options, diskOptions(p.conf.Storage, diskRefs)...)
	if len(diskRefs) > 0 {
		options = append(options, proxmox.VirtualMachineOption{
			Name: "boot", Value: "order=virtio0",
		})
	}

	// Network interfaces, attached to their SDN VNets (bridges); see
	// nicOptions for the uplink-vs-xconnect split, the MTU handling
	// (including the NetworkBootFallback cap that PowerOnDevice lifts
	// again after the one network boot), and the standard disk-first
	// boot-order fallthrough to PXE (bootindex on the first xconnect NIC):
	// the firmware falls through to the network only while the target disk
	// has nothing bootable, and once a network installer has written EVE
	// onto it, virtio0 succeeds outright and network is never attempted
	// again.
	dev.baseArgs = extraArgs
	nicOpts, nicArgs := p.nicOptions(dev,
		spec.NetworkBootFallback, spec.NetworkBootFallback)
	options = append(options, nicOpts...)
	extraArgs += nicArgs

	options = append(options, proxmox.VirtualMachineOption{Name: "args", Value: extraArgs})

	return options, nil
}

// diskOptions builds the virtioN disk options, each importing its data from a
// previously-uploaded import-storage volume into the target storage.
func diskOptions(storage string, diskRefs []string) []proxmox.VirtualMachineOption {
	options := make([]proxmox.VirtualMachineOption, 0, len(diskRefs))
	for i, ref := range diskRefs {
		options = append(options, proxmox.VirtualMachineOption{
			Name:  fmt.Sprintf("virtio%d", i),
			Value: fmt.Sprintf("%s:0,import-from=%s", storage, ref),
		})
	}
	return options
}

// uploadWithRetry calls storage.UploadWithName, retrying on failure. Each
// attempt re-opens and re-streams the source file from scratch (see
// (*Storage).upload in go-proxmox), so a retry after a failed POST is always
// safe: no task/UPID is obtained (and thus nothing to clean up) unless an
// attempt fully succeeds. UploadWithName takes no context, so the retry window
// only keeps a new attempt from starting, and cannot end one.
func (p *ProxmoxProvider) uploadWithRetry(ctx context.Context, log *logrus.Entry,
	storage *proxmox.Storage, path, uploadName string) (*proxmox.Task, error) {
	desc := fmt.Sprintf("failed to upload %q to storage %q", path, p.conf.ImportStorage)
	return retryProxmoxCall(ctx, log, desc, proxmoxUploadRetryWindow,
		func(context.Context) (*proxmox.Task, error) {
			return storage.UploadWithName("import", path, uploadName)
		})
}

// getStorageWithRetry calls node.Storage, retrying on failure. Safe to retry
// unconditionally: this is a read-only metadata fetch with no side effects.
func (p *ProxmoxProvider) getStorageWithRetry(ctx context.Context, log *logrus.Entry,
	node *proxmox.Node, name string) (*proxmox.Storage, error) {
	return retryProxmoxCall(ctx, log,
		fmt.Sprintf("failed to get storage %q", name), proxmoxReadRetryWindow,
		func(ctx context.Context) (*proxmox.Storage, error) {
			return node.Storage(ctx, name)
		})
}

// uploadDiskImages uploads each disk image to the import storage and returns the
// resulting import-storage volume IDs, in disk order. Each volume ID serves both
// as the import-from reference when creating the VM and as the cleanup target
// afterwards. Only touches dev and the given node/storage handles, so it
// requires no lock.
func (p *ProxmoxProvider) uploadDiskImages(ctx context.Context, node *proxmox.Node,
	dev *proxmoxDevice) (volIDs []string, err error) {
	if len(dev.spec.Disks) == 0 {
		return nil, nil
	}
	log := logger.FromContext(ctx)
	storage, err := p.getStorageWithRetry(ctx, log, node, p.conf.ImportStorage)
	if err != nil {
		return nil, fmt.Errorf("failed to get import storage %q: %w",
			p.conf.ImportStorage, err)
	}
	for i, disk := range dev.spec.Disks {
		path, err := utils.ResolveFile(disk.Path)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve disk image path %q: %w",
				disk.Path, err)
		}
		ext := "qcow2"
		if disk.Format == DiskImageFormatRaw {
			ext = "raw"
		}
		uploadName := dev.uploadName(fmt.Sprintf("%d.%s", i, ext))
		task, err := p.uploadWithRetry(ctx, log, storage, path, uploadName)
		if err != nil {
			return nil, fmt.Errorf("failed to upload disk image %q to storage %q: %w",
				path, p.conf.ImportStorage, err)
		}
		if err := waitTask(ctx, task); err != nil {
			return nil, fmt.Errorf("failed waiting for upload of disk image %q: %w",
				path, err)
		}
		volID := fmt.Sprintf("%s:import/%s", p.conf.ImportStorage, uploadName)
		volIDs = append(volIDs, volID)
	}
	return volIDs, nil
}

// deleteImportVolumes removes uploaded import-storage volumes (best-effort).
func (p *ProxmoxProvider) deleteImportVolumes(ctx context.Context, log *logrus.Entry,
	node *proxmox.Node, volIDs []string) {
	if len(volIDs) == 0 {
		return
	}
	storage, err := p.getStorageWithRetry(ctx, log, node, p.conf.ImportStorage)
	if err != nil {
		log.Warnf("failed to get import storage %q for cleanup: %v",
			p.conf.ImportStorage, err)
		return
	}
	for _, volID := range volIDs {
		task, err := storage.DeleteContent(ctx, volID)
		if err != nil {
			log.Warnf("failed to delete uploaded import volume %q: %v", volID, err)
			continue
		}
		if err := waitTask(ctx, task); err != nil {
			log.Warnf("failed waiting for deletion of import volume %q: %v", volID, err)
		}
	}
}

// uploadFirmware uploads the device's custom OVMF CODE and VARS files
// (OVMF_CODE.fd / OVMF_VARS.fd from UEFIFirmwareDirPath) to the import storage
// and returns the QEMU pflash "args" string referencing them by their on-host
// paths. It records the uploaded volume IDs on the device for removal at
// teardown. Returns an empty args string when the device does not use custom
// UEFI firmware. Only touches dev and the given node handle, so it requires
// no lock.
//
// The files are uploaded with a ".raw" name (they are raw pflash images) so the
// import-content validator accepts them. Unlike disk images -- which import-from
// copies into the VM disk during creation -- these files are opened live by QEMU
// on every boot, so they must persist for the VM's lifetime; the VARS file is
// per-VM and writable.
func (p *ProxmoxProvider) uploadFirmware(ctx context.Context, node *proxmox.Node,
	dev *proxmoxDevice) (string, error) {
	if dev.spec.UEFIFirmwareDirPath == "" {
		return "", nil
	}
	codeSrc, err := utils.ResolveFile(
		filepath.Join(dev.spec.UEFIFirmwareDirPath, "OVMF_CODE.fd"))
	if err != nil {
		return "", fmt.Errorf("failed to resolve OVMF_CODE.fd: %w", err)
	}
	varsSrc, err := utils.ResolveFile(
		filepath.Join(dev.spec.UEFIFirmwareDirPath, "OVMF_VARS.fd"))
	if err != nil {
		return "", fmt.Errorf("failed to resolve OVMF_VARS.fd: %w", err)
	}

	basePath, err := p.importStoragePath(ctx)
	if err != nil {
		return "", err
	}
	log := logger.FromContext(ctx)
	storage, err := p.getStorageWithRetry(ctx, log, node, p.conf.ImportStorage)
	if err != nil {
		return "", fmt.Errorf("failed to get import storage %q: %w",
			p.conf.ImportStorage, err)
	}

	codeName := dev.uploadName("OVMF_CODE.raw")
	varsName := dev.uploadName("OVMF_VARS.raw")
	for _, up := range []struct{ src, name string }{
		{codeSrc, codeName},
		{varsSrc, varsName},
	} {
		task, err := p.uploadWithRetry(ctx, log, storage, up.src, up.name)
		if err != nil {
			return "", fmt.Errorf("failed to upload firmware %q to storage %q: %w",
				up.src, p.conf.ImportStorage, err)
		}
		if err := waitTask(ctx, task); err != nil {
			return "", fmt.Errorf("failed waiting for firmware upload of %q: %w",
				up.src, err)
		}
		dev.firmwareVolIDs = append(dev.firmwareVolIDs,
			fmt.Sprintf("%s:import/%s", p.conf.ImportStorage, up.name))
	}

	// unit=0 = read-only CODE, unit=1 = writable per-VM VARS.
	args := fmt.Sprintf(
		"-drive if=pflash,unit=0,format=raw,readonly=on,file=%s "+
			"-drive if=pflash,unit=1,format=raw,file=%s",
		filepath.Join(basePath, "import", codeName),
		filepath.Join(basePath, "import", varsName))
	return args, nil
}

// importStoragePath returns the absolute on-host directory path of the import
// storage, required to reference uploaded files by path (e.g. for pflash args).
// Only directory-backed storages expose such a path.
func (p *ProxmoxProvider) importStoragePath(ctx context.Context) (string, error) {
	cs, err := p.client.ClusterStorage(ctx, p.conf.ImportStorage)
	if err != nil {
		return "", fmt.Errorf("failed to get storage config for %q: %w",
			p.conf.ImportStorage, err)
	}
	if cs.Path == "" {
		return "", fmt.Errorf(
			"import storage %q has no filesystem path; a directory-backed storage "+
				"is required to reference uploaded files (custom UEFI firmware, "+
				"scratch images) by path", p.conf.ImportStorage)
	}
	return cs.Path, nil
}

// ensureUplinkNetwork resolves the (externally managed) uplink SDN VNet and
// verifies it exists.
//
// The uplink VNet and its subnet(s) are created by the Proxmox broker
// installer, NOT by this provider: the always-running broker VM is attached
// to it, so the provider must never create it nor (in teardownUnusedNetworks)
// delete it. The uplink network is therefore not tracked in p.networks, and
// this is a read-only existence check, so it requires no lock.
func (p *ProxmoxProvider) ensureUplinkNetwork(
	ctx context.Context) (*proxmoxNetwork, error) {
	vnet := uplinkNetwork

	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}
	if _, err := cluster.SDNVNet(ctx, vnet); err != nil {
		return nil, fmt.Errorf("uplink VNet %q not found; the Proxmox broker "+
			"installer must pre-create the SDN uplink network: %w", vnet, err)
	}
	return &proxmoxNetwork{name: vnet, vnet: vnet, isUplink: true}, nil
}

// ensureXConnectNetwork ensures an isolated SDN VNet (no subnet) for a
// point-to-point link exists. The caller must hold p.sdnMutex, not p.devMutex:
// this reads and writes p.networks and the cluster-wide SDN zone/VNet
// configuration, none of which is protected by p.devMutex.
func (p *ProxmoxProvider) ensureXConnectNetwork(
	ctx context.Context, log *logrus.Entry, netName string,
	changed *bool) (*proxmoxNetwork, error) {
	if network, ok := p.networks[netName]; ok {
		return network, nil
	}
	if err := p.ensureZone(ctx, log, changed); err != nil {
		return nil, err
	}
	if err := p.createVNet(ctx, netName, changed); err != nil {
		return nil, err
	}
	network := &proxmoxNetwork{name: netName, vnet: netName, isUplink: false}
	p.networks[netName] = network
	return network, nil
}

// ensureZone creates the evetest SDN simple zone if it does not already exist.
func (p *ProxmoxProvider) ensureZone(
	ctx context.Context, log *logrus.Entry, changed *bool) error {
	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}
	if _, err := cluster.SDNZone(ctx, sdnZone); err == nil {
		return nil // zone already exists
	}
	if err := cluster.NewSDNZone(ctx, &proxmox.SDNZoneOptions{
		Name: sdnZone,
		Type: "simple",
		IPAM: "pve",
		DHCP: "dnsmasq",
	}); err != nil {
		return fmt.Errorf("failed to create SDN zone %q: %w", sdnZone, err)
	}
	*changed = true
	log.Infof("Created SDN zone %q", sdnZone)
	return nil
}

// createVNet creates an SDN VNet in the evetest zone.
func (p *ProxmoxProvider) createVNet(
	ctx context.Context, vnet string, changed *bool) error {
	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}
	if _, err := cluster.SDNVNet(ctx, vnet); err == nil {
		return nil // already exists
	}
	opts := &proxmox.VNetOptions{
		Name: vnet,
		Zone: sdnZone,
		Type: "vnet",
	}
	if err := cluster.NewSDNVNet(ctx, opts); err != nil {
		return fmt.Errorf("failed to create SDN VNet %q: %w", vnet, err)
	}
	*changed = true
	return nil
}

// applySDN applies pending SDN configuration changes cluster-wide and waits for
// the resulting task to complete.
func (p *ProxmoxProvider) applySDN(ctx context.Context, log *logrus.Entry) error {
	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("failed to get Proxmox cluster: %w", err)
	}
	p.sdnApplyMutex.Lock()
	defer p.sdnApplyMutex.Unlock()
	task, err := cluster.SDNApply(ctx)
	if err != nil {
		return fmt.Errorf("failed to apply SDN configuration: %w", err)
	}
	if err := waitTask(ctx, task); err != nil {
		return fmt.Errorf("failed waiting for SDN apply: %w", err)
	}
	return nil
}

// teardownUnusedNetworks deletes SDN VNets no longer referenced by any device.
// The evetest zone is left in place. Self-locking: safe to call without
// holding any lock. Held under sdnMutex for its entire body, including the
// in-use snapshot, so it can't run concurrently with resolveDeviceNetworks
// and can't observe -- and race-delete as unused -- a network that a
// pending resolveDeviceNetworks call is still creating.
func (p *ProxmoxProvider) teardownUnusedNetworks(ctx context.Context, log *logrus.Entry) {
	p.sdnMutex.Lock()
	defer p.sdnMutex.Unlock()

	p.devMutex.Lock()
	inUse := make(map[string]bool)
	for _, dev := range p.devices {
		for _, iface := range dev.ifaces {
			inUse[iface.netName] = true
		}
	}
	for _, dev := range p.pending {
		if dev == nil {
			continue // reserved, but SetupDevice hasn't constructed it yet
		}
		for _, iface := range dev.ifaces {
			inUse[iface.netName] = true
		}
	}
	p.devMutex.Unlock()

	cluster, err := p.client.Cluster(ctx)
	if err != nil {
		log.Warnf("failed to get Proxmox cluster for network GC: %v", err)
		return
	}
	changed := false
	for netName, network := range p.networks {
		// Uplink VNets are externally managed (installer-owned) and are never
		// tracked here, but guard defensively: never delete them.
		if network.isUplink || inUse[netName] {
			continue
		}
		if err := cluster.DeleteSDNVNet(ctx, network.vnet); err != nil {
			log.Warnf("failed to delete SDN VNet %q: %v", network.vnet, err)
			continue
		}
		delete(p.networks, netName)
		changed = true
	}
	if changed {
		if err := p.applySDN(ctx, log); err != nil {
			log.Warnf("failed to apply SDN after network GC: %v", err)
		}
	}
}

// updateDeviceStatus records the device status and notifies watchers. The caller
// must hold p.devMutex.
func (p *ProxmoxProvider) updateDeviceStatus(dev *proxmoxDevice, status DeviceStatus) {
	dev.status = status
	for _, ch := range p.watchers[dev.name] {
		select {
		case ch <- status:
		default:
		}
	}
}

// getDeviceConsoleLogFile returns the filesystem path for storing the console log
// for a given device name.
func (p *ProxmoxProvider) getDeviceConsoleLogFile(name string) string {
	return filepath.Join(os.TempDir(),
		"evetest-proxmox-consoles",
		fmt.Sprintf("%s.log", name))
}

// startConsoleLogger opens a serial console session and copies its output into
// the device console log file, reconnecting on any error other than the
// logger's own context being cancelled -- the console connection can drop for
// reasons unrelated to the VM's health (e.g. a termproxy session timeout), and
// should not silently stop logging for the rest of the device's lifetime.
// The caller must hold p.devMutex.
func (p *ProxmoxProvider) startConsoleLogger(ctx context.Context, dev *proxmoxDevice) {
	if dev.consoleCancel != nil {
		return // already running
	}
	log := logger.FromContext(ctx)
	loggerCtx, cancel := context.WithCancel(context.Background())
	loggerCtx = logger.WithLogger(loggerCtx, log)
	dev.consoleCancel = cancel
	done := make(chan struct{})
	dev.consoleDone = done
	vmID := dev.vmID
	logPath := dev.consoleLog
	mux := dev.consoleMux

	go func() {
		defer close(done)
		const retryInterval = 2 * time.Second
		for loggerCtx.Err() == nil {
			err := p.runConsoleLogger(loggerCtx, vmID, logPath, mux)
			if err != nil {
				log.Warnf("Console logger for VM %d stopped (will retry): %v", vmID, err)
			}
			select {
			case <-loggerCtx.Done():
				return
			case <-time.After(retryInterval):
			}
		}
	}()
}

// runConsoleLogger opens one serial console session for vmID, copies its
// output into logPath, and publishes the connection into mux so it can be
// shared with any interactively attached client (see AttachToDeviceConsole),
// until ctx is cancelled or the connection breaks.
func (p *ProxmoxProvider) runConsoleLogger(
	ctx context.Context, vmID int, logPath string, mux *consoleMux) error {
	n, err := p.client.Node(ctx, p.conf.Node)
	if err != nil {
		return err
	}
	vm, err := n.VirtualMachine(ctx, vmID)
	if err != nil {
		return err
	}
	conn, err := p.openSerialConsole(ctx, vm)
	if err != nil {
		return err
	}
	// Close is idempotent; both the ctx watcher below and this defer call it.
	closeConn := func() { _ = conn.Close() }
	defer closeConn()

	mux.setConn(conn)
	defer mux.setConn(nil)

	// conn.Read() below only unblocks when the underlying websocket connection
	// itself breaks; it has no idea about ctx. Force-close the connection as
	// soon as ctx is cancelled so a Read blocked on an idle console doesn't
	// keep this goroutine (and the connection) alive past shutdown.
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			closeConn()
		case <-watchDone:
		}
	}()

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 4096)
	for {
		nr, err := conn.Read(buf)
		if nr > 0 {
			_, _ = f.Write(buf[:nr])
			mux.broadcast(buf[:nr])
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil // clean shutdown, not a real failure
			}
			return err
		}
	}
}

// stopConsoleLogger stops the background console logger and blocks until its
// goroutine has fully exited, so callers can safely start a new one right
// after without briefly running two against the same VM.
// The caller must hold p.devMutex.
func (p *ProxmoxProvider) stopConsoleLogger(dev *proxmoxDevice) {
	if dev.consoleCancel != nil {
		dev.consoleCancel()
		dev.consoleCancel = nil
		<-dev.consoleDone
		dev.consoleDone = nil
	}
}

// mapProxmoxStatus maps the Proxmox VM status / QMP status to a DeviceStatus.
func mapProxmoxStatus(status, qmpStatus string, log *logrus.Entry) DeviceStatus {
	switch status {
	case "running":
		if qmpStatus == "paused" || qmpStatus == "prelaunch" {
			return DeviceStatusSuspended
		}
		return DeviceStatusRunning
	case "stopped":
		return DeviceStatusStopped
	case "paused":
		return DeviceStatusSuspended
	default:
		log.Debugf("unknown Proxmox VM status %q (qmp %q)", status, qmpStatus)
		return DeviceStatusUnknown
	}
}

// consoleMux fans out a single underlying console connection (held by the
// background logger, see startConsoleLogger) to any number of interactively
// attached readers/writers (AttachToDeviceConsole), instead of each opening
// its own competing termproxy session.
type consoleMux struct {
	mu   sync.Mutex
	conn io.ReadWriteCloser // set while a connection is live; nil otherwise
	subs map[chan []byte]struct{}
}

func newConsoleMux() *consoleMux {
	return &consoleMux{subs: make(map[chan []byte]struct{})}
}

// setConn sets the shared connection. Passing nil also closes every current
// subscriber's channel (ending their Read with io.EOF) so a dropped
// connection doesn't leave them blocked on it forever.
func (m *consoleMux) setConn(conn io.ReadWriteCloser) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conn = conn
	if conn == nil {
		for ch := range m.subs {
			close(ch)
		}
		m.subs = make(map[chan []byte]struct{})
	}
}

// broadcast delivers b to every subscriber. Slow or absent subscribers are
// dropped rather than allowed to stall the shared connection's read loop.
func (m *consoleMux) broadcast(b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.subs {
		select {
		case ch <- append([]byte(nil), b...):
		default:
		}
	}
}

func (m *consoleMux) write(p []byte) (int, error) {
	m.mu.Lock()
	conn := m.conn
	m.mu.Unlock()
	if conn == nil {
		return 0, errors.New("console is not connected")
	}
	return conn.Write(p)
}

func (m *consoleMux) subscribe() *muxSubscriber {
	ch := make(chan []byte, 32)
	m.mu.Lock()
	m.subs[ch] = struct{}{}
	m.mu.Unlock()
	return &muxSubscriber{mux: m, ch: ch}
}

func (m *consoleMux) unsubscribe(ch chan []byte) {
	m.mu.Lock()
	_, ok := m.subs[ch]
	delete(m.subs, ch)
	m.mu.Unlock()
	if ok {
		close(ch)
	}
}

// muxSubscriber is an io.ReadWriteCloser handed to an interactively attached
// client: reads come from the mux's broadcast, writes go directly to the
// mux's shared underlying connection, and Close only unsubscribes (it must
// not close the underlying connection, which the background logger still
// needs).
type muxSubscriber struct {
	mux     *consoleMux
	ch      chan []byte
	readBuf []byte
}

func (s *muxSubscriber) Read(p []byte) (int, error) {
	if len(s.readBuf) == 0 {
		b, ok := <-s.ch
		if !ok {
			return 0, io.EOF
		}
		s.readBuf = b
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

func (s *muxSubscriber) Write(p []byte) (int, error) {
	return s.mux.write(p)
}

func (s *muxSubscriber) Close() error {
	s.mux.unsubscribe(s.ch)
	return nil
}

// proxmoxVMIDLockedCallTimeout bounds the Proxmox calls made under vmIDMutex
// (see callOwnedVM and listVMsAndOwnedIDs).
const proxmoxVMIDLockedCallTimeout = time.Minute

// Retry windows: how long retryProxmoxCall keeps retrying an operation that
// fails transiently. A failure can last minutes, e.g. while PVE times out on
// its storage lock, on a host whose storage is busy. Each window is a share of
// the deadline of the RPC or sweep that makes the call, which other steps
// share: a setup also installs EVE, and a sweep removes all orphans.
const (
	// proxmoxCreateRetryWindow bounds the retries of a VM create.
	proxmoxCreateRetryWindow = 5 * time.Minute
	// proxmoxChangeRetryWindow bounds the retries of a device teardown and
	// of a VM power operation.
	proxmoxChangeRetryWindow = 3 * time.Minute
	// proxmoxCleanupRetryWindow bounds the retries of a best-effort removal,
	// of the VM of a failed setup or of an orphan: what it fails to remove
	// is left to the next orphan sweep.
	proxmoxCleanupRetryWindow = 2 * time.Minute
	// proxmoxUploadRetryWindow bounds the retries of an upload to the import
	// storage.
	proxmoxUploadRetryWindow = 5 * time.Minute
	// proxmoxReadRetryWindow bounds the retries of a read.
	proxmoxReadRetryWindow = time.Minute
)

// proxmoxRetryDelay is the pause between retryProxmoxCall attempts. It is a
// variable only so that tests can shorten it.
var proxmoxRetryDelay = 5 * time.Second

// permanentError marks an error that retryProxmoxCall must not retry.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// permanent marks err as a failure that a retry cannot fix.
func permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// isPermanentProxmoxErr reports whether err is a failure that a retry cannot
// fix: one marked permanent, or a request that PVE rejected as invalid (HTTP
// 400), unless for a lock it timed out on, which PVE reports as 400 too (e.g.
// "unable to apply pending change virtio0 : can't lock file ... - got
// timeout").
func isPermanentProxmoxErr(err error) bool {
	if errors.As(err, new(permanentError)) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "bad request: 400") && !strings.Contains(msg, "lock")
}

// retryProxmoxCall calls fn, retrying its failures with a proxmoxRetryDelay
// pause in between until window has passed, unless a failure is permanent
// (see isPermanentProxmoxErr). desc names the operation, for the warning
// logged between attempts. fn gets a context that ends with the window, or
// earlier with ctx, so that an attempt that hangs cannot take longer either;
// the last error is returned. A zero window makes a single attempt, bounded by
// ctx only.
func retryProxmoxCall[T any](ctx context.Context, log *logrus.Entry, desc string,
	window time.Duration, fn func(ctx context.Context) (T, error)) (T, error) {
	if window <= 0 {
		return fn(ctx)
	}
	retryCtx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	for attempt := 1; ; attempt++ {
		result, err := fn(retryCtx)
		if err == nil || isPermanentProxmoxErr(err) || retryCtx.Err() != nil {
			return result, err
		}
		log.Warnf("Attempt %d: %s (will retry): %v", attempt, desc, err)
		select {
		case <-retryCtx.Done():
			return result, err
		case <-time.After(proxmoxRetryDelay):
		}
	}
}
