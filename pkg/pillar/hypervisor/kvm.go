// Copyright (c) 2017-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	zcommon "github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/containerd"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/cgroup"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	procutils "github.com/lf-edge/eve/pkg/pillar/utils/proc"
	"github.com/opencontainers/runtime-spec/specs-go"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// KVMHypervisorName is a name of kvm hypervisor
	KVMHypervisorName          = "kvm"
	minUringKernelTag          = uint64((5 << 16) | (4 << 8) | (72 << 0))
	swtpmPIDWaitTimeoutSeconds = 10 // seconds
	vtpmLaunchRequestTimeout   = 15 * time.Second
	// Control requests can wait behind a launch, then stop the instance.
	vtpmControlRequestTimeout = 45 * time.Second
	qemuTimeout               = 3 // seconds
	vtpmPurgeEndpoint         = "purge"
	vtpmTermEndpoint          = "terminate"
	vtpmLaunchEndpoint        = "launch"

	// gopRomDir is where a proprietary Intel GOP option-ROM can be placed
	// for pre-OS UEFI framebuffer output.  Lives under /persist/vault so
	// it is encrypted-at-rest; that means the ROM is only available
	// AFTER vault unlock — i.e. domains that depend on it cannot start
	// until the vault is up.  The filename is specified via the
	// IGPUGOPFile global config item; the validator rejects path
	// separators to prevent directory traversal.
	gopRomDir = "/persist/vault/gop"

	// igdRomPath is the bundled OSS IGD option-ROM built from VfioIgdPkg.
	// It provides only IgdAssignmentDxe, which sets ASLS / BDSM / GTT
	// fw_cfg correctly so the guest's iGPU driver works — but does NOT
	// publish a UEFI GraphicsOutputProtocol, so there is no pre-OS
	// framebuffer (UEFI shell, GRUB, Windows boot logo go to nothing).
	igdRomPath = "/usr/share/qemu/igd.rom"

	// qemuProcessCoreRlimitBytes caps the qemu process core the kernel writes
	// on a fatal signal (debug.qemu.process.core).  It bounds the raw,
	// unquota'd on-disk file; 1 GiB is ample for a qemu core without guest RAM
	// (the default) and small enough to bound a crash loop before pillar
	// compresses and rotates it.
	qemuProcessCoreRlimitBytes = 1 << 30

	// qemuTraceDir holds per-VM simpletrace logs, in the encrypted vault
	// alongside crash dumps (they can leak addresses / secrets). Available only
	// after vault unlock, which is fine since domains run post-unlock.
	qemuTraceDir = "/persist/vault/qemu-trace/"
)

var (
	clientCid  = uint32(unix.VMADDR_CID_HOST + 1)
	vTPMClient = &http.Client{
		Transport: vtpmClientUDSTransport(),
		Timeout:   vtpmControlRequestTimeout,
	}
)

// vtpmRequestResult holds the result of a vTPM request.
type vtpmRequestResult struct {
	Body  string
	Error error
}

func addNoDuplicate(list []string, add string) []string {

	for _, s := range list {
		if s == add {
			return list
		}
	}
	return append(list, add)
}

// bootOrderToFwCfgString converts a BootOrder enum to the string value
// expected by OVMF's fw_cfg mechanism.
func bootOrderToFwCfgString(bo zcommon.BootOrder) string {
	switch bo {
	case zcommon.BootOrder_BOOT_ORDER_USB:
		return "usb"
	case zcommon.BootOrder_BOOT_ORDER_NOUSB:
		return "nousb"
	default:
		return ""
	}
}

// We build device model around PCIe topology according to best practices
//    https://github.com/qemu/qemu/blob/master/docs/pcie.txt
// and
//    https://libvirt.org/pci-hotplug.html
// Thus the only PCI devices plugged directly into the root (pci.0) bus are:
//    00:01.0 cirrus-vga
//    00:02.0 pcie-root-port for QEMU XHCI Host Controller
//    00:03.0 virtio-serial for hvc consoles and serial communications with the domain
//    00:0x.0 pcie-root-port for block or network device #x (where x > 2)
//    00:0y.0 virtio-9p-pci
//
// This makes everything but 9P volumes be separated from root pci bus
// and effectively hang off the bus of its own:
//     01:00.0 QEMU XHCI Host Controller (behind pcie-root-port 00:02.0)
//     xx:00.0 block or network device #x (behind pcie-root-port 00:0x.0)
//
// It would be nice to figure out how to do the same with virtio-9p-pci
// eventually, but for now this is not a high priority.
//
// As discussed in https://edk2.groups.io/g/discuss/topic/windows_2019_vm_fails_to_boot/74465994
// I/O size exceeds the max SCSI I/O limitation(8M) of vhost-scsi in KVM
// we adjust max_sectors option (16384) to run Windows VM with vhost-scsi-pci and avoid errors like
// [ 259.573575] vhost_scsi_calc_sgls: requested sgl_count: 2649 exceeds pre-allocated max_sgls: 2048

const qemuGlobalConfTemplate = `# This file is automatically generated by domainmgr
[msg]
  timestamp = "on"

[machine]
  type = "{{.Machine}}"
  dump-guest-core = "{{if .DumpGuestCore}}on{{else}}off{{end}}"
{{- if eq .Machine "virt" }}
  accel = "kvm:tcg"
  gic-version = "host"
{{- end -}}
{{- if ne .Machine "virt" }}
  accel = "kvm"
  vmport = "off"
  kernel-irqchip = "on"
{{- end -}}
{{- if .DomainConfig.BootLoader }}
  {{- if or (ne .VirtualizationMode "FML") (eq .Machine "virt") }}
  firmware = "{{.DomainConfig.BootLoader}}"
  {{- end }}
{{- end -}}
{{- if .DomainConfig.Kernel }}
  kernel = "{{.DomainConfig.Kernel}}"
{{- end -}}
{{- if .DomainConfig.Ramdisk }}
  initrd = "{{.DomainConfig.Ramdisk}}"
{{- end -}}
{{- if .DomainConfig.DeviceTree }}
  dtb = "{{.DomainConfig.DeviceTree}}"
{{- end -}}
{{- if .DomainConfig.ExtraArgs }}
  append = "{{.DomainConfig.ExtraArgs}}"
{{- end }}
{{if ne .Machine "virt" }}
[global]
  driver = "kvm-pit"
  property = "lost_tick_policy"
  value = "delay"

[global]
  driver = "ICH9-LPC"
  property = "disable_s3"
  value = "1"

[global]
  driver = "ICH9-LPC"
  property = "disable_s4"
  value = "1"

{{- if .IgpuLpcDeviceID }}

{{- /* Spoof the q35 ICH9-LPC bridge's PCI device ID so a proprietary
       Intel GOP option-ROM accepts our virtual platform.  IntelGopDriver
       in OEM ROM bundles checks the LPC bridge device ID against a
       per-platform whitelist before binding to the iGPU; QEMU's default
       0x2918 is not on any real Intel platform whitelist.  Set only on
       the proprietary GOP path — applying this on the OSS path actively
       breaks the Windows display driver (different PCH ID changes its
       quirk-table path).  Risks ACPI / power-management mismatches in
       the guest if the spoofed PCH does not match the guest OS's
       expectations. */}}
[global]
  driver = "ICH9-LPC"
  property = "x-device-id"
  value = "{{.IgpuLpcDeviceID}}"
{{- end }}

[rtc]
  base = "localtime"
  driftfix = "slew"

{{- /* No virtual IOMMU when an Intel iGPU is assigned.  i915 does not
       DMA-map stolen memory - it wraps the firmware-reserved physical
       range in what the driver itself calls a "fake dma mapping" and
       puts the physical address straight into the scatterlist.  With a
       vIOMMU present the guest takes over DMA remapping, QEMU drops the
       flat guest-RAM mapping in favour of on-demand mappings driven by
       the guest's own page tables, and those stolen accesses have no
       translation entry.  Every scanout fetch then faults, permanently,
       on a DMAR unit shared with other devices.  QEMU's virtual
       intel-iommu has no RMRR support, so there is no way to express the
       identity mapping real firmware uses to make this work. */}}
{{- if not .HasIntelIGPU }}
{{- /* aw-bits defaults to 48 on machine types newer than 9.1, and QEMU
       refuses to attach a vfio device whose host IOMMU supports fewer
       bits. 39 is the only other accepted value and works on every host. */}}

[device]
  driver = "intel-iommu"
  caching-mode = "on"
  aw-bits = "39"
{{- end }}
{{- end }}

{{- if and .BootOrder (eq .VirtualizationMode "FML") (ne .Machine "virt") }}
# Enable boot order configuration via fw_cfg.
# This setting is only applicable when using OVMF firmware (FML virtualization mode).
# The "virt" machine type (used on ARM) uses an unpatched OVMF without EveBootOrderLib,
# so fw_cfg boot order is not supported on ARM.
# OVMF's EveBootOrderLib will read this to adjust boot device priority.
# Supported values: "usb" (prioritize USB) or "nousb" (deprioritize USB)
[fw_cfg]
  name = "opt/eve.bootorder"
  string = "{{.BootOrder}}"
{{- end}}

{{- if and (eq .VirtualizationMode "FML") (ne .Machine "virt") }}

[drive "drive-ovmf-code"]
  if = "pflash"
  format = "raw"
  readonly = "on"
  unit = "0"
  file = "{{.DomainConfig.BootLoader}}"

[drive "drive-ovmf-vars"]
  if = "pflash"
  format = "raw"
  unit = "1"
  file = "{{.BootLoaderSettingsFile}}"
{{- end }}

[overcommit]
  mem-lock = "off"

[chardev "charmonitor"]
  backend = "socket"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/qmp"
  server = "on"
  wait = "off"

[mon "monitor"]
  chardev = "charmonitor"
  mode = "control"

[chardev "charlistener"]
  backend = "socket"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/listener.qmp"
  server = "on"
  wait = "off"

[mon "listener"]
  chardev = "charlistener"
  mode = "control"

[memory]
  size = "{{.DomainConfig.Memory}}"

[smp-opts]
  cpus = "{{.DomainConfig.VCpus}}"
{{- if .Placement.Assigned.Guest.IsSet}}
  sockets = "{{.Placement.Assigned.Guest.Sockets}}"
  cores = "{{.Placement.Assigned.Guest.Cores}}"
  threads = "{{.Placement.Assigned.Guest.Threads}}"
{{- else}}
  sockets = "1"
  cores = "{{.DomainConfig.VCpus}}"
  threads = "1"
{{- end}}

{{- if .Placement.Assigned.IOCPUs}}

[object "iothread0"]
  qom-type = "iothread"
{{- end}}

[device]
  driver = "virtio-serial"
  addr = "3"

[chardev "charserial0"]
  backend = "socket"
  mux = "on"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/cons"
  server = "on"
  wait = "off"
  logfile = "/dev/fd/1"
  logappend = "on"

[device]
  driver = "virtconsole"
  chardev = "charserial0"
  name = "org.lfedge.eve.console.0"

{{if not .DomainConfig.IsOCIContainer -}}
[chardev "charqga"]
  backend = "socket"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/qga"
  server = "on"
  wait = "off"

[device]
  driver = "virtserialport"
  chardev = "charqga"
  name = "org.qemu.guest_agent.0"

{{end -}}
{{if .EFIDebug -}}
[chardev "efi-debug"]
  backend = "file"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/efi-debug.log"

[device]
  driver = "isa-debugcon"
  iobase = "0x402"
  chardev = "efi-debug"

{{end -}}
{{if .DomainConfig.IsOCIContainer -}}
[chardev "charserial1"]
  backend = "socket"
  path = "` + kvmStateDir + `{{.DomainConfig.DisplayName}}/shim-cons"
  server = "on"
  wait = "off"

{{if .DomainConfig.EnableVncShimVM -}}
[chardev "charserial2"]
  backend = "vc"
{{- end}}

[chardev "charhub0"]
  backend = "hub"
  chardevs.0 = "charserial1"
{{- if .DomainConfig.EnableVncShimVM}}
  chardevs.1 = "charserial2"
{{- end}}
  logfile = "/dev/fd/1"
  logappend = "on"

[device]
  driver = "virtconsole"
  chardev = "charhub0"
  name = "org.lfedge.eve.console.shim"
{{end}}
{{if .DomainConfig.EnableVnc}}
[vnc "default"]
  vnc = "0.0.0.0:{{if .DomainConfig.VncDisplay}}{{.DomainConfig.VncDisplay}}{{else}}0{{end}}"
  to = "99"
{{- if .DomainConfig.VncPasswd}}
  password = "on"
{{- end -}}
{{end}}
{{- if .DomainConfig.EnableVnc }}
{{- /* Use virtio-vga for better VNC resolution - requires virtio_gpu driver in guest */}}
{{- /* virtio-vga provides VGA compatibility with virtio-gpu acceleration */}}
{{- if ne .Machine "virt" }}
[device "video0"]
  driver = "virtio-vga"
  bus = "pcie.0"
  addr = "0x1"
{{- else }}
[device "video0"]
  driver = "virtio-gpu-pci"
{{- end }}
{{- end }}
{{- if .HasIntelIGPU }}
{{- /* Intel iGPU passthrough requires guest BDF 00:02.0 for VBIOS / GOP
       ROM initialisation; move the USB root port out of slot 0x2 to free
       it.  0x1b is unused on q35 and far enough from low slots that it
       does not collide with any pre-existing assignment. */}}
[device "pci.2"]
  driver = "pcie-root-port"
  port = "12"
  chassis = "2"
  bus = "pcie.0"
  addr = "0x1b"
{{- else }}
[device "pci.2"]
  driver = "pcie-root-port"
  port = "12"
  chassis = "2"
  bus = "pcie.0"
  addr = "0x2"
{{- end }}

[device "usb"]
  driver = "qemu-xhci"
  p2 = "15"
  p3 = "15"
  bus = "pci.2"
  addr = "0x0"
{{if ne .Machine "virt" }}
[device "input0"]
  driver = "usb-tablet"
  bus = "usb.0"
  port = "1"
{{else}}
[device "input0"]
  driver = "usb-kbd"
  bus = "usb.0"
  port = "1"

[device "input1"]
  driver = "usb-mouse"
  bus = "usb.0"
  port = "2"
{{end}}`

const qemuDiskTemplate = `
{{if eq .Devtype "cdrom"}}
[drive "drive-sata0-{{.DiskID}}"]
  file = "{{.FileLocation}}"
  format = "{{.Format | Fmt}}"
  if = "none"
  media = "cdrom"
  readonly = "on"

[device "sata0-{{.SATAId}}"]
  drive = "drive-sata0-{{.DiskID}}"
{{- if eq .Machine "virt"}}
  driver = "usb-storage"
{{else}}
  driver = "ide-cd"
  bus = "ide.{{.SATAId}}"
{{- end }}
{{else if eq .Devtype "9P"}}
[fsdev "fsdev{{.DiskID}}"]
  fsdriver = "local"
  security_model = "none"
  multidevs = "remap"
  path = "{{.FileLocation}}"

[device "fs{{.DiskID}}"]
  driver = "virtio-9p-pci"
  fsdev = "fsdev{{.DiskID}}"
  mount_tag = "share_dir"
  addr = "{{printf "0x%x" .PCIId}}"
{{else}}
[device "pci.{{.PCIId}}"]
  driver = "pcie-root-port"
  port = "1{{.PCIId}}"
  chassis = "{{.PCIId}}"
  bus = "pcie.0"
  addr = "{{printf "0x%x" .PCIId}}"
{{if eq .WWN ""}}
[drive "drive-virtio-disk{{.DiskID}}"]
  file = "{{.FileLocation}}"
  format = "{{.Format | Fmt}}"
  aio = "{{.AioType}}"
  cache = "writeback"
  if = "none"
{{if .ReadOnly}}  readonly = "on"{{end}}
{{- if eq .Devtype "legacy"}}
[device "ahci.{{.PCIId}}"]
  bus = "pci.{{.PCIId}}"
  driver = "ahci"

[device "ahci-disk{{.DiskID}}"]
  driver = "ide-hd"
  bus = "ahci.{{.PCIId}}.0"
{{- else}}
[device "virtio-disk{{.DiskID}}"]
  driver = "virtio-blk-pci"
  bus = "pci.{{.PCIId}}"
  addr = "0x0"
{{- if .UseIOThread}}
  iothread = "iothread0"
{{- end}}
{{- end}}
  drive = "drive-virtio-disk{{.DiskID}}"
{{- else}}
[device "vhost-disk{{.DiskID}}"]
  driver = "vhost-scsi-pci"
  max_sectors = "16384"
  wwpn = "{{.WWN}}"
  bus = "pci.{{.PCIId}}"
  addr = "0x0"
  num_queues = "{{.NumQueues}}"
{{- end}}
{{end}}`

const qemuNetTemplate = `
[device "pci.{{.PCIId}}"]
  driver = "pcie-root-port"
  port = "1{{.PCIId}}"
  chassis = "{{.PCIId}}"
  bus = "pcie.0"
  multifunction = "on"
  addr = "{{printf "0x%x" .PCIId}}"

[netdev "hostnet{{.NetID}}"]
  type = "tap"
  ifname = "{{.Vif}}"
  br = "{{.Bridge}}"
  script = "/etc/qemu-ifup"
  downscript = "no"
{{- if eq .Driver "virtio-net-pci" }}
  vhost = "on"
{{- end}}

[device "net{{.NetID}}"]
  driver = "{{.Driver}}"
  netdev = "hostnet{{.NetID}}"
  mac = "{{.Mac}}"
  bus = "pci.{{.PCIId}}"
  addr = "0x0"
{{- if and (eq .Driver "virtio-net-pci") (ne .MTU 0) }}
  host_mtu = "{{.MTU}}"
{{- end}}
`

const qemuPCIeRootPortTemplate = `
[device "pci.{{.PCIId}}"]
  driver = "pcie-root-port"
  port = "1{{.PCIId}}"
  chassis = "{{.PCIId}}"
  bus = "pcie.0"
  multifunction = "on"
  addr = "{{printf "0x%x" .PCIId}}"
`

const qemuPCIeBridgeTemplate = `
[device "pcie-bridge.{{.PCIId}}"]
  driver = "pcie-pci-bridge"
  bus = "pci.{{.PCIId}}"
  addr = "0x0"
`

const qemuPCIPassthruTemplate = `
[device]
  driver = "vfio-pci"
  host = "{{.PciShortAddr}}"
  bus = "{{.Bus}}"
  addr = "{{.Addr}}"
{{- if .Xvga }}
  x-vga = "on"
{{- end -}}
{{- if .Xopregion }}
  x-igd-opregion = "on"
{{- end}}
{{- if .Romfile }}
  romfile = "{{.Romfile}}"
{{- end}}
{{- if .NoMmap }}
  x-no-mmap = "on"
{{- end}}
`

const qemuSerialTemplate = `
[chardev "charserial-usr{{.ID}}"]
  backend = "serial"
  path = "{{.SerialPortName}}"

[device "serial-usr{{.ID}}"]
{{- if eq .Machine "virt"}}
  driver = "pci-serial"
{{- else}}
  driver = "isa-serial"
{{- end}}
  chardev = "charserial-usr{{.ID}}"
`

const qemuCANBusTemplate = `
[object "canbus{{.ID}}"]
  qom-type = "can-bus"

[device "{{.IfName}}"]
  driver = "kvaser_pci"
  canbus = "canbus{{.ID}}"

[object "canhost{{.ID}}"]
  qom-type = "can-host-socketcan"
  canbus = "canbus{{.ID}}"
  if = "{{.HostIfName}}"
`

const qemuVsockTemplate = `
[device "eve-vsock0"]
  driver = "vhost-vsock-pci"
  disable-legacy = "on"
  guest-cid = "{{.GuestCID}}"
`

const qemuSwtpmTemplate = `
[chardev "swtpm"]
  backend = "socket"
  path = "{{.CtrlSocket}}"

[tpmdev "tpm0"]
  type = "emulator"
  chardev = "swtpm"

[device "tpm-tis"]
# 'virt' refers to aarch64
# 'tpm-tis-device' for aarch64 versus 'tpm-tis' for x86
# Reference: https://listman.redhat.com/archives/libvir-list/2021-February/msg00647.html
{{- if eq .Machine "virt"}}
  driver = "tpm-tis-device"
{{- else}}
  driver = "tpm-tis"
{{- end}}
  tpmdev = "tpm0"
`

// Context for qemuGlobalConfTemplate.
type tQemuGlobalConfContext struct {
	Machine                string
	VirtualizationMode     string
	BootLoaderSettingsFile string
	BootOrder              string // Boot order: "usb" (prioritize USB), "nousb" (deprioritize USB), or "" (default)
	EFIDebug               bool   // true when debug.enable.efi is set; wires isa-debugcon at 0x402 to capture OVMF DEBUG() output
	DumpGuestCore          bool   // true when debug.qemu.dump.guest.core is set; includes guest RAM in a qemu process core (mode B)
	HasIntelIGPU           bool   // true when Intel iGPU is in the passthrough list; moves USB root port from slot 0x2 to 0x1b and suppresses the virtual IOMMU
	IgpuLpcDeviceID        string // optional q35 ICH9-LPC device ID spoof for proprietary IntelGopDriver PCH whitelist (e.g. "0xa082"); empty = QEMU default 0x2918
	types.DomainConfig
	types.DomainStatus
}

// Context for qemuSwtpmTemplate.
type tQemuSwtpmContext struct {
	Machine    string
	CtrlSocket string
}

// Context for qemuPCIPassthruTemplate.
type tQemuPCIPassthruContext struct {
	PciShortAddr string
	Xvga         bool
	Xopregion    bool
	Romfile      string // path to GOP option-ROM (proprietary or bundled), empty = no romfile= line
	Bus          string
	Addr         string
	NoMmap       bool // x-no-mmap=on: trap all BAR access instead of mmap (debug; iGPU only)
}

// Context for qemuPCIeRootPortTemplate.
type tQemuPCIeRootPortContext struct {
	PCIId int
}

// Context for qemuPCIeBridgeTemplate.
type tQemuPCIeBridgeContext struct {
	PCIId int
}

// Context for qemuNetTemplate.
type tQemuNetContext struct {
	PCIId, NetID     int
	Driver           string
	Mac, Bridge, Vif string
	MTU              uint16
}

// Context for qemuSerialTemplate.
type tQemuSerialContext struct {
	Machine        string
	SerialPortName string
	ID             int
}

// Context for qemuCANBusTemplate.
type tQemuCANBusContext struct {
	Machine    string
	IfName     string
	HostIfName string
	ID         int
}

// Context for qemuDiskTemplate.
type tQemuDiskContext struct {
	Machine                          string
	PCIId, DiskID, SATAId, NumQueues int
	AioType                          string
	// UseIOThread attaches virtio-blk to the iothread0 object declared by the
	// global template. Both are emitted together or not at all; see
	// wantsBlockIOThread for when and why.
	UseIOThread bool
	types.DiskStatus
}

// Context for qemuVsockTemplate.
type tQemuVsockContext struct {
	GuestCID string
}

var (
	tQemuGlobalConf, tQemuSwtmp, tQemuVsock              *template.Template
	tQemuPCIeBridge, tQemuPCIPassthru, tQemuPCIeRootPort *template.Template
	tQemuDisk, tQemuNet, tQemuSerial, tQemuCANBus        *template.Template
)

// Initialize all Go templates used to generate qemu config file.
func init() {
	var err error
	tQemuGlobalConf, err = template.New("qemuGlobalConf").Parse(qemuGlobalConfTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuGlobalConfTemplate failed: %w", err))
	}
	tQemuSwtmp, err = template.New("qemuSwtpm").Parse(qemuSwtpmTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuSwtpmTemplate failed: %w", err))
	}
	tQemuVsock, err = template.New("qemuVsock").Parse(qemuVsockTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuVsockTemplate failed: %w", err))
	}
	tQemuPCIeBridge, err = template.New("qemuPCIeBridge").Parse(qemuPCIeBridgeTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuPCIeBridgeTemplate failed: %w", err))
	}
	tQemuPCIPassthru, err = template.New("qemuPCIPassthru").Parse(qemuPCIPassthruTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuPCIPassthruTemplate failed: %w", err))
	}
	tQemuPCIeRootPort, err = template.New("qemuPCIeRootPort").Parse(qemuPCIeRootPortTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuPCIeRootPortTemplate failed: %w", err))
	}
	tQemuDisk, err = template.New("qemuDisk").
		Funcs(template.FuncMap{"Fmt": func(f zconfig.Format) string {
			return strings.ToLower(f.String())
		}}).
		Parse(qemuDiskTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuDiskTemplate failed: %w", err))
	}
	tQemuNet, err = template.New("qemuNet").Parse(qemuNetTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuNetTemplate failed: %w", err))
	}
	tQemuSerial, err = template.New("qemuSerial").Parse(qemuSerialTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuSerialTemplate failed: %w", err))
	}
	tQemuCANBus, err = template.New("qemuCANBus").Parse(qemuCANBusTemplate)
	if err != nil {
		panic(fmt.Errorf("parsing qemuCANBusTemplate failed: %w", err))
	}
}

const kvmStateDir = "/run/hypervisor/kvm/"
const sysfsPciDriversProbe = "/sys/bus/pci/drivers_probe"
const vfioDriverPath = "/sys/bus/pci/drivers/vfio-pci"

// KvmContext is a KVM domains map 0-1 to anchor device model UNIX processes (qemu or firecracker)
// For every anchor process we maintain the following entry points in the
// /run/hypervisor/kvm/DOMAIN_NAME:
//
//	 pid - contains PID of the anchor process
//	 qmp - UNIX domain socket that allows us to talk to anchor process
//	cons - symlink to /dev/pts/X that allows us to talk to the serial console of the domain
//
// In addition to that, we also maintain DOMAIN_NAME -> PID mapping in KvmContext, so we don't
// have to look things up in the filesystem all the time (this also allows us to filter domains
// that may be created by others)
type KvmContext struct {
	ctrdContext
	// for now the following is statically configured and can not be changed per domain
	devicemodel  string
	dmExec       string
	dmArgs       []string
	dmCPUArgs    []string
	dmFmlCPUArgs []string
	capabilities *types.Capabilities
	// status is bound per-domain by Task(); it carries the CPU placement
	// (Placement.Assigned) so Start() can pin the domain's threads without any
	// ephemeral hand-off state.
	status *types.DomainStatus
}

func newKvm() Hypervisor {
	ctrdCtx, err := initContainerd()
	if err != nil {
		logrus.Fatalf("couldn't initialize containerd (this should not happen): %v. Exiting.", err)
		return nil // it really never returns on account of above
	}
	// later on we may want to pass device model machine type in DomainConfig directly;
	// for now -- lets just pick a static device model based on the host architecture
	// "-cpu host",
	// -cpu IvyBridge-IBRS,ss=on,vmx=on,movbe=on,hypervisor=on,arat=on,tsc_adjust=on,mpx=on,rdseed=on,smap=on,clflushopt=on,sha-ni=on,umip=on,md-clear=on,arch-capabilities=on,xsaveopt=on,xsavec=on,xgetbv1=on,xsaves=on,pdpe1gb=on,3dnowprefetch=on,avx=off,f16c=off,hv_time,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff
	switch runtime.GOARCH {
	case "arm64":
		return KvmContext{
			ctrdContext:  *ctrdCtx,
			devicemodel:  "virt",
			dmExec:       "/usr/bin/qemu-system-aarch64",
			dmArgs:       []string{"-display", "none", "-S", "-no-user-config", "-nodefaults", "-no-shutdown", "-serial", "chardev:charserial0"},
			dmCPUArgs:    []string{"-cpu", "host"},
			dmFmlCPUArgs: []string{"-cpu", "host"},
		}
	case "amd64":
		return KvmContext{
			ctrdContext:  *ctrdCtx,
			devicemodel:  "pc-q35-11.1",
			dmExec:       "/usr/bin/qemu-system-x86_64",
			dmArgs:       []string{"-display", "none", "-S", "-no-user-config", "-nodefaults", "-no-shutdown", "-serial", "chardev:charserial0", "-machine", "hpet=off"},
			dmCPUArgs:    []string{"-cpu", "host"},
			dmFmlCPUArgs: []string{"-cpu", "host,hv_time,hv_relaxed,hv_vendor_id=eveitis,hypervisor=off,kvm=off,vmx=off"},
		}
	}
	return nil
}

// GetCapabilities returns capabilities of the kvm hypervisor
func (ctx KvmContext) GetCapabilities() (*types.Capabilities, error) {
	if ctx.capabilities != nil {
		return ctx.capabilities, nil
	}
	vtd, err := ctx.checkIOVirtualisation()
	if err != nil {
		return nil, fmt.Errorf("fail in check IOVirtualization: %v", err)
	}
	ctx.capabilities = &types.Capabilities{
		HWAssistedVirtualization: true,
		IOVirtualization:         vtd,
		CPUPinning:               true,
		// arrangeDomainThreads puts each vCPU thread, found through QMP, in a
		// cgroup of its own CPU, and the domain config emits the matching -smp
		// sockets/cores/threads.
		CPUTopologyPinning: true,
		UseVHost:           true,
	}
	return ctx.capabilities, nil
}

// CountMemOverhead returns the memory overhead estimation for a domain: the
// VMM's, plus the allowance of the domain's helpers.
func (ctx KvmContext) CountMemOverhead(domainName string, domainUUID uuid.UUID, domainRAMSize int64, vmmMaxMem int64,
	domainMaxCpus int64, domainVCpus int64, domainIoAdapterList []types.IoAdapter, aa *types.AssignableAdapters,
	globalConfig *types.ConfigItemValueMap) (uint64, error) {
	result, err := vmmOverhead(domainName, domainUUID, domainRAMSize, vmmMaxMem, domainMaxCpus, domainVCpus, domainIoAdapterList, aa, globalConfig)
	if err != nil {
		return 0, err
	}
	return uint64(result) + types.DomainHelpersMemory, nil
}

func (ctx KvmContext) checkIOVirtualisation() (bool, error) {
	f, err := os.Open("/sys/kernel/iommu_groups")
	if err == nil {
		files, err := f.Readdirnames(0)
		if err != nil {
			return false, err
		}
		if len(files) != 0 {
			return true, nil
		}
	}
	return false, err
}

// Name returns the name of the kvm hypervisor
func (ctx KvmContext) Name() string {
	return KVMHypervisorName
}

// Task returns either the kvm context or the containerd context depending on the domain status
func (ctx KvmContext) Task(status *types.DomainStatus) types.Task {
	if status.VirtualizationMode == types.NOHYPER {
		return ctx.ctrdContext
	}
	// Bind the domain's status so Start() can read its CPU placement (value
	// receiver: this sets the field on the returned copy).
	ctx.status = status
	return ctx
}

func getOVMFSettingsFilename(domainName string) (string, error) {
	// Extract the UUID from the domain name. It lets persist the OVMF settings file over domain
	// configuration changes, including domain reactivation (each time the configuration is changed,
	// it updates the domain name, increasing the counter after UUID).
	domainUUID, _, _, err := types.DomainnameToUUID(domainName)
	if err != nil {
		return "", logError("failed to extract UUID from domain name: %v", err)
	}
	return types.OVMFSettingsDir + "/" + domainUUID.String() + "_OVMF_VARS.fd", nil
}

func prepareOVMFSettings(config types.DomainConfig, status types.DomainStatus, globalConfig *types.ConfigItemValueMap) error {
	// Create the OVMF settings directory if it does not exist
	if err := os.MkdirAll(types.OVMFSettingsDir, 0755); err != nil {
		return logError("failed to create OVMF settings directory: %v", err)
	}
	// Create a copy of the ovmf_vars.bin file in <domainName>_ovmf_vars.bin
	ovmfSettingsFile, err := getOVMFSettingsFilename(status.DomainName)
	if err != nil {
		return logError("failed to get OVMF settings file: %v", err)
	}
	// Check if we need custom OVMF settings for the domain (the resolution)
	fmlResolution := types.FmlResolutionUnset
	if config.VirtualizationMode == types.FML {
		// if we are not getting the resolution from the cloud-init, check the
		// global config.
		fmlResolution = status.FmlCustomResolution
		if fmlResolution == types.FmlResolutionUnset {
			if fmlResolution, err = getFmlCustomResolution(&status, globalConfig); err != nil {
				return logError("failed to get custom resolution for domain %s: %v", status.DomainName, err)
			}
		}
	}
	// Find the necessary OVMF settings file
	ovmfSettingsFileSrc := types.OVMFSettingsTemplate
	if fmlResolution != types.FmlResolutionUnset {
		ovmfSettingsFileSrc = types.CustomOVMFSettingsDir + "/OVMF_VARS_" + fmlResolution + ".fd"
	}
	if _, err := os.Stat(ovmfSettingsFile); os.IsNotExist(err) {
		if err := fileutils.CopyFile(ovmfSettingsFileSrc, ovmfSettingsFile); err != nil {
			return logError("failed to copy OVMF_VARS file: %v", err)
		}
	}
	// Set the RW permissions for the OVMF settings file
	if err := os.Chmod(ovmfSettingsFile, 0666); err != nil {
		return logError("failed to set RW permissions for ovmf_vars.bin file: %v", err)
	}
	return nil
}

func cleanupOVMFSettings(domainName string) error {
	ovmfVarsFile, err := getOVMFSettingsFilename(domainName)
	if err != nil {
		return logError("failed to get OVMF settings file: %v", err)
	}
	if err := os.Remove(ovmfVarsFile); err != nil {
		return logError("failed to remove ovmf_vars.bin file: %v", err)
	}
	return nil
}

// currentDisks returns the disks with the paths that their volumes have now.
// The status can have the name that a raw volume had before a snapshot gave
// it a layer or took its last one away, and that name is gone.
func currentDisks(disks []types.DiskStatus) []types.DiskStatus {
	current := make([]types.DiskStatus, len(disks))
	for i, ds := range disks {
		ds.FileLocation = layers.VolumePath(ds.FileLocation)
		current[i] = ds
	}
	return current
}

// Setup sets up kvm
// Note: globalConfig can be nil only in unit tests. In production, it is always
// provided by domainmgr from agentlog.GetGlobalConfig().
func (ctx KvmContext) Setup(status types.DomainStatus, config types.DomainConfig,
	aa *types.AssignableAdapters, globalConfig *types.ConfigItemValueMap, file *os.File) error {

	status.DiskStatusList = currentDisks(status.DiskStatusList)
	diskStatusList := status.DiskStatusList
	domainName := status.DomainName
	domainUUID := status.UUIDandVersion.UUID

	// check if vTPM is enabled
	swtpmCtrlSock := ""
	if status.VirtualTPM {
		domainUUID, _, _, err := types.DomainnameToUUID(domainName)
		if err != nil {
			logError("failed to extract UUID from domain name (vTPM): %v", err)
		} else {
			swtpmCtrlSock = fmt.Sprintf(types.SwtpmCtrlSocketPath, domainUUID)
		}
	}

	// Before we start building the domain config, we need to prepare the OVMF settings.
	// Currently, we only support OVMF settings for FML mode on x86_64 architecture.
	// To support OVMF settings for ARM, we need to add fix OVFM build for ARM to
	// produce separate OVMF_VARS.fd and OVMF_CODE.fd files. Currently, OVMF build
	// for ARM produces a single QEMU_EFI.fd file that contains both OVMF_VARS.fd
	// and OVMF_CODE.fd.
	if config.VirtualizationMode == types.FML && runtime.GOARCH == "amd64" {
		if err := prepareOVMFSettings(config, status, globalConfig); err != nil {
			return logError("failed to setup OVMF settings for domain %s: %v", status.DomainName, err)
		}
	}

	// first lets build the domain config
	if err := ctx.CreateDomConfig(domainName, config, status, diskStatusList,
		aa, globalConfig, swtpmCtrlSock, file); err != nil {
		return logError("failed to build domain config: %v", err)
	}

	dmArgs := ctx.dmArgs
	if config.VirtualizationMode == types.FML {
		dmArgs = append(dmArgs, ctx.dmFmlCPUArgs...)
	} else {
		dmArgs = append(dmArgs, ctx.dmCPUArgs...)
	}

	if config.MetaDataType == types.MetaDataOpenStack {
		// we need to set product_name to support cloud-init
		dmArgs = append(dmArgs, "-smbios", "type=1,product=OpenStack Compute")
	}

	if status.PassthroughWindowsLicenseKey {
		if config.OemWindowsLicenseKeyInfo.Qemu.DomainArguments != nil {
			dmArgs = append(dmArgs, config.OemWindowsLicenseKeyInfo.Qemu.DomainArguments...)
		} else {
			// this should never happen, but just in case.
			return logError("Windows OEM license key is enabled but no domain arguments are provided")
		}
	}

	os.MkdirAll(kvmStateDir+domainName, 0777)

	args := []string{ctx.dmExec}
	args = append(args, dmArgs...)
	args = append(args, "-name", domainName,
		"-uuid", domainUUID.String(),
		"-readconfig", file.Name(),
		"-pidfile", kvmStateDir+domainName+"/pid")

	if globalConfig != nil {
		if events := globalConfig.GlobalValueString(types.QemuTraceEvents); events != "" {
			if traceArgs, err := setupQemuTrace(domainName, events); err != nil {
				logrus.Warnf("qemu tracing requested for %s but setup failed: %v", domainName, err)
			} else {
				args = append(args, traceArgs...)
			}
		}
		if globalConfig.GlobalValueBool(types.QemuGdb) {
			args = append(args, "-gdb", "unix:"+gdbSocketPath(domainName)+",server=on,wait=off")
		}
	}

	spec, err := ctx.setupSpec(&status, &config, status.OCIConfigDir)

	if err != nil {
		return logError("failed to load OCI spec for domain %s: %v", status.DomainName, err)
	}
	if err = spec.AddLoader(qemuServicePath); err != nil {
		return logError("failed to add kvm hypervisor loader to domain %s: %v", status.DomainName, err)
	}
	overhead, err := vmmOverhead(domainName, domainUUID, int64(config.Memory), int64(config.VMMMaxMem), int64(config.MaxCpus), int64(config.VCpus), config.IoAdapterList, aa, globalConfig)
	if err != nil {
		return logError("vmmOverhead() failed for domain %s: %v",
			status.DomainName, err)
	}
	logrus.Debugf("Qemu overhead for domain %s is %d bytes", status.DomainName, overhead)
	spec.AdjustMemLimit(config, overhead)
	spec.Get().Process.Args = args
	logrus.Infof("Hypervisor args: %v", args)

	// Enable a bounded kernel core dump of the qemu process on a fatal signal
	// (SIGBUS/SIGSEGV/SIGABRT — the "mode B" class).  The host
	// core_pattern (installed by domainmgr) points at the encrypted vault; a
	// non-pipe core_pattern only dumps a process whose RLIMIT_CORE is non-zero,
	// so raising it here targets qemu alone.  The cap bounds the raw file that
	// the kernel writes with no quota of its own; pillar compresses and rotates
	// it afterwards.  Guest RAM is excluded from this core unless
	// debug.qemu.process.core.guest.ram is set (the dump-guest-core machine
	// prop), which keeps the typical process core small.  Note the cap is fixed
	// even when that debug knob is on: for a VM with more than ~1 GiB RAM the
	// process core is truncated at the rlimit, so use the (full, streamed) guest
	// core for guest RAM; the guest-RAM process core is a best-effort debug aid.
	if globalConfig != nil && globalConfig.GlobalValueBool(types.QemuProcessCore) {
		p := spec.Get().Process
		p.Rlimits = append(p.Rlimits, specs.POSIXRlimit{
			Type: "RLIMIT_CORE",
			Hard: qemuProcessCoreRlimitBytes,
			Soft: qemuProcessCoreRlimitBytes,
		})
	}

	spec.GrantFullAccessToDevices()

	if err := spec.CreateContainer(true); err != nil {
		return logError("Failed to create container for task %s from %v: %v", status.DomainName, config, err)
	}

	return nil
}

// gdbSocketPath is the per-domain gdbstub UNIX socket (debug.qemu.gdb, and the
// pause-on-crash hold). Under kvmStateDir so it is cleaned with the domain.
func gdbSocketPath(domainName string) string {
	return kvmStateDir + domainName + "/gdb"
}

// qemuTracePresets maps @<name> shorthand tokens to canonical qemu trace-event
// globs, so operators can request a curated set without memorizing event names.
// A debug.qemu.trace.events value may mix @presets and bare event names.
var qemuTracePresets = map[string][]string{
	// VFIO + intel-iommu DMA-mapping flux: IOTLB invalidations, the
	// unmap-all-then-rebuild replay path (the unmap/rebuild race), per-DMA-region add/del.
	"iommu": {
		"vtd_inv_desc",
		"vtd_iommu_replay",
		"vtd_iotlb_*",
		"vtd_iommu_translate",
		"vfio_iommu_map",
		"vfio_iommu_unmap",
	},
	// PCI BAR-mapping flux + PM transitions: the vfio-pci <-> KVM EPT race
	// behind KVM_RUN -EFAULT on the first MMIO after a PM gap, plus the
	// vfio-mmap-fault angle (the qemu-SIGBUS angle).
	"barmap": {
		"vfio_listener_region_*",
		"vfio_pci_write_config",
		"vfio_pci_read_config",
		"vfio_pci_cmd_*",
		"vfio_region_*",
		"vfio_quirk_*",
		"memory_region_*",
		"pci_update_mappings_*",
	},
	// Device lifecycle distinct from DMA/BAR: interrupts (INTx/MSI/MSI-X),
	// reset (FLR/PM/hot-reset), and display/EDID — for device-init / reset /
	// IRQ / scanout problems (Code 43, missing IRQs, scanout corruption).
	"vfio": {
		"vfio_intx_*",
		"vfio_msi_*",
		"vfio_msix_*",
		"vfio_pci_reset*",
		"vfio_device_reset_handler",
		"vfio_display_*",
	},
}

// setupQemuTrace materializes the debug.qemu.trace.events list (a CSV of event
// names/globs and/or @<preset> tokens) into a newline-separated events file and
// returns the qemu argv fragment enabling simpletrace to a per-VM binary log in
// the vault. Timestamped so a crash dump pairs with its trace by proximity.
func setupQemuTrace(domainName, traceEvents string) ([]string, error) {
	if err := os.MkdirAll(qemuTraceDir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", qemuTraceDir, err)
	}
	eventsFile := kvmStateDir + domainName + "/qemu-trace-events"
	var events []string
	for _, tok := range strings.Split(traceEvents, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "@") {
			preset, ok := qemuTracePresets[tok[1:]]
			if !ok {
				return nil, fmt.Errorf("unknown trace preset %q (known: %s)",
					tok, strings.Join(qemuTracePresetNames(), ", "))
			}
			events = append(events, preset...)
		} else {
			events = append(events, tok)
		}
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("no trace events after expansion")
	}
	if err := os.WriteFile(eventsFile, []byte(strings.Join(events, "\n")+"\n"), 0644); err != nil {
		return nil, fmt.Errorf("write %s: %w", eventsFile, err)
	}
	traceFile := fmt.Sprintf("%s%s.%s.trace", qemuTraceDir, domainName, time.Now().UTC().Format("20060102-150405"))
	return []string{"-trace", "events=" + eventsFile + ",file=" + traceFile}, nil
}

func qemuTracePresetNames() []string {
	names := make([]string, 0, len(qemuTracePresets))
	for k := range qemuTracePresets {
		names = append(names, "@"+k)
	}
	sort.Strings(names)
	return names
}

// Coalesce per-app `EnableVncShimVM` flag and global `debug.enable.vnc.shim.vm`
// debug flag, making sure we don't activate VNC for shim VM if VNC for
// this application is disabled.
// Note: globalConfig can be nil only in unit tests.
func isVncShimVMEnabled(
	globalConfig *types.ConfigItemValueMap, config types.DomainConfig) bool {
	globalShimVnc := false
	if globalConfig != nil {
		item, ok := globalConfig.GlobalSettings[types.VncShimVMAccess]
		globalShimVnc = ok && item.BoolValue
	}
	return config.EnableVnc && (config.EnableVncShimVM || globalShimVnc)
}

func getFmlCustomResolution(status *types.DomainStatus, globalConfig *types.ConfigItemValueMap) (string, error) {
	fmlResolutions := status.FmlCustomResolution
	// if not set in the domain status, try to get it from the global config.
	// Note: globalConfig can be nil only in unit tests.
	if fmlResolutions == types.FmlResolutionUnset {
		if globalConfig != nil {
			item, ok := globalConfig.GlobalSettings[types.FmlCustomResolution]
			if ok {
				fmlResolutions = item.StringValue()
			}
		}
	}

	// validate the resolution
	switch fmlResolutions {
	case types.FmlResolution800x600,
		types.FmlResolution1024x768,
		types.FmlResolution1280x800,
		types.FmlResolution1920x1080,
		types.FmlResolutionUnset:
		return fmlResolutions, nil
	}

	return "", fmt.Errorf("invalid fml resolution %s", fmlResolutions)
}

type virtualNetwork struct {
	types.VifConfig
	networkID   int
	pciDeviceID int
}

type pciAddressAllocator struct {
	pciAssignments           []pciDevice
	virtualNetworks          []virtualNetwork
	multifunctionDevices     multifunctionDevs
	firstFreePCIID           int
	enforceNetInterfaceOrder bool
}

// allocate sets pciDeviceID and pciBridgeID for every pciDevice and virtualNetwork
// based on user-configured ordering requirements.
func (a *pciAddressAllocator) allocate() error {
	if !a.enforceNetInterfaceOrder {
		// Fallback to legacy ordering of PCI devices.
		return a.allocateLegacy()
	}

	// Determine PCI addresses for virtual network interfaces, which are connected
	// to the root bus using root ports.
	for i := range a.virtualNetworks {
		pciDeviceID := a.firstFreePCIID
		// Increment pciDeviceID by 1 for every (virtual or assigned) PCI device
		// which should have lower PCI address.
		// For a multifunction PCI device, we increment by 1 for the entire group of
		// functions, as they share a single address on the root bus through their bridge.
		for j := range a.virtualNetworks {
			if i == j {
				continue
			}
			if a.virtualNetworks[j].VifOrder < a.virtualNetworks[i].VifOrder {
				pciDeviceID++
			}
		}
		for pciAddr, md := range a.multifunctionDevices {
			isBefore, isAfter := md.compareOrderWithVirtNet(a.virtualNetworks[i])
			invalidOrder := isBefore && isAfter
			if invalidOrder {
				return logError("Invalid VIF %s configuration: user-defined network "+
					"interface order disrupts the function sequence of the multifunction "+
					"PCI device %s. Interleaving PCI device functions with other devices "+
					"is not allowed.", a.virtualNetworks[i].Vif, pciAddr)
			}
			if isBefore {
				pciDeviceID++
			}
		}
		a.virtualNetworks[i].pciDeviceID = pciDeviceID
	}

	// Determine PCI addresses for direct PCI assignments.
	for i := range a.pciAssignments {
		pciLongWoFunc, err := a.pciAssignments[i].pciLongWOFunction()
		if err != nil {
			logrus.Warnf("retrieving pci address without function failed: %v", err)
			continue
		}
		md := a.multifunctionDevices[pciLongWoFunc]
		if md == nil {
			// Even when device is not multifunction, it still should have entry
			// in the multifunctionDevices map.
			logrus.Warnf("missing multifunctionDevices entry for pci address: %s",
				pciLongWoFunc)
			continue
		}
		// Increment pciDeviceOrBridgeID by 1 for every (virtual or assigned) PCI device
		// which should have lower PCI address.
		// For a multifunction PCI device, we increment by 1 for the entire group of
		// functions, as they share a single address on the root bus through their bridge.
		pciDeviceOrBridgeID := a.firstFreePCIID
		for _, virtNet := range a.virtualNetworks {
			// Order validity already checked when addresses for virtual networks
			// were determined.
			if isBefore, _ := md.compareOrderWithVirtNet(virtNet); !isBefore {
				// Also increased when order is undefined, i.e. this PCI device
				// does not have network function. Non-networking PCI devices
				// are placed after virtual network interfaces.
				pciDeviceOrBridgeID++
			}
		}
		thisHasNetFunc := md.hasNetworkFunction()
		for pciAddr2, md2 := range a.multifunctionDevices {
			if pciLongWoFunc == pciAddr2 {
				continue
			}
			theOtherHasNetFunc := md2.hasNetworkFunction()
			if !thisHasNetFunc {
				if theOtherHasNetFunc {
					// Network functions take priority in the order.
					pciDeviceOrBridgeID++
				} else {
					// Between non-networking devices, order by PCI addresses
					// lexicographically.
					if pciLongWoFunc > pciAddr2 {
						pciDeviceOrBridgeID++
					}
				}
				continue
			}
			if !theOtherHasNetFunc {
				// The other non-network device is ordered after this network device.
				continue
			}
			// Both devices have at least one network function.
			theOtherIsBefore, theOtherIsAfter := md2.compareOrder(*md)
			invalidOrder := theOtherIsBefore && theOtherIsAfter
			if invalidOrder {
				return logError("User-defined network interface order disrupts "+
					"the function sequence of the multifunction PCI devices %s and %s. "+
					"Interleaving PCI device functions with other devices/functions "+
					"is not allowed.", pciLongWoFunc, pciAddr2)
			}
			if theOtherIsBefore {
				pciDeviceOrBridgeID++
			}
		}
		if len(md.devs) > 1 {
			// pciDeviceOrBridgeID is for the bridge wrt. the root bus.
			a.pciAssignments[i].pciBridgeID = pciDeviceOrBridgeID
			// Determine device address on the secondary bus provided by the bridge.
			// Skip PCI address 0 which is unsupported for standard hotplug controller.
			pciDeviceID := 1
			devIndex := md.index(a.pciAssignments[i])
			thisIsNetDev := a.pciAssignments[i].ioBundle.Type.IsNet()
			for dev2Index, dev2 := range md.devs {
				theOtherIsNetDev := dev2.ioBundle.Type.IsNet()
				if !thisIsNetDev {
					if theOtherIsNetDev {
						// Network functions take priority in the order.
						pciDeviceID++
					} else {
						// Between non-networking functions, preserve the order received
						// from zedagent.
						if devIndex > dev2Index {
							pciDeviceID++
						}
					}
					continue
				}
				if !theOtherIsNetDev {
					// The other non-network device is ordered after this network device.
					continue
				}
				// Both devices are of the networking type.
				if dev2.netIntfOrder < a.pciAssignments[i].netIntfOrder {
					pciDeviceID++
				}
			}
			a.pciAssignments[i].pciDeviceID = pciDeviceID
		} else {
			// Not multifunction PCI device.
			a.pciAssignments[i].pciBridgeID = 0
			a.pciAssignments[i].pciDeviceID = pciDeviceOrBridgeID
		}
	}
	return nil
}

func (a *pciAddressAllocator) allocateLegacy() error {
	// Virtual network interfaces precede PCI-passthrough devices in the PCI topology.
	// Among virtual interfaces, the order received from zedagent is preserved.
	pciDeviceID := a.firstFreePCIID
	for i := range a.virtualNetworks {
		a.virtualNetworks[i].pciDeviceID = pciDeviceID
		pciDeviceID++
	}

	// Preserve order of PCI assignments as received from zedagent, but group
	// functions of the same multifunction PCI device under the same bridge.
	pciBridgeIDs := make(map[string]int) // key = PCI address without function suffix
	for i := range a.pciAssignments {
		pciLongWoFunc, err := a.pciAssignments[i].pciLongWOFunction()
		if err != nil {
			logrus.Warnf("retrieving pci address without function failed: %v", err)
			continue
		}
		md := a.multifunctionDevices[pciLongWoFunc]
		if md == nil {
			// Even when device is not multifunction, it still should have entry
			// in the a.multifunctionDevices map.
			logrus.Warnf("missing multifunctionDevices entry for pci address: %s",
				pciLongWoFunc)
			continue
		}
		if len(md.devs) > 1 {
			// Multi-function PCI device.
			pciBridgeID, bridgeIDAllocated := pciBridgeIDs[pciLongWoFunc]
			if !bridgeIDAllocated {
				pciBridgeID = pciDeviceID
				pciBridgeIDs[pciLongWoFunc] = pciBridgeID
				pciDeviceID++
			}
			a.pciAssignments[i].pciBridgeID = pciBridgeID
			// Skip PCI address 0 which is unsupported for standard hotplug controller.
			a.pciAssignments[i].pciDeviceID = md.index(a.pciAssignments[i]) + 1
		} else {
			// Not multifunction PCI device.
			a.pciAssignments[i].pciBridgeID = 0
			a.pciAssignments[i].pciDeviceID = pciDeviceID
			pciDeviceID++
		}
	}
	return nil
}

type pciDevicesWithBridge struct {
	bridgeBus string
	devs      []*pciDevice
}

func (pd pciDevicesWithBridge) index(p pciDevice) int {
	for i, dev := range pd.devs {
		if p.sameDevice(*dev) {
			return i
		}
	}
	return -1
}

// compareOrder determines if this (possibly multifunction) device should be ordered
// (in the PCI hierarchy) before the other given device.
// Please note that if both booleans are true, then the user-defined order is invalid
// and would break the (multifunction) device if applied.
// If both return values are false, the order is undefined. This occurs when one or both
// devices lack a network function (user only specifies order for network interfaces).
func (pd pciDevicesWithBridge) compareOrder(
	pd2 pciDevicesWithBridge) (isBefore, isAfter bool) {
	for _, dev := range pd.devs {
		if !dev.ioBundle.Type.IsNet() {
			continue
		}
		for _, dev2 := range pd2.devs {
			if !dev2.ioBundle.Type.IsNet() {
				continue
			}
			if dev.netIntfOrder < dev2.netIntfOrder {
				isBefore = true
			}
			if dev.netIntfOrder > dev2.netIntfOrder {
				isAfter = true
			}
		}
	}
	return isBefore, isAfter
}

// compareOrderWithVirtNet determines if this (possibly multifunction) device should be
// ordered (in the PCI hierarchy) before or after the given virtual network device.
// Please note that if both booleans are true, then the user-defined order is invalid
// and would break the (multifunction) device if applied.
// If both return values are false, the order is undefined. This occurs when this device
// lacks a network function (user only specifies order for network interfaces).
func (pd pciDevicesWithBridge) compareOrderWithVirtNet(
	virtNet virtualNetwork) (isBefore, isAfter bool) {
	for _, dev := range pd.devs {
		if !dev.ioBundle.Type.IsNet() {
			continue
		}
		if dev.netIntfOrder < virtNet.VifOrder {
			isBefore = true
		}
		if dev.netIntfOrder > virtNet.VifOrder {
			isAfter = true
		}
	}
	return isBefore, isAfter
}

// Return true if device has at least one network function.
func (pd pciDevicesWithBridge) hasNetworkFunction() bool {
	for _, dev := range pd.devs {
		if dev.ioBundle.Type.IsNet() {
			return true
		}
	}
	return false
}

type multifunctionDevs map[string]*pciDevicesWithBridge // key: pci long without function number

func (md multifunctionDevs) isMultiFunction(p pciDevice) bool {
	pciLongWOFunc, err := p.pciLongWOFunction()
	if err != nil {
		return false
	}
	devs, found := md[pciLongWOFunc]
	return found && len(devs.devs) > 1
}

func multifunctionDevGroup(pcis []pciDevice) multifunctionDevs {
	mds := make(multifunctionDevs)

	for i, pa := range pcis {
		pciWithoutFunction, err := pa.pciLongWOFunction()
		if err != nil {
			logrus.Warnf("retrieving pci address without function failed: %v", err)
			continue
		}

		_, found := mds[pciWithoutFunction]
		if !found {
			mds[pciWithoutFunction] = &pciDevicesWithBridge{
				bridgeBus: "",
				devs:      []*pciDevice{},
			}
		}
		mds[pciWithoutFunction].devs = append(mds[pciWithoutFunction].devs, &pcis[i])
	}

	return mds
}

type pciAssignmentsTemplateFiller struct {
	multifunctionDevices multifunctionDevs
	file                 io.Writer
	domainUUID           string
	gopRomFilename       string // value of igpu.gop config (basename) — empty = use bundled OSS ROM
	igpuNoMmap           bool   // debug.qemu.igpu.no.mmap: add x-no-mmap=on to the iGPU vfio-pci device
}

func (f *pciAssignmentsTemplateFiller) pciEBridge(pciID int, pciWOFunction string) error {
	pcieBridgeContext := tQemuPCIeBridgeContext{PCIId: pciID}
	if err := tQemuPCIeBridge.Execute(f.file, pcieBridgeContext); err != nil {
		return fmt.Errorf("can't write PCIe bridge Passthrough to config file (%w)", err)
	}
	f.multifunctionDevices[pciWOFunction].bridgeBus = fmt.Sprintf("pcie-bridge.%d", pciID)
	return nil
}

func (f *pciAssignmentsTemplateFiller) do(pciAssignments []pciDevice) error {
	if len(pciAssignments) == 0 {
		return nil
	}

	pciEBridgeForMultiFuncDevCreated := make(map[string]struct{}) // key: pci long without function number
	for _, pa := range pciAssignments {
		pciPTContext := tQemuPCIPassthruContext{
			PciShortAddr: types.PCILongToShort(pa.ioBundle.PciLong),
			Xvga:         pa.isVGA(),
			Xopregion:    false,
		}

		isIntelIGPU := false
		if vendor, err := pa.vid(); err == nil && vendor == "0x8086" && pciPTContext.Xvga {
			// Intel iGPU passthrough: enable OpRegion / VBT passthrough
			// (writes etc/igd-opregion to fw_cfg) and load an option-ROM
			// containing IgdAssignmentDxe (and optionally a proprietary
			// IntelGopDriver from a vendor ROM under /persist/vault/gop).
			// See qemu/docs/igd-assign.txt.
			pciPTContext.Xopregion = true
			isIntelIGPU = true
			path, missing := gopRomPath(f.gopRomFilename)
			pciPTContext.Romfile = path
			switch {
			case missing:
				logrus.Warnf("iGPU passthrough: configured GOP ROM %q "+
					"missing under %s for domain %s — falling back to "+
					"bundled OSS ROM", f.gopRomFilename, gopRomDir, f.domainUUID)
			case path == igdRomPath:
				logrus.Infof("iGPU passthrough: domain %s using bundled "+
					"VfioIgdPkg ROM (OS display works; no pre-OS UEFI "+
					"framebuffer)", f.domainUUID)
			default:
				logrus.Infof("iGPU passthrough: domain %s using "+
					"proprietary GOP ROM %s", f.domainUUID, path)
			}
		}

		if isIntelIGPU {
			// Intel iGPU must appear at guest BDF 00:02.0 for VBIOS / GOP
			// ROM init.  Place directly on pcie.0 — no pcie-root-port
			// wrapper.  The USB root port was relocated from 0x2 to 0x1b
			// in qemuGlobalConfTemplate above.
			pciPTContext.Bus = "pcie.0"
			pciPTContext.Addr = "0x2"
			// Debug knob: force all iGPU BAR access to trap (no mmap) so the
			// guest's MMIO writes become visible in the qemu trace.
			pciPTContext.NoMmap = f.igpuNoMmap
			if f.igpuNoMmap {
				logrus.Warnf("iGPU passthrough: domain %s x-no-mmap=on "+
					"(debug.qemu.igpu.no.mmap) — traps all iGPU BAR access, "+
					"large performance cost", f.domainUUID)
			}
			logrus.Infof("iGPU passthrough: domain %s placing %s at guest BDF 00:02.0",
				f.domainUUID, pa.ioBundle.PciLong)
			if err := tQemuPCIPassthru.Execute(f.file, pciPTContext); err != nil {
				return logError("can't write iGPU passthrough to config file (%v)", err)
			}
			continue
		}

		pciLongWoFunc, err := pa.pciLongWOFunction()
		if err != nil {
			logrus.Warnf("retrieving pci address without function failed: %v", err)
			continue
		}
		_, pciEBridgeCreated := pciEBridgeForMultiFuncDevCreated[pciLongWoFunc]
		pciEBridgeForMultiFuncDevCreated[pciLongWoFunc] = struct{}{}
		isMultifunctionDev := f.multifunctionDevices.isMultiFunction(pa)

		// Connect device using PCI Express Root Port either directly or via bridge if it
		// has multiple functions.
		if !isMultifunctionDev || !pciEBridgeCreated {
			var pcieRPContext tQemuPCIeRootPortContext
			if isMultifunctionDev {
				pcieRPContext.PCIId = pa.pciBridgeID
			} else {
				pcieRPContext.PCIId = pa.pciDeviceID
			}
			if err := tQemuPCIeRootPort.Execute(f.file, pcieRPContext); err != nil {
				return logError("can't write PCIe Root Port to config file (%v)", err)
			}
		}
		if isMultifunctionDev {
			if !pciEBridgeCreated {
				err := f.pciEBridge(pa.pciBridgeID, pciLongWoFunc)
				if err != nil {
					logrus.Warnf("could not write template: %v, skipping", err)
				}
			}
			pciPTContext.Bus = f.multifunctionDevices[pciLongWoFunc].bridgeBus
			pciPTContext.Addr = fmt.Sprintf("0x%x", pa.pciDeviceID)
		} else {
			pciPTContext.Bus = fmt.Sprintf("pci.%d", pa.pciDeviceID)
			pciPTContext.Addr = "0x0"
		}
		if err := tQemuPCIPassthru.Execute(f.file, pciPTContext); err != nil {
			return logError("can't write PCI Passthrough to config file (%v)", err)
		}
	}

	return nil
}

type virtNetworkTemplateFiller struct {
	file io.Writer
}

func (f *virtNetworkTemplateFiller) do(virtualNetworks []virtualNetwork,
	virtMode types.VmMode) error {
	for _, virtNet := range virtualNetworks {
		netContext := tQemuNetContext{
			PCIId:  virtNet.pciDeviceID,
			NetID:  virtNet.networkID,
			Mac:    virtNet.Mac.String(),
			Bridge: virtNet.Bridge,
			Vif:    virtNet.Vif,
			MTU:    virtNet.MTU,
		}
		if virtMode == types.LEGACY {
			netContext.Driver = "e1000"
		} else {
			netContext.Driver = "virtio-net-pci"
		}
		if err := tQemuNet.Execute(f.file, netContext); err != nil {
			return logError("failed to write network template to config file: %v", err)
		}
	}
	return nil
}

// gopRomPath resolves the iGPU option-ROM path:
//
//   - filename empty                          → bundled OSS ROM, no warning
//   - filename non-empty, file exists         → /persist/vault/gop/<filename>
//   - filename non-empty, file does NOT exist → bundled OSS ROM,
//     missing=true so the caller can warn the operator
//
// The second return value distinguishes "operator did not configure a
// proprietary ROM" (missing=false) from "operator configured a ROM
// that is not on disk" (missing=true) — the latter is almost certainly
// a config typo or a vault that has not unlocked yet.
func gopRomPath(filename string) (path string, configuredButMissing bool) {
	if filename == "" {
		return igdRomPath, false
	}
	candidate := filepath.Join(gopRomDir, filename)
	if _, err := os.Stat(candidate); err != nil {
		return igdRomPath, true
	}
	return candidate, false
}

// igpuIDOverride is the on-disk JSON schema for /persist/vault/gop/id.json.
//
// LpcDeviceID — emitted as `-global ICH9-LPC.x-device-id=<value>` on the
// QEMU command line, which spoofs the q35 LPC bridge's PCI device ID.
// Needed because the proprietary IntelGopDriver in OEM ROMs reads the
// LPC bridge device ID at PCI 00:1f.0 to decide whether the platform is
// on its whitelist.  QEMU's default ICH9-LPC ID 0x2918 is not on any
// real-platform whitelist, so without this override IntelGopDriver
// silently refuses to bind and there is no UEFI framebuffer.
//
// Accepts hex (with or without 0x prefix) or decimal numbers parseable
// by strconv.ParseUint(base=0).  Example file:
//
//	{"lpc_device_id": "0xa082"}
//
// WARNING — applying this on the OSS-GOP path actively breaks the
// Windows display driver on at least RPL-P (different PCH ID changes
// its quirk-table path → tile-mode mismatch on scanout).  The loader
// is therefore gated to fire only when a proprietary GOP ROM is in use.
type igpuIDOverride struct {
	LpcDeviceID string `json:"lpc_device_id"`
}

// loadIgpuIDs reads /persist/vault/gop/id.json and returns the configured
// LPC device ID spoof string (suitable for emission as a QEMU value), or
// "" if the file is missing, unreadable, malformed, or empty.  Errors
// are logged and ignored — id.json is an operator-supplied diagnostic
// override, not a critical config.
func loadIgpuIDs() (lpcDeviceID string) {
	path := filepath.Join(gopRomDir, "id.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			logrus.Warnf("loadIgpuIDs: %s: %v", path, err)
		}
		return ""
	}
	var ids igpuIDOverride
	if err := json.Unmarshal(data, &ids); err != nil {
		logrus.Warnf("loadIgpuIDs: %s: malformed JSON: %v", path, err)
		return ""
	}
	parse := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		v, err := strconv.ParseUint(s, 0, 16)
		if err != nil {
			logrus.Warnf("loadIgpuIDs: %s: bad value %q: %v", path, s, err)
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
	return parse(ids.LpcDeviceID)
}

// detectIntelIGPU returns true if any adapter in the passthrough list is
// an Intel VGA-class device (vendor 0x8086, class 0x03xx).  Drives the
// "this domain wants iGPU passthrough" branch in the QEMU config — guest
// BDF pinning, OpRegion / fw_cfg setup, USB root port relocation.
func detectIntelIGPU(adapters []types.IoAdapter, aa *types.AssignableAdapters) bool {
	if aa == nil {
		return false
	}
	for _, adapter := range adapters {
		for _, ib := range aa.LookupIoBundleAny(adapter.Name) {
			if ib == nil || ib.PciLong == "" || ib.UsbAddr != "" {
				continue
			}
			dev := pciDevice{ioBundle: *ib}
			if !dev.isVGA() {
				continue
			}
			if vendor, err := dev.vid(); err == nil && vendor == "0x8086" {
				return true
			}
		}
	}
	return false
}

// wantsBlockIOThread reports whether this domain gets a virtio-blk iothread of
// its own instead of running the block datapath on the QEMU main loop. Only a
// domain whose non-vCPU threads run off its vCPUs' cores
// (io_placement=housekeeping) does: there the iothread keeps block IO from
// queueing behind the main loop's other work. Every other domain keeps the
// main-loop layout.
func wantsBlockIOThread(status types.DomainStatus) bool {
	return len(status.Placement.Assigned.IOCPUs) > 0
}

// CreateDomConfig creates a domain config (a qemu config file,
// typically named something like dom%d.cfg)
func (ctx KvmContext) CreateDomConfig(domainName string,
	config types.DomainConfig, status types.DomainStatus,
	diskStatusList []types.DiskStatus, aa *types.AssignableAdapters,
	globalConfig *types.ConfigItemValueMap, swtpmCtrlSock string, file *os.File) error {

	virtualizationMode := ""
	bootLoaderSettingsFile, err := getOVMFSettingsFilename(domainName)
	if err != nil {
		return logError("failed to get OVMF settings file: %v", err)
	}
	if config.VirtualizationMode == types.FML {
		virtualizationMode = "FML"
	}

	// Read boot order from VM config.
	// Boot order precedence is resolved in parseconfig.go:
	//   1. LPS (Local Profile Server) - per-app override
	//   2. Controller API (VmConfig.BootOrder) - per-app setting
	//   3. Device configuration property (app.boot.order) - device-wide default
	//   4. Default (BOOT_ORDER_UNSPECIFIED) - no boot order modification
	// By the time we get here, config.BootOrder has the final resolved value.
	bootOrder := bootOrderToFwCfgString(config.BootOrder)
	hasIntelIGPU := detectIntelIGPU(config.IoAdapterList, aa)

	var efiDebug, dumpGuestCore, igpuNoMmap bool
	var gopRomFilename string
	if globalConfig != nil {
		efiDebug = globalConfig.GlobalValueBool(types.EnableEFIDebug)
		dumpGuestCore = globalConfig.GlobalValueBool(types.QemuProcessCoreGuestRAM)
		gopRomFilename = globalConfig.GlobalValueString(types.IGPUGOPFile)
		igpuNoMmap = globalConfig.GlobalValueBool(types.QemuIgpuNoMmap)
	}

	// id.json (LPC device ID spoof) only applies on the proprietary GOP
	// path — i.e. igpu.gop names a file that exists.  On the OSS path
	// (no proprietary IntelGopDriver in the option-ROM) there is no PCH
	// whitelist to fool, and applying the spoof has been observed to
	// break the Windows display driver on RPL-P.
	var igpuLpcID string
	if hasIntelIGPU && gopRomFilename != "" {
		if _, missing := gopRomPath(gopRomFilename); !missing {
			igpuLpcID = loadIgpuIDs()
			if igpuLpcID != "" {
				logrus.Warnf("iGPU passthrough: applying LPC device ID "+
					"spoof %s for domain %s (proprietary GOP path; risks "+
					"ACPI / power-management mismatches in the guest)",
					igpuLpcID, domainName)
			}
		}
	}

	qemuConfContext := tQemuGlobalConfContext{
		Machine:                ctx.devicemodel,
		VirtualizationMode:     virtualizationMode,
		BootLoaderSettingsFile: bootLoaderSettingsFile,
		BootOrder:              bootOrder,
		EFIDebug:               efiDebug,
		DumpGuestCore:          dumpGuestCore,
		HasIntelIGPU:           hasIntelIGPU,
		IgpuLpcDeviceID:        igpuLpcID,
		DomainConfig:           config,
		DomainStatus:           status,
	}
	qemuConfContext.DomainConfig.Memory = (config.Memory + 1023) / 1024
	qemuConfContext.DomainConfig.EnableVncShimVM =
		isVncShimVMEnabled(globalConfig, config)
	qemuConfContext.DomainConfig.DisplayName = domainName

	// signal Qemu to inject MS Licenses via custom ACPI tables
	qemuConfContext.DomainConfig.EnableOemWinLicenseKey = config.EnableOemWinLicenseKey

	// render global device model settings
	if err := tQemuGlobalConf.Execute(file, qemuConfContext); err != nil {
		return logError("can't write to config file %s (%v)", file.Name(), err)
	}

	// render swtpm settings
	if swtpmCtrlSock != "" {
		swtpmContext := tQemuSwtpmContext{
			Machine:    ctx.devicemodel,
			CtrlSocket: swtpmCtrlSock,
		}
		if err := tQemuSwtmp.Execute(file, swtpmContext); err != nil {
			return logError("can't write to config file %s (%v)", file.Name(), err)
		}
	}

	// render disk device model settings
	diskContext := tQemuDiskContext{
		Machine:     ctx.devicemodel,
		PCIId:       4,
		AioType:     "io_uring",
		NumQueues:   config.VCpus,
		UseIOThread: wantsBlockIOThread(status),
	}
	for _, ds := range diskStatusList {
		if ds.Devtype == "" {
			continue
		}
		if ds.Devtype == "AppCustom" {
			// This is application custom data. It is forwarded to the VM
			// differently - as a download url in zedrouter
			continue
		}
		// QEMU opens an image again by this name, so it has to be one that
		// stays when a snapshot moves the volume path to another file.
		ds.FileLocation, ds.Format = layers.Disk(ds.FileLocation, ds.Format)
		diskContext.DiskStatus = ds
		if err := tQemuDisk.Execute(file, diskContext); err != nil {
			return logError("can't write to config file %s (%v)", file.Name(), err)
		}
		if diskContext.Devtype == "cdrom" {
			diskContext.SATAId = diskContext.SATAId + 1
		} else {
			diskContext.PCIId = diskContext.PCIId + 1
		}
		diskContext.DiskID = diskContext.DiskID + 1
	}

	var pciAssignments []pciDevice
	var serialAssignments []string
	canBusAssignments := make(map[string]string)
	for _, adapter := range config.IoAdapterList {
		logrus.Debugf("processing adapter %d %s\n", adapter.Type, adapter.Name)
		list := aa.LookupIoBundleAny(adapter.Name)
		// We reserved it in handleCreate so nobody could have stolen it
		if len(list) == 0 {
			logrus.Fatalf("IoBundle disappeared %d %s for %s\n",
				adapter.Type, adapter.Name, domainName)
		}
		for _, ib := range list {
			if ib == nil {
				continue
			}
			// domainmgr's adapter bookkeeping can disagree with the domain
			// being started; warn rather than take the node down over it.
			if ib.UsedByUUID != config.UUIDandVersion.UUID {
				logrus.Warnf("IoBundle not ours %s: %d %s for %s\n",
					ib.UsedByUUID, adapter.Type, adapter.Name,
					domainName)
				continue
			}
			if ib.PciLong != "" && ib.UsbAddr == "" {
				logrus.Infof("Adding PCI device <%v>\n", ib.PciLong)
				tap := pciDevice{ioBundle: *ib}

				if ib.Type.IsNet() {
					tap.netIntfOrder = adapter.IntfOrder
				}
				pciAssignments = addNoDuplicatePCI(pciAssignments, tap)
			}
			if ib.Serial != "" {
				logrus.Infof("Adding serial <%s>\n", ib.Serial)
				serialAssignments = addNoDuplicate(serialAssignments, ib.Serial)
			}
			if ib.Type == types.IoLCAN && ib.Ifname != "" {
				var canIfName string
				if ib.Logicallabel == "" {
					canIfName = ib.Phylabel
				} else {
					canIfName = ib.Logicallabel
				}
				if canIfName != "" {
					logrus.Infof("Adding CAN interface <%s>", canIfName)
					if canBusAssignments[canIfName] == "" {
						canBusAssignments[canIfName] = ib.Ifname
					}
				}
			}
		}
	}

	// Group functions of the same multifunction PCI device together.
	multifunctionDevices := multifunctionDevGroup(pciAssignments)

	// Prepare a list of virtual interfaces connecting the application with network
	// instances.
	var virtualNetworks []virtualNetwork
	var networkID int
	for _, vif := range config.VifList {
		virtualNetworks = append(virtualNetworks, virtualNetwork{
			VifConfig: vif,
			networkID: networkID,
		})
		networkID++
	}

	// Determine PCI addresses for all virtual networks and direct PCI assignments.
	addrAllocator := pciAddressAllocator{
		pciAssignments:           pciAssignments,
		virtualNetworks:          virtualNetworks,
		multifunctionDevices:     multifunctionDevices,
		firstFreePCIID:           diskContext.PCIId,
		enforceNetInterfaceOrder: config.EnforceNetworkInterfaceOrder,
	}
	// Set pciDeviceID and pciBridgeID for every item in pciAssignments and virtualNetworks.
	if err = addrAllocator.allocate(); err != nil {
		logrus.Error(err.Error())
		return err
	}

	// Render virtual network interfaces.
	virtNetworksFiller := virtNetworkTemplateFiller{
		file: file,
	}
	err = virtNetworksFiller.do(virtualNetworks, config.VirtualizationMode)
	if err != nil {
		logrus.Error(err.Error())
		return err
	}

	// Render PCI assignments.
	pciAssignmentsFiller := pciAssignmentsTemplateFiller{
		multifunctionDevices: multifunctionDevices,
		file:                 file,
		domainUUID:           config.UUIDandVersion.UUID.String(),
		gopRomFilename:       gopRomFilename,
		igpuNoMmap:           igpuNoMmap,
	}
	err = pciAssignmentsFiller.do(pciAssignments)
	if err != nil {
		return fmt.Errorf("writing to template file %s failed: %w", file.Name(), err)
	}

	// Render serial assignments.
	if len(serialAssignments) != 0 {
		serialPortContext := tQemuSerialContext{Machine: ctx.devicemodel}
		for id, serial := range serialAssignments {
			serialPortContext.SerialPortName = serial
			serialPortContext.ID = id
			if err := tQemuSerial.Execute(file, serialPortContext); err != nil {
				return logError("can't write serial assignment to config file %s (%v)",
					file.Name(), err)
			}
		}
	}

	// Render CANBus assignments.
	if len(canBusAssignments) != 0 {
		canIfContext := tQemuCANBusContext{Machine: ctx.devicemodel}
		id := 0
		for canIf, canHostIf := range canBusAssignments {
			logrus.Infof("CAN interface %s connected to host CAN %s\n", canIf, canHostIf)
			canIfContext.IfName = canIf
			canIfContext.HostIfName = canHostIf
			canIfContext.ID = id
			id++
			if err := tQemuCANBus.Execute(file, canIfContext); err != nil {
				return logError("can't write CAN Bus assignment to config file %s (%v)",
					file.Name(), err)
			}
		}
	}

	// render vsock settings, this should go last to avoid
	// PCI ID conflicts, let qemu assign PCI ID for vsock.
	vsockContext := tQemuVsockContext{
		// currently we don't save the clientCid/AppUUID pair since
		// we there is no need for it, but in the future when wen
		// we add channels for vms to report things like CPU/Mem usage
		// then it makes sense to keep track of who is who.
		GuestCID: fmt.Sprintf("%d",
			// clientCid needs atomic add to avoid race condition
			// in case CreateDomConfig is called concurrently, which
			// happens at least in unit tests.
			atomic.AddUint32(&clientCid, 1)),
	}
	if err := tQemuVsock.Execute(file, vsockContext); err != nil {
		return logError("can't write to config file %s (%v)", file.Name(), err)
	}

	return nil
}

// waitForQmp does the waiting/retry in getQemuStatus, and ignores its returned
// status.
func waitForQmp(domainName string, available bool) error {
	var err error
	sock := GetQmpExecutorSocket(domainName)
	logrus.Infof("waitForQmp for %s %t",
		domainName, available)
	if _, err = getQemuStatus(sock); available == (err == nil) {
		logrus.Infof("waitForQmp for %s %t done", domainName, available)
		return nil
	}
	if available {
		return logError("Giving up waiting to connect to QEMU Monitor Protocol socket %s from VM %s, error: %v",
			sock, domainName, err)
	}
	return logError("Giving up waiting to cleanup VM %s, QEMU Monitor Protocol socket %s is still available",
		domainName, sock)

}

// Start starts a domain
func (ctx KvmContext) Start(domainName string) error {
	logrus.Infof("starting KVM domain %s", domainName)
	if err := ctx.ctrdContext.Start(domainName); err != nil {
		logrus.Errorf("couldn't start task for domain %s: %v", domainName, err)
		return err
	}
	logrus.Infof("done launching qemu device model")
	if err := waitForQmp(domainName, true); err != nil {
		logrus.Errorf("Error waiting for Qmp for domain %s: %v", domainName, err)
		return err
	}
	logrus.Infof("done launching qemu device model")

	qmpFile := GetQmpExecutorSocket(domainName)

	logrus.Debugf("starting qmpEventHandler")
	logrus.Infof("Creating %s at %s", "qmpEventHandler", agentlog.GetMyStack())
	go qmpEventHandler(getQmpListenerSocket(domainName), GetQmpExecutorSocket(domainName), domainName)

	annotations, err := ctx.ctrdContext.Annotations(domainName)
	if err != nil {
		logrus.Warnf("Error in get annotations for domain %s: %v", domainName, err)
		return err
	}

	if vncPassword, ok := annotations[containerd.EVEOCIVNCPasswordLabel]; ok && vncPassword != "" {
		if err := execVNCPassword(qmpFile, vncPassword); err != nil {
			return logError("failed to set VNC password %v", err)
		}
	}

	// The swtpm joins the domain's helpers only now, when the domain's cgroup
	// has the CPUs it starts on: VirtualTPMSetup runs before the task exists,
	// and so before the cgroup has CPUs, or exists at all. It is running (vtpm
	// waits for its pid file) and charged to vtpm's cgroup, where staying is
	// harmless, so a failure to move it is only logged.
	if ctx.status != nil && ctx.status.VirtualTPM {
		id := ctx.status.UUIDandVersion.UUID
		if err := joinSwtpmCgroup(cgroup.Root, "/proc", id, domainName); err != nil {
			logrus.Warnf("swtpm of %s stays in vtpm's cgroup: %v", domainName, err)
		}
	}

	var assigned types.CPUAssignment
	if ctx.status != nil {
		assigned = ctx.status.Placement.Assigned
	}
	if err := arrangeDomainThreads(domainName, qmpFile, assigned); err != nil {
		return logError("failed to arrange the threads of domain %s: %v", domainName, err)
	}

	if err := execContinue(qmpFile); err != nil {
		return logError("failed to start domain that is stopped %v", err)
	}

	if status, err := getQemuStatus(qmpFile); err != nil || status != types.RUNNING {
		return logError("domain status is not running but %s after cont command returned %v", status, err)
	}
	placeLateThreads(domainName)
	return nil
}

// Stop stops a domain
func (ctx KvmContext) Stop(domainName string, force bool) error {
	// Without force this is an ACPI poweroff request, which a guest still early
	// in boot simply ignores; force has to make the domain go away regardless.
	if force {
		return terminateQemu(kvmStateDir, domainName, "Stop")
	}
	if err := execShutdown(GetQmpExecutorSocket(domainName)); err != nil {
		return logError("Stop: failed to execute shutdown command %v", err)
	}
	return nil
}

// qemuExitGrace is how long Delete waits for the qemu process to exit after a
// QMP `quit`, and again after a SIGKILL, before giving up.
const qemuExitGrace = 5 * time.Second

// waitProcessGone returns true once pid is no longer a live process, or false if
// it is still alive after timeout.
func waitProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	warned := false
	for {
		// Signal 0 probes for existence: only ESRCH means the process is
		// gone. Other errors (EPERM, EINVAL) mean the probe failed while the
		// process may still exist, so don't report it as gone.
		if err := syscall.Kill(pid, 0); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return true
			}
			if !warned {
				logrus.Warnf("waitProcessGone(%d): unexpected error probing pid: %v", pid, err)
				warned = true
			}
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// terminateQemu makes the qemu process serving domainName exit and release its
// resources: it pauses the vCPUs, issues a QMP quit, and SIGKILLs the process if
// that does not take, since the quit can hang when the monitor is wedged. It
// fails if the process cannot be established to be gone; an absent pid file is
// not a failure, as there is then no process to terminate. Removing the state
// directory is left to Delete and Cleanup. stateDir is a parameter so tests stay
// off the real /run path; caller only names the caller in the logs.
func terminateQemu(stateDir string, domainName string, caller string) error {
	// Capture the pid first, so the process can still be dealt with if the QMP
	// quit below fails or hangs.
	pid, pidErr := procutils.GetPidFromFile(filepath.Join(stateDir, domainName, "pid"))

	// Issue a QMP `stop` command (not a process signal) to pause the vCPUs,
	// freezing the guest before we quit it.
	socket := qmpExecutorSocket(stateDir, domainName)
	if _, err := os.Stat(socket); err == nil {
		execStop(socket)
		if err := execQuit(socket); err != nil {
			logError("failed to execute quit command %v", err)
		}
	}

	if pidErr != nil {
		if errors.Is(pidErr, os.ErrNotExist) {
			return nil
		}
		return logError("%s(%s): no usable pid file, qemu cannot be terminated: %v",
			caller, domainName, pidErr)
	}
	if !waitProcessGone(pid, qemuExitGrace) {
		logrus.Warnf("%s(%s): qemu pid %d still alive after quit; sending SIGKILL",
			caller, domainName, pid)
		_ = syscall.Kill(pid, syscall.SIGKILL)
		if !waitProcessGone(pid, qemuExitGrace) {
			return logError("%s(%s): qemu pid %d survived SIGKILL",
				caller, domainName, pid)
		}
	}
	return nil
}

// Delete deletes a domain
func (ctx KvmContext) Delete(domainName string) (result error) {
	// terminateQemu has logged any failure already; carry it to the caller so a
	// domain whose process is still around is not reported as deleted.
	termErr := terminateQemu(kvmStateDir, domainName, "Delete")

	if err := os.RemoveAll(kvmStateDir + domainName); err != nil {
		return logError("failed to clean up domain state directory %s (%v)", domainName, err)
	}

	return termErr
}

// decideKvmState maps the containerd task state and the QMP run-state into the
// SwState domainmgr should act on.
//
// qemu runs with -no-shutdown, so when the guest completes its ACPI poweroff the
// qemu process does not exit: it pauses in QMP run-state "shutdown" (which
// getQemuStatus maps to types.HALTING) while still holding its memory and any
// assigned PCI devices, and the containerd task stays RUNNING. Surfacing HALTING
// lets domainmgr reap the paused domain promptly (quit + cleanup, which frees the
// resources and reaches HALTED) instead of polling out the graceful-shutdown
// timers. It is deliberately not reported as HALTED here: the process is still
// alive and its resources are not yet released.
func decideKvmState(ctrdState, qmpState types.SwState, qmpErr error) types.SwState {
	// The sole caller (Info) only reaches here with ctrdState == RUNNING, so
	// this guard is unreachable in production; it is kept for defensive
	// programming and so the helper can be unit-tested in isolation.
	if ctrdState != types.RUNNING {
		return ctrdState
	}
	if qmpErr != nil {
		return types.BROKEN
	}
	if qmpState == types.HALTING {
		return types.HALTING
	}
	return ctrdState
}

// Info returns information of a domain
func (ctx KvmContext) Info(domainName string) (int, types.SwState, error) {
	// first we ask for the task status
	effectiveDomainID, effectiveDomainState, err := ctx.ctrdContext.Info(domainName)
	if err != nil || effectiveDomainState != types.RUNNING {
		return effectiveDomainID, effectiveDomainState, err
	}

	qmpState, qmpErr := getQemuStatus(GetQmpExecutorSocket(domainName))
	state := decideKvmState(effectiveDomainState, qmpState, qmpErr)
	if qmpErr != nil {
		return effectiveDomainID, state,
			logError("couldn't retrieve status for domain %s: %v", domainName, qmpErr)
	}

	return effectiveDomainID, state, nil
}

// Cleanup cleans up a domain
func (ctx KvmContext) Cleanup(domainName string) error {
	if err := ctx.ctrdContext.Cleanup(domainName); err != nil {
		return fmt.Errorf("couldn't cleanup task %s: %v", domainName, err)
	}
	if err := waitForQmp(domainName, false); err != nil {
		return fmt.Errorf("error waiting for Qmp absent for domain %s: %v", domainName, err)
	}

	// Cleanup OVMF settings
	settingsFile, err := getOVMFSettingsFilename(domainName)
	if err != nil {
		return fmt.Errorf("failed to get OVMF settings file: %v", err)
	}
	if _, err := os.Stat(settingsFile); err == nil {
		if err := cleanupOVMFSettings(domainName); err != nil {
			return fmt.Errorf("failed to cleanup OVMF settings for domain %s: %v", domainName, err)
		}
	}
	// Drop the crash channel so a restarted VM with the same name gets a fresh
	// one (the qmpEventHandler goroutine for the old qemu has already exited on
	// socket close).
	crashRegistry.forget(domainName)
	return nil
}

// WatchCrash returns the channel on which the domain's QMP monitor reports a
// mode-A crash (STOP -> internal-error). domainmgr consumes it to run
// capture-first-then-policy.
func (ctx KvmContext) WatchCrash(domainName string) <-chan types.DomainCrashEvent {
	return crashRegistry.watch(domainName)
}

// DumpGuestMemory streams the guest's physical RAM as an ELF core to w.
func (ctx KvmContext) DumpGuestMemory(domainName string, w io.Writer) error {
	return execDumpGuestMemoryStream(GetQmpExecutorSocket(domainName), w)
}

// GetDomainRunState returns the raw QMP run-state, the pollable backstop for a
// missed WatchCrash event.
func (ctx KvmContext) GetDomainRunState(domainName string) (string, error) {
	return readQemuRunState(GetQmpExecutorSocket(domainName))
}

// PCIReserve reserves a PCI device
func (ctx KvmContext) PCIReserve(long string) error {
	return PCIReserveGeneric(long)
}

// PCIRelease releases the PCI device reservation
func (ctx KvmContext) PCIRelease(long string) error {
	return PCIReleaseGeneric(long)
}

// PCISameController checks if two PCI controllers are the same
func (ctx KvmContext) PCISameController(id1 string, id2 string) bool {
	return PCISameControllerGeneric(id1, id2)
}

func usbBusPort(USBAddr string) (string, string) {
	ids := strings.SplitN(USBAddr, ":", 2)
	if len(ids) == 2 {
		return ids[0], ids[1]
	}
	return "", ""
}

// GetQmpExecutorSocket returns the path to the qmp socket of a domain
func GetQmpExecutorSocket(domainName string) string {
	return qmpExecutorSocket(kvmStateDir, domainName)
}

// qmpExecutorSocket returns the path to the qmp socket of a domain whose state
// lives under stateDir.
func qmpExecutorSocket(stateDir string, domainName string) string {
	return filepath.Join(stateDir, domainName, "qmp")
}

func getQmpListenerSocket(domainName string) string {
	return filepath.Join(kvmStateDir, domainName, "listener.qmp")
}

// GetQgaSocket returns the path to the guest agent socket of a domain. Only
// VM domains have one, and nothing answers on it unless the guest runs
// qemu-ga.
func GetQgaSocket(domainName string) string {
	return filepath.Join(kvmStateDir, domainName, "qga")
}

// VirtualTPMSetup launches a vTPM instance for the domain
func (ctx KvmContext) VirtualTPMSetup(domainName string, wp *types.WatchdogParam) error {
	if wp == nil {
		return fmt.Errorf("invalid watchdog configuration")
	}

	domainUUID, _, _, err := types.DomainnameToUUID(domainName)
	if err != nil {
		return fmt.Errorf("failed to extract UUID from domain name: %v", err)
	}
	return requestvTPMLaunch(domainUUID, wp, swtpmPIDWaitTimeoutSeconds)

}

// VirtualTPMTerminate terminates the vTPM instance
func (ctx KvmContext) VirtualTPMTerminate(domainName string, wp *types.WatchdogParam) error {
	if wp == nil {
		return fmt.Errorf("invalid watchdog configuration")
	}

	domainUUID, _, _, err := types.DomainnameToUUID(domainName)
	if err != nil {
		return fmt.Errorf("failed to extract UUID from domain name: %v", err)
	}
	if err := requestvTPMTermination(domainUUID, wp); err != nil {
		return fmt.Errorf("failed to terminate vTPM for domain %s: %w", domainName, err)
	}
	return nil
}

// VirtualTPMTeardown purges the vTPM instance.
func (ctx KvmContext) VirtualTPMTeardown(domainName string, wp *types.WatchdogParam) error {
	if wp == nil {
		return fmt.Errorf("invalid watchdog configuration")
	}

	domainUUID, _, _, err := types.DomainnameToUUID(domainName)
	if err != nil {
		return fmt.Errorf("failed to extract UUID from domain name: %v", err)
	}
	if err := requestvTPMPurge(domainUUID, wp); err != nil {
		return fmt.Errorf("failed to purge vTPM for domain %s: %w", domainName, err)
	}

	return nil
}

// This is the Unix Domain Socket (UDS) transport for vTPM requests.
func vtpmClientUDSTransport() *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", types.VtpmdCtrlSocket)
		},
	}
}

func makeRequestAsync(ctx context.Context, client *http.Client, endpoint, id string, rChan chan<- vtpmRequestResult) {
	url := fmt.Sprintf("http://unix/%s?id=%s", endpoint, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		rChan <- vtpmRequestResult{Error: fmt.Errorf("error when creating request to %s endpoint: %v", url, err)}
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		rChan <- vtpmRequestResult{Error: fmt.Errorf("error when sending request to %s endpoint: %v", url, err)}
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		rChan <- vtpmRequestResult{Error: fmt.Errorf("error when reading response body from %s endpoint: %v", url, err)}
		return
	}
	if resp.StatusCode != http.StatusOK {
		rChan <- vtpmRequestResult{Error: fmt.Errorf("received status code %d from %s endpoint", resp.StatusCode, url), Body: string(body)}
		return
	}

	rChan <- vtpmRequestResult{Body: string(body)}
}

func makeRequest(client *http.Client, wk *procutils.WatchdogKicker, endpoint, id string) (body string, err error) {
	var ctx context.Context
	var cancel context.CancelFunc
	if client.Timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), client.Timeout)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()
	// Let the worker exit even if the caller reaches its deadline first.
	rChan := make(chan vtpmRequestResult, 1)
	go makeRequestAsync(ctx, client, endpoint, id, rChan)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	wk.Kick()
	for {
		select {
		case res := <-rChan:
			return res.Body, res.Error
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			wk.Kick()
		}
	}
}

func requestvTPMLaunch(id uuid.UUID, wp *types.WatchdogParam, timeoutSeconds uint) error {
	wk := procutils.NewWatchdogKicker(wp.Ps, wp.AgentName, wp.WarnTime, wp.ErrTime)
	// Only give launch requests a longer timeout budget.
	client := *vTPMClient
	client.Timeout = vtpmLaunchRequestTimeout
	body, err := makeRequest(&client, wk, vtpmLaunchEndpoint, id.String())
	if err != nil {
		return fmt.Errorf("failed to launch vTPM instance: %w (%s)", err, body)
	}

	// Wait for SWTPM to start.
	pidPath := fmt.Sprintf(types.SwtpmPidPath, id.String())
	_, err = procutils.GetPidFromFileTimeout(pidPath, timeoutSeconds, wk)
	if err != nil {
		return fmt.Errorf("failed to get pid from file %s: %w", pidPath, err)
	}

	return nil
}

func requestvTPMPurge(id uuid.UUID, wp *types.WatchdogParam) error {
	// Send a request to vTPM control socket, ask it to purge the instance
	// and all its data.
	wk := procutils.NewWatchdogKicker(wp.Ps, wp.AgentName, wp.WarnTime, wp.ErrTime)
	body, err := makeRequest(vTPMClient, wk, vtpmPurgeEndpoint, id.String())
	if err != nil {
		return fmt.Errorf("failed to purge vTPM instance: %w (%s)", err, body)
	}

	return nil
}

func requestvTPMTermination(id uuid.UUID, wp *types.WatchdogParam) error {
	// Send a request to vTPM control socket, ask it to terminate the instance.
	wk := procutils.NewWatchdogKicker(wp.Ps, wp.AgentName, wp.WarnTime, wp.ErrTime)
	body, err := makeRequest(vTPMClient, wk, vtpmTermEndpoint, id.String())
	if err != nil {
		return fmt.Errorf("failed to terminate vTPM instance: %w (%s)", err, body)
	}

	return nil
}

// OemWindowsLicenseKeySetup prepares the domain to receive Windows OEM license keys
func (ctx KvmContext) OemWindowsLicenseKeySetup(wlk *types.OemWindowsLicenseKeyInfo) error {
	licenses := getWindowsLicenseACPIPath()
	for _, license := range licenses {
		licenseFile := fmt.Sprintf("file=%s", license)
		wlk.Qemu.DomainArguments = append(wlk.Qemu.DomainArguments, "-acpitable", licenseFile)
	}

	// add sysinfo
	smbiosSysInfo := generateDmidecodeSmbiosString(wlk.SystemInfo)
	wlk.Qemu.DomainArguments = append(wlk.Qemu.DomainArguments, "-smbios", smbiosSysInfo)

	return nil
}

// generateDmidecodeSmbiosString creates the SMBIOS string from dmi info
func generateDmidecodeSmbiosString(sysInfo types.DmiSystemInfo) string {
	var fields []string

	if sysInfo.UUID != "" {
		fields = append(fields, fmt.Sprintf("uuid=%s", sysInfo.UUID))
	}
	if sysInfo.Manufacturer != "" {
		fields = append(fields, fmt.Sprintf("manufacturer=%s", sysInfo.Manufacturer))
	}
	if sysInfo.ProductName != "" {
		fields = append(fields, fmt.Sprintf("product=%s", sysInfo.ProductName))
	}
	if sysInfo.Version != "" {
		fields = append(fields, fmt.Sprintf("version=%s", sysInfo.Version))
	}
	if sysInfo.SerialNumber != "" {
		fields = append(fields, fmt.Sprintf("serial=%s", sysInfo.SerialNumber))
	}
	if sysInfo.SKUNumber != "" {
		fields = append(fields, fmt.Sprintf("sku=%s", sysInfo.SKUNumber))
	}
	if sysInfo.Family != "" {
		fields = append(fields, fmt.Sprintf("family=%s", sysInfo.Family))
	}

	smbiosString := "type=1," + strings.Join(fields, ",")
	logrus.Infof("Generated SMBIOS string: %s", smbiosString)
	return smbiosString
}
