package types

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPciLongExists(t *testing.T) {
	t.Skip("Skipping test dependent on host hardware capabilities/presence of PCI devices")
	testMatrix := map[string]struct {
		long string
		val  bool
	}{
		"Long value: 0000:ff:ff.f": {
			long: "0000:ff:ff.f",
			val:  false,
		},
		"Long value: 0000:00:00.0": {
			long: "0000:00:00.0",
			val:  true,
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		output := pciLongExists(test.long)
		assert.Equal(t, test.val, output)
	}
}

// TestIoBundleToPciRenamesShiftedIfname covers the app-direct release path: an
// assignable Ethernet port (model ifname "eth97", stable PciLong) returns from
// PCI passthrough under a kernel-shifted name ("eth98") — deleting an app frees
// a lower ethN index, so the kernel can give the returning NIC a different name
// than the model expects. IoBundleToPci must recognize this by the stable PCI
// address, rename the kernel interface back to the model name, and record the
// adjustment as an advisory ErrIoBundleRename warning for the controller. This
// path is not reachable end-to-end under QEMU (the reverse PCI->ifname sysfs
// lookup does not resolve there), so it is verified against a fabricated sysfs
// tree by redirecting basePath/pciPath.
func TestIoBundleToPciRenamesShiftedIfname(t *testing.T) {
	tmp := t.TempDir()
	origBase, origPci := basePath, pciPath
	basePath = filepath.Join(tmp, "net") // empty: the model ifname does not resolve
	pciPath = filepath.Join(tmp, "pci")
	defer func() { basePath, pciPath = origBase, origPci }()

	const (
		pci        = "0000:00:09.0"
		modelName  = "eth97" // name in the controller's model
		kernelName = "eth98" // shifted name the kernel now gives the returned NIC
	)
	// The stable PCI address currently backs the kernel-shifted interface name.
	require.NoError(t, os.MkdirAll(filepath.Join(pciPath, pci, "net", kernelName), 0o755))
	require.NoError(t, os.MkdirAll(basePath, 0o755))

	log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0)
	ib := &IoBundle{
		Type:         IoNetEth,
		Phylabel:     modelName,
		Logicallabel: modelName,
		Ifname:       modelName,
		PciLong:      pci,
	}

	long, err := IoBundleToPci(log, ib)
	require.NoError(t, err)
	assert.Equal(t, pci, long)

	// The rename is reported as an advisory warning (not a hard error) that names
	// the shifted kernel interface EVE renamed back to the model.
	assert.True(t, ib.Error.IsOnlyWarnings(),
		"rename should be an advisory warning, got %q", ib.Error.String())
	assert.Contains(t, ib.Error.String(), "renamed to match the model")
	assert.Contains(t, ib.Error.String(), kernelName)
}

func TestPCILongToShort(t *testing.T) {
	// Normal PCI address: strip the domain-id prefix.
	assert.Equal(t, "03:00.0", PCILongToShort("0000:03:00.0"))
	// Regression: a value with no ':' must not panic; return it unchanged.
	assert.NotPanics(t, func() {
		assert.Equal(t, "nocolon", PCILongToShort("nocolon"))
		assert.Equal(t, "", PCILongToShort(""))
	})
}

// TestIoBundleToPciOtherDevicePath covers an "other" adapter that gives a
// container a device node (docs/HARDWARE-MODEL.md): its Ifname is a path,
// not a network interface, so it must not be reported as a missing device.
// An "other" adapter named by an interface, or with a PCI address, is still
// resolved to its PCI device as before.
func TestIoBundleToPciOtherDevicePath(t *testing.T) {
	tmp := t.TempDir()
	origBase, origPci := basePath, pciPath
	basePath = filepath.Join(tmp, "net")
	pciPath = filepath.Join(tmp, "pci")
	defer func() { basePath, pciPath = origBase, origPci }()
	log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0)

	const pci = "0000:00:0a.0"
	// eth7 is backed by a PCI device; nothing exists for eth8
	require.NoError(t, os.MkdirAll(filepath.Join(pciPath, pci), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(basePath, "eth7"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join("..", "..", "pci", pci),
		filepath.Join(basePath, "eth7", "device")))

	// a device path: not PCI, not missing
	long, err := IoBundleToPci(log, &IoBundle{Type: IoOther, Ifname: "/dev/video0"})
	assert.NoError(t, err)
	assert.Empty(t, long)

	// an interface name: resolved to its PCI device, or missing
	long, err = IoBundleToPci(log, &IoBundle{Type: IoOther, Ifname: "eth7"})
	assert.NoError(t, err)
	assert.Equal(t, pci, long)
	_, err = IoBundleToPci(log, &IoBundle{Type: IoOther, Ifname: "eth8"})
	assert.Error(t, err, "a missing interface must still be reported")

	// a PCI address: looked up by it, also with a device path
	_, err = IoBundleToPci(log, &IoBundle{Type: IoOther, Ifname: "/dev/video0",
		PciLong: "0000:00:0b.0"})
	assert.Error(t, err, "a missing PCI device must still be reported")
}
