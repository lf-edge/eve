# EVETest Framework

EVETest (or simply "evetest") is an integration testing framework
for [EVE-OS](https://github.com/lf-edge/eve). It enables comprehensive integration testing
using virtualization, supports complex network scenarios via a programmable SDN,
and provides a simplified developer experience.

Tests are standard Go tests that live in the EVE repository alongside the code they
test. Running a test requires a single command:

```bash
make evetest NAME=<test-name>
```

## Prerequisites

- **GNU Make**
- **Docker (or compatible container runtime)**
- **EVE container image** already built (`make eve` from the EVE repo root), or a
  published `lfedge/eve` image matching the version you want to test
- **Go 1.25+** (only needed if installing the evetest CLI locally)
- **Nested virtualization** support in your CPU/hypervisor (for all-in-one mode)
- **QEMU 11.1.0+** (or 11.0.4+ from the 11.0 stable series) wherever the VM actually
  runs -- see the QEMU version note below

**QEMU version note:** older QEMU builds hit
[issue #2777](https://gitlab.com/qemu-project/qemu/-/issues/2777): on a q35 machine with
an AHCI disk, a guest that submits an NCQ command with a zero-length PRDT trips an
assertion in `ide_dma_cb` and the emulator aborts, taking the VM down mid-test. Commit
`443e024106` replaces that assertion with proper error handling; it first shipped in
v11.1.0 and was backported to v11.0.4, and no 10.2.x release carries it.

Which QEMU that means depends on the provider. `libvirt` and `proxmox` run the VM on the
hypervisor host, so that host must meet the floor. All-in-one mode (the `qemu` provider)
runs QEMU inside the evetest container instead, and `Dockerfile.evetest` pins
`ALPINE_VERSION=3.24`, whose `qemu` package is 11.0.3 -- so that path is currently exposed
and cannot be fixed by raising the pin: Alpine's community repository has no stable
release at or above the floor (3.22 ships 10.0.0, 3.23 ships 10.1.5 and 3.24 ships 11.0.3,
one patch release short of the 11.0.4 backport; only edge, at 11.1.1, clears it, as of
September 2026). Closing the gap means a 3.24 package update to qemu 11.0.4 or later, or
moving the base image once a stable Alpine ships qemu 11.1.0 or later; re-check the index
at that point.

**macOS note:** the test container is a Linux container and runs normally under Docker
Desktop. However, Docker Desktop's Linux VM does not support nested virtualization, so
`/dev/kvm` is never available inside containers on macOS. QEMU falls back to TCG
software emulation, which is significantly slower than KVM -- tests may take much longer
to complete or time out. On Apple Silicon, EVE must be built for `arm64` (`make eve`
produces the correct architecture automatically).

## Quick Start

```bash
# From the EVE repository root

# 1. Build the EVE image (if testing local changes)
make eve                                 # from repo root

# 2. List available tests and test suites (with their configurable parameters)
make list-tests                          # from evetest/
make evetest-list-tests                  # from repo root

# 3. Run the test
#    Execution can be customized using EVETEST_* environment variables.
#    The NAME variable (or EVETEST_NAME) is mandatory and must reference
#    the name of a test or test suite in the ./tests directory.
EVETEST_LOG_LEVEL=debug make evetest NAME=TestBootstrapWithLastResort  # from repo root or inside evetest/

# 3. (Optional) Pipe through gotestfmt for pretty output
go install github.com/gotesttools/gotestfmt/v2/cmd/gotestfmt@latest
EVETEST_LOG_LEVEL=debug EVETEST_OUTPUT_FORMAT=json make evetest NAME=TestBootstrapWithLastResort | gotestfmt
```

## Writing Tests

### Test Structure

Every test follows the same pattern:

```go
func TestMyFeature(test *testing.T) {
    // 1. Initialize the framework and obtain a wrapped test handle for assertions.
    //    Use this handle instead of the original test object.
    //    Ensure resources are released at the end.
    evetestT := evetest.Init(test)
    defer evetest.Close()

    // 2. (Optional) Define configurable parameters.
    //    You can use existing parameters (e.g., HypervisorParameter) or define
    //    new test-specific parameters via TestParameterDefinition.
    //    Parameters can be set through environment variables
    //    (`EVETEST_<param-key>`) or assigned directly within a test suite.
    evetest.DefineTestParameters(
        evetest.HypervisorParameter(),
        evetest.TestParameterDefinition{
            Key:          "MY_BOOL_PARAM",
            DefaultValue: false,
            Description: evetest.TestParameterDescription{
                Summary: "Enable some feature",
                Default: "false",
            },
        },
        evetest.TestParameterDefinition{
            Key:          "MY_ENUM_PARAM",
            DefaultValue: MyEnumValueA,
            Description: evetest.TestParameterDescription{
                Summary:       "Select operating mode",
                Default:       "mode-a",
                AllowedValues: "mode-a|mode-b|mode-c",
            },
        },
    )

    // 3. (Optional) Get parameter values set for this test execution.
    hypervisor := evetest.GetHypervisorParameterValue()
    myParamValue := evetest.GetTestParameter[string]("MY_PARAM")

    // 4. Specify required devices and network model, then call Setup.
    //    Test is skipped if requirements cannot be satisfied.
    evetest.Setup(
        evetest.RequireEdgeDevice{
            Name:           "dev1",
            MinCPUs:        4,
            WithHypervisor: evetest.GetHypervisorParameterValue(),
        },
        evetest.RequireNetworkModel{
            NetworkModel: netmodels.SingleEthWithDHCP,
        },
        evetest.RequireInternetConnectivity{}
    )

    // 5. Obtain a handle to the device and interact with it.
    //    Multiple devices can also be requested and used (e.g., for clustering tests).
    device := evetest.GetEdgeDevice("dev1")
    devUpdates, stopDevWatch := device.WatchDeviceInfo()
    defer stopDevWatch()

    // 6. Build and apply the device configuration.
    devConfig := evetest.NewEdgeDeviceConfig("dev1")
    dhcpNet := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
        NetworkType: evecommon.NetworkType_V4,
    })
    devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
        LogicalLabel:  "eth0",
        PhysicalLabel: "eth0",
        InterfaceName: "eth0",
        NetworkUUID:   dhcpNet,
        Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
    })
    device.ApplyConfig(devConfig, true, true)

    // 7. (Optional) Insert checkpoints at key points in the test to aid debugging
    //    and inspection. You can stop the test at a checkpoint to examine the
    //    EVE device state and other runtime information through evetest CLI.
    evetest.Checkpoint("config-applied")

    // 8. Perform assertions against EVE API messages published to the controller.
    // Any assertion framework can be used; Gomega is shown as an example.
    t := NewGomegaWithT(evetestT)
    timeout := 3 * time.Minute
    t.Eventually(devUpdates, timeout).Should(Receive(matchers.SatisfyPredicate(
        "Device has applied and reported expected network configuration",
        func(dinfo *eveinfo.ZInfoDevice) bool {
            // Check that the controller-pushed DPC ("zedagent") is active.
            sa := dinfo.GetSystemAdapter()
            return sa != nil && sa.GetCurrentIndex() == 0 &&
                len(sa.GetStatus()) == 1 && sa.GetStatus()[0].GetKey() == "zedagent"
        })))

    // Continue repeating steps 6–8 as needed to test the desired scenario.
}
```

### Init and Close

`evetest.Init(t)` initializes the framework: it starts the Adam controller, connects
to the broker, and launches the gRPC server. It returns a **wrapped test handle** that
should be used for assertions instead of the original `testing.T`.
It must be called first in every test.

`evetest.Close()` tears down all resources. Always defer it immediately after `Init`.
When running inside a test suite, `Close` is a no-op for intermediate tests -- resources
are reused across the suite and torn down only after the last test.

### Test Parameters

Parameters make tests configurable without code changes. They are resolved in order:

1. Value set by the test suite (if running in a suite)
2. Environment variable `EVETEST_<KEY>` (e.g., `EVETEST_HYPERVISOR=kvm`)
3. Default value from the parameter definition

```go
evetest.DefineTestParameters(
    evetest.HypervisorParameter(),           // pre-defined: key "HYPERVISOR"
    evetest.FilesystemParameter(),           // pre-defined: key "FILESYSTEM"
    evetest.TPMParameter(),                  // pre-defined: key "TPM"
    evetest.TestParameterDefinition{         // custom parameter
        Key:          "MY_PARAM",
        DefaultValue: true,
        Description: evetest.TestParameterDescription{
            Summary: "Enable some feature",
            Default: "true",
        },
    },
)

hypervisor := evetest.GetHypervisorParameterValue()
myParam := evetest.GetTestParameter[bool]("MY_PARAM")
```

Custom enum-like types can implement the `FromStringer` interface
(`FromString(string) error`) to be used as parameter types.
See `HypervisorParameter` for an example.

### Test Requirements and Setup

`evetest.Setup(requirements...)` declares what the test needs. The framework handles
all the behind-the-scenes work: building EVE images (live or installer), creating VMs,
running the two-step installer boot when requested, configuring networks, waiting for
devices to boot and onboard, and establishing tunnels for seamless connectivity between
EVE devices, starting and initializing the Adam controller and the test framework itself.

**RequireEdgeDevice** -- deploy an EVE device VM:

```go
evetest.RequireEdgeDevice{
    Name:              "dev1",          // logical name to reference the device
    MinCPUs:           4,               // default: 4
    MinRAMInMiB:       8192,            // default: 8 GiB
    MinDiskSizeInMiB:  65536,           // default: 64 GiB
    WithHypervisor:    evetest.HypervisorKVM,
    WithFilesystem:    evetest.FilesystemZFS,
    WithTPM:           true,
    DeviceReusePolicy: evetest.CreateFromScratchWithLiveImage,
}
```

The `DeviceReusePolicy` controls how existing devices from a previous test (in a suite)
are handled. Devices are only reused if they also satisfy the requirements of the next
test; those that do not match the next test’s requirements are torn down and not reused.

| Policy | Behavior |
|--------|----------|
| `UseAsIs` | Keep existing state |
| `RebootEdgeDevice` | Reboot the device |
| `ResetDeviceConfig` | Clear app settings, preserve network config |
| `ResetDeviceConfigAndReboot` | Clear settings and reboot |
| `ReonboardEdgeDevice` | Force re-onboarding |
| `CreateFromScratchWithLiveImage` | Recreate VM with live image |
| `CreateFromScratchWithInstaller` | Recreate VM using installer image |

**RequireNetworkModel** -- configure the SDN network environment:

```go
evetest.RequireNetworkModel{
    NetworkModel: netmodels.SingleEthWithDHCP,
}
```

Network models are declarative descriptions of the network topology: ports, bridges,
VLANs, DHCP/DNS servers, firewalls, proxies, and more. See the `evetest/tests/netmodels/`
directory for examples, and [sdn/README.md](sdn/README.md) for the full network model
reference.

**RequireInternetConnectivity** -- verify and require Internet access:

```go
evetest.RequireInternetConnectivity{
    RequireIPv6: true,  // optional: also require IPv6
}
```

**RequireIPv6OnlyRegistryMirrors** -- for IPv6-only devices, only use configured
registry mirror addresses that are themselves IPv6 (an IPv4-only mirror is unreachable
to such a device). A registry with no IPv6 mirror configured is simply not mirrored for
that app (falls back to the real, un-mirrored registry) rather than failing or skipping
the test:

```go
evetest.RequireIPv6OnlyRegistryMirrors{}
```

If any requirement cannot be satisfied, the test is marked as skipped.

### Building and Applying Configuration

After `Setup` returns, all required devices are powered on and onboarded.
Next, build the device configuration programmatically:

```go
// Add networks
dhcpNet := devConfig.AddNetwork(evetest.DHCPNetworkConfig{...})
staticNet := devConfig.AddNetwork(evetest.StaticNetworkConfig{...})

// Add network adapters
devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{...})

// Set device-wide config properties
devConfig.SetConfigProperties(cfgProps)

// Apply and wait for the device to fetch and confirm the config.
// waitUntilFetched=true: wait for EVE to request the config from the controller.
// waitUntilConfirmed=true: also wait for EVE to report LastProcessedConfig >= configTimestamp.
device := evetest.GetEdgeDevice("dev1")
device.ApplyConfig(devConfig, true, true)
```

You can modify and re-apply the configuration multiple times during a test to verify
how EVE reacts to configuration changes.

### Interacting with Devices

The `EdgeDevice` object provides methods for interacting with the running EVE device:

```go
device := evetest.GetEdgeDevice("dev1")

// Run commands via SSH
stdout, stderr, err := device.RunShellScript("uptime", timeout, stdoutWatchdogTimeout)

// Inspect the device filesystem (prefer these over ad-hoc shell scripts)
data, err := device.ReadFile("/persist/status/nodeagent/global.json")
// FileExists covers regular files and fails the test if the check cannot run;
// PathExists accepts any node type and returns the error instead, so it can be
// retried inside Eventually while the device is still converging.
hasReason := device.FileExists("/persist/reboot-reason")
hasVolumeDir, err := device.PathExists("/persist/vault/volumes")
// Sorted entries; a directory EVE has not created yet yields an empty list.
names, err := device.ListDirEntries("/run/hypervisor/kvm")
device.WriteFile("/persist/marker", []byte("x"))
device.DeleteFile("/persist/marker")
device.SyncDisks() // flush filesystem caches, e.g. before PowerOff

// Change the device's hardware at runtime through the hypervisor; the test must
// declare RequireCapabilities{CAPABILITY_QMP} (qemu and proxmox providers).
device.AttachUSBStorage("flash1", 16<<20) // hot-plug a blank USB flash drive, serial "flash1"
usbDevices, err := device.ListUSBDevices() // what EVE's kernel enumerates under /sys/bus/usb
drive := device.WaitForUSBDevice(t, "flash1", time.Minute, 2*time.Second) // poll until enumerated, fail the test on timeout
appUSBDevices, err := device.ListUSBDevicesInsideApp(appUUID, appAuth) // same, inside an app
device.DetachUSBStorage("flash1")
hubPort := device.AttachUSBHub("hub1", "") // hot-plug a QEMU USB hub into a root port; "" = no parent hub
device.AttachUSBStorageBehind("hub1", "flash2", 16<<20) // a drive into the lowest free port of that hub
device.DetachUSBHub("hub1") // once everything plugged into it is detached
ret := device.ExecuteQMP("query-status", nil) // any other QMP command; raw JSON "return"

// Read EVE's internal published state (pubsub)
var dpcl pillartypes.DevicePortConfigList
err := evetest.ReadPublication(device, "nim", true, "global", &dpcl)

// Read all publications of a type
items, err := evetest.ReadAllPublications[pillartypes.AppInstanceStatus](
    device, "zedmanager", false)

// Get the latest device info/metrics (or nil if not yet received)
info := device.GetDeviceInfo()
metrics := device.GetDeviceMetrics()

// Watch for info/metrics updates in real-time
updates, stop := device.WatchDeviceInfo()
defer stop()
for msg := range updates { ... }

// Apply configuration changes
device.ApplyConfig(newConfig, true, true)

// Reboot (pass true to wait until the device comes back up)
device.SoftReboot(true)
device.HardReboot(true)

// Upgrade to another EVE version and hypervisor. The optional last argument
// replaces the default wait, which is sized for an ordinary base-OS upgrade.
device.UpgradeEVE(version, evetest.HypervisorKubevirt, evetest.BaseOSDatastoreHTTP,
    true, false, 45*time.Minute)

// Everything the device has written to its serial console so far, including
// what ran before pillar started, such as storage-init
console, err := device.ConsoleOutput()

// Skip the end-of-test check that the device rebooted as often as expected,
// for a test whose reboot count is unknowable, such as one that cuts power
device.DisableRebootAccounting("power cut mid-swap")
```

### Checkpoints

Insert named checkpoints to create pause points for interactive debugging:

```go
evetest.Checkpoint("setup-done")
// ... more test logic ...
evetest.Checkpoint("config-applied")
// ... more test logic ...
evetest.Checkpoint("another-import-point-of-tested-scenario")
```

When `EVETEST_PAUSE_ON_CHECKPOINT` matches a checkpoint name, the test pauses there.
Use the CLI to inspect state, then run `evetest continue` to resume.

### Guidelines

- **Document the test** in its function comment: state the objective, the network model
  used and why, the device configuration, the test phases (numbered), and any parameters.
  Look at existing fully-implemented tests for the expected structure.

- **Focus on important use cases**, not on maximizing code-line coverage. A test that
  exercises a realistic end-to-end scenario is more valuable than one that reaches a high
  line count by poking at internal helpers.

- **Assert against the EVE API** (device info, metrics, publications) rather than
  implementation details that may change between EVE versions. Avoid SSH-ing into EVE to
  read internal state files. The exception is Linux-standard files that do not change
  between EVE versions (e.g., `/etc/resolv.conf`).

- **Shorten timers** by setting config properties (e.g., `timer.*`) to smaller values
  wherever EVE allows it, to reduce overall test duration. Be aware that some timers have
  a hard minimum floor that cannot be overridden.

- **Use `Eventually` for all device-state assertions.** Everything in EVE is processed
  asynchronously. For example, an acknowledgment from Adam that config was received does
  not mean it has been fully applied — it still has to trickle through multiple
  microservices. Similarly, an app reaching the ONLINE state does not mean it has fully
  booted, received an IP address, or is reachable over SSH.

- **Prefer channel-based watches** (`WatchDeviceInfo`, `WatchAppInfo`,
  `WatchNetworkInstanceInfo`, etc.) over periodic polling with short intervals. Each
  polling call reloads all previously published messages of that type from Adam, which is
  both slow and redundant; channel-based watches deliver only new messages as they arrive.

- **For set/list comparisons** use `pkg/pillar/utils/generics` (e.g.,
  `generics.EqualSets`); for network address comparisons use
  `pkg/pillar/utils/netutils/ip.go`.

- **Reuse existing network models** from `evetest/netmodels/`. When adding a new model,
  keep it general-purpose — describe it in terms of topology, not the specific test that
  first needed it, so it can be reused across scenarios.

- **Order tests in a suite** to maximize device reuse: group tests that share device and
  network requirements so the framework can reuse existing VMs instead of recreating them
  between tests.

- **Place a checkpoint** after every significant configuration or state change. This
  creates a named pause point targetable with `EVETEST_PAUSE_ON_CHECKPOINT` for
  interactive inspection.

- **Use parameters instead of copy-pasting tests.** When two variants differ only in a
  few values/steps, define a `TestParameterDefinition` and register suite variants with
  different `TestParameterValue` entries instead of duplicating the entire test body.

- **Use `evetest.Logger()`** for all log output inside tests; its formatting is
  consistent with the rest of the framework.

- **Register the new test in the suite.** After writing a test function, add it to the
  appropriate `RunTestSuite` call in `testsuite_test.go` in the same package.

- **Reuse existing package-level helpers** before writing new ones. Each test package
  has shared helpers for common patterns — for example the networking package has
  `getDevicePort`, `getCurrentDPC`, `appHasError`, `niHasError`. Check the other
  `_test.go` files in the package before duplicating logic. A helper that says
  nothing about the subject under test — reading a file, listing a directory,
  checking a path, flushing caches — belongs on `EdgeDevice` in
  `evetest/edgedevice.go` instead, where every package can reuse it.

- **Keep helpers out of the test files.** Small packages put all shared helpers in
  `helpers_test.go`. When a package accumulates more than that file can carry,
  split it into files whose names end in `_helpers_test.go`, so that a file named
  for a test contains only that test. Name each helper file for the state it
  observes — not for the test that first needed it — and record the layout in the
  package comment in that package's `testsuite_test.go`; see `tests/apps/` for a
  worked example. Check that comment before adding a helper.

- **Do not mutate shared global state.** If a test needs to modify a package-level
  variable (e.g. a network model defined in `evetest/netmodels/`), operate on a deep
  copy, or make sure to revert the change before the test returns. Unreverted mutations
  will silently affect subsequent tests in the same suite.

- **Use Gomega for assertions.** The framework does not impose an assertion library, but
  Gomega is recommended — all existing tests use it and the `evetest/matchers/` package
  provides evetest-specific Gomega matchers. In particular, use
  `matchers.SatisfyPredicate` when passing a predicate to `Eventually`: it attaches a
  human-readable description to the predicate and supports `.StopIf(fn)` to fail fast on
  unrecoverable errors instead of waiting out the full timeout.

## Test Suites

Test suites group multiple tests for sequential execution with resource reuse.
When tests in a suite share similar requirements, the framework reuses existing VMs
instead of recreating them for each test.

```go
func TestBootstrapSuite(test *testing.T) {
    evetest.Init(test)
    defer evetest.Close()

    // Suite-wide parameters (override individual test defaults)
    evetest.DefineTestParameters(
        evetest.HypervisorParameter(),
    )

    evetest.RunTestSuite(
        evetest.TestCase{
            Test: TestBootstrapWithLastResort,
            Variants: []evetest.TestVariant{
                {
                    Name: "LastResortDisabled",
                    Parameters: []evetest.TestParameterValue{
                        {Key: "LAST_RESORT_ENABLED", Value: false},
                    },
                },
                {
                    Name: "LastResortEnabled",
                    Parameters: []evetest.TestParameterValue{
                        {Key: "LAST_RESORT_ENABLED", Value: true},
                    },
                },
            },
        },
        evetest.TestCase{
            Test: TestDHCPIPv4Only,  // no variants: runs once with defaults
        },
    )
}
```

Each variant runs as a Go subtest (`t.Run`). The `EVETEST_SUITE_MAX_FAILURES` variable
controls early termination: `1` (default) aborts after the first failure, `-1` runs
all tests regardless of failures.

Run a suite like any other test:

```bash
make evetest NAME=TestBootstrapSuite
```

### Tagging Tests and Suites

A test or suite can be tagged through an option of its `Init` call:

```go
evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
```

`list-tests` (`make list-tests`) shows the tags next to the name. `make list-test-suites`
prints the same `<tags>` after each suite name, for CI to read. CI schedules whole suites, so it only reads the tags of
suites; tags of individual tests are informational. `WithTags` does nothing at run time:
the tags are read from the source, so pass constants from the `evetest` package directly.

`TagHeavyTest` marks a test or suite that needs a powerful host. The nightly and PR workflows
run suites tagged so only on runners labelled `evetest-runner`; all other suites may also
use runners labelled only `evetest-runner-light`.

### Rerunning Only Failed Subtests

`EVETEST_RESTART_ONLY_FAILED=true` reruns a suite while skipping every subtest that
already passed in a previous run, reporting it as SKIPPED instead of re-executing it
(a skip does not count as a failure). This is useful both locally, to quickly tell
whether a failure is deterministic or a fluke without waiting on the whole suite
again, and in CI, to quickly confirm whether a failure in an open PR is real by
rerunning just the failed subtests.

The feature requires `EVETEST_COLLECT_ARTIFACTS` -- it works by reading `gotest.txt`
(or `gotest.json`, if the previous run used `EVETEST_OUTPUT_FORMAT=json`) from a
previous run's artifact directory. Since every artifact directory is named
`<test-name>-<timestamp>` (e.g. `TestBootstrapSuite-2026-08-07_08-16-29`), the
previous run is simply the newest directory of the same suite that predates the
current run; runs of other suites are ignored. This also means that a run
performed elsewhere (e.g. a previous CI attempt) can be consulted just by
unpacking its artifact directory, under its original name, into the artifacts
directory. `EVETEST_RESTART_ONLY_FAILED` never applies to a standalone test run
outside of a suite. A previous run made with `EVETEST_OUTPUT_FORMAT=quiet` cannot
be used, since that mode records no per-test results at all.

```bash
EVETEST_COLLECT_ARTIFACTS=/tmp/evetest-artifacts \
    make evetest NAME=TestBootstrapSuite
# ... some subtest fails ...

EVETEST_COLLECT_ARTIFACTS=/tmp/evetest-artifacts \
EVETEST_RESTART_ONLY_FAILED=true \
    make evetest NAME=TestBootstrapSuite
# Subtests that passed last time are reported as SKIPPED right away; only the
# previously-failed (or previously-unreached) subtests actually run.
```

## Running Tests

### Basic Usage

```bash
# Run a single test
make evetest NAME=TestBootstrapWithLastResort

# Run a test suite
make evetest NAME=TestBootstrapSuite

# With debug logging and formatted output
EVETEST_LOG_LEVEL=debug make evetest NAME=TestBootstrapSuite | gotestfmt

# With a specific EVE version
EVETEST_EVE_VERSION=0.0.0-my-branch-abc123 \
    make evetest NAME=TestDHCPIPv4Only

# Collect artifacts (logs, Adam DB snapshot, collect-info from each device on failure, etc.)
EVETEST_COLLECT_ARTIFACTS=/tmp/evetest-artifacts \
    make evetest NAME=TestDHCPIPv4Only
```

### Testing a Local EVE Build

A developer iterating on EVE can point evetest at their own `make live` output instead
of pulling or building an EVE container image:

```bash
make live                                               # build EVE locally
EVETEST_EVE_LIVE_IMAGE=true make evetest NAME=<TestName>
```

**Two independent settings.** Which EVE build runs and how its bits get delivered are
separate questions:

| | setting | values |
|---|---|---|
| **which build** | `EVETEST_EVE_VERSION` | a version (`16.0.0-lts`), or unset |
| **how it is delivered** | `EVETEST_EVE_LIVE_IMAGE` | `true` = the artifacts `make live` wrote; unset/`false` = an EVE container image |

A local build is not a transport: `make eve` produces a local *container* image, and the
harness pushes it to the broker when the broker does not have it. So
`EVETEST_EVE_LIVE_IMAGE` says only *how*, never *which* — it is a plain boolean and takes
no path.

With the live transport on, the version selects the build directory under
`EVETEST_EVE_DIST_DIR` (set automatically by `make evetest`):

- **`EVETEST_EVE_VERSION` unset** — the newest build, via `dist/<arch>/current`; the run
  reports whatever version that turns out to be. Note the symlink is **arch-scoped**
  (`dist/amd64/current`, not `dist/current`).
- **`EVETEST_EVE_VERSION=<v>`** — `dist/<arch>/<v>/`. If that version is not built here,
  the run **fails** rather than quietly fetching it from a registry: you asked for a
  specific build *and* for the live transport, and silently delivering different bits is
  the kind of thing that costs an afternoon to notice.
- A version pinned by the test itself (`RequireEdgeDevice.WithEVEVersion`, e.g.
  `TestEVEUpgrade`'s pre-upgrade version) names a *released* build and always comes from
  a container image, whatever the transport setting.

The harness content-hashes the image, then tells the broker both the hash and where the
files are (`live.qcow2`, `installer/config.img`, `installer/firmware/*`), and the broker
picks how to get them:

- **It can read those paths itself** -- all-in-one mode, or a broker you started by hand
  on your own machine. It installs the template straight from the dist directory, and
  nothing is uploaded at all. Whether the paths are readable is decided by the broker,
  by looking; the harness does not guess from its deployment mode.
- **It cannot** (the usual distributed setup, where the broker is a different machine).
  It reports the image as missing and the harness uploads it as a tar, exactly as
  before.

Either way the upload/read happens only when the broker does not already hold that hash,
and the template is then installed through the machinery described in
[The EVE Image Template Cache](#the-eve-image-template-cache). The version reported for the
run is the resolved build directory's name (e.g. `0.0.0-my-branch-abc123`), which is the
authority on what was actually delivered.

A local read is only ever used when the file's size **and** its sha256 match what the
harness declared, so a broker can never install different content under a hash another
run will later ask for -- the same check the upload path applies to received bytes.

This is dramatically faster than the container path: there is no container build and no
multi-gigabyte pull. Rebuilding with `make live` produces a qcow2 with different content
and therefore a new hash, so the next run performs exactly one new upload -- nothing is
re-uploaded until the image actually changes.

#### Upgrading *to* a local build

`TestEVEUpgrade` boots `INITIAL_EVE_VERSION` and upgrades to `EVE_VERSION`, and the two
axes make both useful shapes fall out without any special-casing:

```bash
# A released version upgraded to another released version
EVETEST_INITIAL_EVE_VERSION=16.0.0-lts EVETEST_EVE_VERSION=16.1.0-lts \
    make evetest NAME=TestEVEUpgrade

# A released version upgraded to your working tree
make live
EVETEST_INITIAL_EVE_VERSION=16.0.0-lts EVETEST_EVE_LIVE_IMAGE=true \
    make evetest NAME=TestEVEUpgrade
```

The pre-upgrade device pins `INITIAL_EVE_VERSION`, so it always comes from a container
image — a released build is the point of that field. Only the *target* uses the live
transport, and it needs a different artifact than a fresh device does: an upgrade installs
a base OS image, so the harness serves the build's own `installer/rootfs.img` from its HTTP
image server and takes the version EVE will report from `installer/eve_version`. No
container is pulled and the broker is not involved at all, since the rootfs goes straight
from the harness to the device.

Two constraints to be aware of:

- **Installer-based tests cannot use this path.** A live qcow2 cannot produce an
  installer flow, so a test that also requests an installer
  (`CreateFromScratchWithInstaller`) fails immediately with a clear error instead of
  silently falling back to the container path.
- **The broker must advertise `CAPABILITY_LOCAL_LIVE_IMAGE`.** All three providers do
  today; a broker too old to support the feature, or a future provider that still builds
  images per device (see
  [The EVE Image Template Cache](#the-eve-image-template-cache)), fails the test with a
  clear error rather than quietly falling back and testing a different EVE build than
  the one requested.

See [Essential Variables](#essential-variables) for the full reference on
`EVETEST_EVE_LIVE_IMAGE`, `EVETEST_EVE_DIST_DIR`, and `EVETEST_EVE_FIRMWARE_DIR`.

### Code Coverage

When EVE is built with `COVER=y`, the `zedbox` binary is instrumented for
Go coverage.  Setting `EVETEST_COLLECT_COVERAGE=true` (together with
`EVETEST_COLLECT_ARTIFACTS`) tells the framework to collect coverage data:

- **Before every device reboot** (`HardReboot`, `SoftReboot`, `RequestReboot`,
  `UpgradeEVE`, `ExpectAdditionalReboots`, and the CLI `evetest eve hard-reboot` /
  `evetest eve soft-reboot`). A reverted upgrade's second reboot has no such
  hook, since EVE (not evetest) decides when to revert.
- **At test completion** (inside `Close()`).

For each collection the framework:

1. Sends `SIGUSR2` to `zedbox`, which flushes in-memory counters to
   `/persist/coverage` without terminating the process.
2. Polls for new `.covcounters` files (up to 30 s).
3. SCP-copies the files to `${EVETEST_COLLECT_ARTIFACTS}/<test-name>/coverage/<device-name>/`.

Because Go names counter files as `covcounters.<hash>.<pid>.<nanotime>`, all
collections for a device accumulate in the same directory without conflicts.

#### Building EVE with coverage

```bash
# Build coverage-instrumented pillar first (required):
make COVER=y pkg/pillar

# Then build the eve image.
make COVER=y eve
```

#### Running with coverage collection

```bash
EVETEST_COLLECT_ARTIFACTS=/tmp/evetest-artifacts \
EVETEST_COLLECT_COVERAGE=true \
    make evetest NAME=TestDHCPIPv4Only
```

Coverage files land in
`${EVETEST_COLLECT_ARTIFACTS}/TestDHCPIPv4Only-<timestamp>/coverage/edge-dev/`.

#### Merging and viewing results

After the test, merge all counter files with the Go toolchain and convert to a
human-readable HTML report:

```bash
COVDIR=${EVETEST_COLLECT_ARTIFACTS}/<testname>-<timestamp>/coverage/<device-name>

# Merge all counter files into a single dataset
mkdir -p /tmp/merged-coverage
go tool covdata merge -i "$COVDIR" -o /tmp/merged-coverage

# Show per-package coverage percentages
go tool covdata percent -i /tmp/merged-coverage

# Convert to the legacy text profile format
go tool covdata textfmt -i /tmp/merged-coverage -o /tmp/coverage.txt

# Show overall total coverage
go tool cover -func=/tmp/coverage.txt | tail -1

# Open an HTML report in the browser
go tool cover -html=/tmp/coverage.txt
```

To merge across all sub-tests and all devices, use `find` to collect every per-device
directory that lives under any `coverage/` tree:

```bash
mkdir -p /tmp/merged-coverage
go tool covdata merge \
    -i "$(find ${EVETEST_COLLECT_ARTIFACTS} -path '*/coverage/*' -type d | paste -sd,)" \
    -o /tmp/merged-coverage
```

The `-path '*/coverage/*'` pattern matches directories one level below any `coverage/`
directory, which are the per-device subdirectories.

### Debugging with Pause

**Pause on failure** -- when a test fails, the environment stays up for inspection:

```bash
EVETEST_PAUSE_ON_FAILURE=true make evetest NAME=TestDHCPIPv4Only

# In another terminal:
evetest status            # see what happened
evetest eve ssh           # SSH into the EVE device
evetest eve logs -f       # tail logs
evetest continue          # let the test tear down
# or
evetest exit              # tear down and exit immediately
```

**Pause on checkpoint** -- stop at a specific point in the test:

```bash
EVETEST_PAUSE_ON_CHECKPOINT=config-applied \
    make evetest NAME=TestBootstrapWithLastResort

# In another terminal:
evetest eve config        # inspect the submitted config
evetest eve info          # check device status
evetest continue          # resume the test
# or
evetest continue --until setup-done  # resume until a different checkpoint
```

## Command Line Interface

The CLI provides runtime interaction with a running evetest instance. It communicates
via gRPC with the evetest container.

Install it on your host:

```bash
make install-cli
```

Or use it from inside the container (`docker exec -it evetest-<API-port> bash`).

### Running Several Tests in Parallel

`make evetest` accepts several comma-separated names, or none at all, which runs every
test suite. Each test then runs as its own instance (container) with its own API port,
and `EVETEST_PARALLEL` limits how many run at the same time (default `1`, i.e. one
after another):

```bash
EVETEST_PARALLEL=3 make evetest NAME=TestA,TestB,TestC
EVETEST_PARALLEL=4 make evetest                  # all test suites
```

A container started by `make` (the orchestrator) starts and watches the instances.
Its output depends on `EVETEST_UI`:

| `EVETEST_UI` | Output |
|--------------|--------|
| `dashboard` | One screen with a table of the instances and a full-screen output view of the selected one. Default on a terminal |
| `tmux` | One tmux session, the instances in tiled panes of a single window |
| `prefixed` | Output of all instances interleaved, each line prefixed with the test name |
| `plain` | Only starts, results and, for a failed test, the end of its output. Default when not on a terminal, e.g. when started by a script or an AI agent, or with `nohup` on a remote host |

The full output of every test is also written to `~/.evetest/runs/<run-id>/<test>.log`
(and the usual artifacts are collected as with a single test). The directories of earlier
runs, whose orchestrator is no longer running and which nothing has written to for
5 minutes, are removed when a new run starts, so copy the logs you want to keep, or
collect artifacts. A summary table closes the run, and `make` exits non-zero if any test failed.
With `EVETEST_FAIL_FAST=true` the first failure cancels the tests still running or queued.

#### Dashboard UI

`EVETEST_UI=dashboard`, the default on a terminal. A single screen, not a terminal multiplexer:
a table with one row per test (state, time, last line of output), and a full-screen scrollable
view of the output of the selected test. A running test shows what it is doing: `paused
(checkpoint ...)` or `paused (test failed)` when paused. Tests are controlled from the same
screen, with no prefix key. It stays open after the last test finishes, until `q`, and then the
summary is left in the terminal. A rerun reads the files under `tests/`, `netmodels/` and `matchers/`
afresh (they are mounted from the checkout), so edits made since the previous run are picked up. The
framework code (the evetest root package, `broker/`, ...) and the SDN are baked into the images, so
to pick up changes to them, build the images of the new sources first, unless they are published (`make -C evetest build-container`
and `build-sdn-container`) and enter their versions (`make -C evetest version` and `sdn-version` print them)
in the rerun prompt.
A rerun pulls images which are not local, like `make evetest`, and is refused if that fails; it does not build.

| Key | Action |
|-----|--------|
| `up` / `down` / `j` / `k`, `1`-`9` | Select a test (scroll, in the output view) |
| `enter` / `esc` | Show the output of the selected test / back to the table |
| `pgup` / `pgdn`, `g` / `G` | Scroll the output; top / follow the end |
| `s` | Open an ssh session to the EVE device of the selected test; a test with several devices asks which one first (leave the session with `exit`; a failed ssh waits for Enter so its error can be read) |
| `c` | Resume the selected test if it is paused (`evetest continue`) |
| `x` | Stop the selected test gracefully; a queued test is cancelled instead, so that it does not run (`r` queues it again) |
| `r` | Rerun the selected test, once it is done (passed, failed or stopped). It first asks which evetest and SDN image versions to use (`enter` keeps those of the previous run, `esc` cancels). The test then goes back to the queue; its output continues in the output view below a divider, and the log of each run is kept in a file of its own (`<test>.2.log`, ...) |
| `q` / `Ctrl-c` | Stop all tests (asks first); pressed again while stopping, kills them |

Unlike the tmux UI below, the dashboard has no panes, so a test cannot read the keyboard directly, and
there is no scrollback outside the output view; on the other hand it needs nothing but the
orchestrator, and shows every test's state at a glance, also for many tests.

#### tmux UI

`EVETEST_UI=tmux`. Each instance runs in the foreground of its own pane, so it takes keyboard input
as when run alone (e.g. to resume a paused test), has scrollback and can be zoomed.
The pane border shows the test, its API port and its state. When a test fails, its pane
moves to a window of its own (`FAILED <test>`), so its output stays on screen while the
remaining tests continue. The pane of a test which passed closes right away (its output is in
its log file). The first window (`orchestrator`) lists what happened and, at the end, the summary
with a reminder of where to find the output of each test (the `FAILED <test>` windows, the log
files). The status line shows how many tests are running, queued, passed and failed. The session
stays open after the last test finishes, until it is closed.

The tmux prefix key is `Ctrl-a` (change it with `EVETEST_TMUX_PREFIX`, e.g. `C-b`),
which differs from tmux's default so as not to clash with a tmux you run the make in.
Mouse support is on (click a pane to focus it). Useful keys, after the prefix:

| Keys | Action |
|------|--------|
| `Q` | Close the session; asks first while tests are still running, which are then stopped gracefully |
| `X` | Stop all tests gracefully |
| arrow keys / `o` / `;` | Select the pane above, below, left or right / the next pane / the previous pane (or click a pane); the selected pane gets your keystrokes |
| `q` and a number | Show the pane numbers, then select that pane |
| `e` / `%` | Open a shell for the `evetest` CLI below / to the right of the selected test (`exit` closes it) |
| `z` | Zoom the current pane in or out |
| `n` / `p` / `0`-`9` | Next / previous / numbered window (the orchestrator and failed tests) |
| `[` | Scrollback and search of the pane, with `PgUp`/`PgDn`/arrows and `/` (`q` leaves); the mouse wheel scrolls a pane as well |

Detaching is disabled: closing the session stops the run.

A test's pane runs the test, so it cannot take commands. To use the `evetest` CLI for a
test, select its pane and press `Ctrl-a e`: a shell opens below it (`Ctrl-a %` opens it to the
right instead), set up for that test. `evetest status`, `evetest eve ssh` and the like work in it
without `-i` (add `-d <device>` when the test has several EVE devices). Its border says
`<test>: evetest CLI shell`, so it is not mistaken for the test. Type `exit` to close it.

#### Other UIs and stopping instances

With the `prefixed` and `plain` UIs, Ctrl-C stops all instances gracefully (they clean up
their VMs); a second Ctrl-C kills them. They do not forward keyboard input to the instances,
so a paused test is resumed with `evetest -i <test> continue` (or `exit`).

With any UI, instances which outlive the orchestrator can be stopped with
`evetest stop --all`. A test stopped from outside is reported as cancelled (its container
exits with code 143 or 130).

You can also interact with any instance with the CLI from another terminal as described
below, for example `EVETEST_PAUSE_ON_FAILURE=true` combined with `evetest -i TestB eve ssh`.

### Running Several Instances Manually

Each single-test `make evetest` runs one instance (container) on its own API port. To run
several at once by hand, start each in its own terminal with a different `EVETEST_API_PORT`:

```bash
make evetest NAME=networking/dpc                          # port 50021 (default)
EVETEST_API_PORT=50022 make evetest NAME=apps/lps         # port 50022
```

The CLI finds running instances by itself, there is no need to know their ports:

```bash
evetest instances         # list running instances (alias: ps); * marks this terminal's choice
evetest use lps           # use this instance in the current terminal (name, unique part of it,
                          # port or number from the list); without argument: choose from a menu
evetest status            # talks to the chosen instance
evetest -i dpc eve ssh    # one-off override with --instance / -i (or EVETEST_INSTANCE=dpc)
evetest logs -f           # follow the container output of the instance
evetest stop              # stop the instance gracefully (--all: every instance)
evetest use --clear       # forget the choice
```

The CLI picks the instance in this order: `--instance`, `EVETEST_INSTANCE`, an explicitly
set `EVETEST_API_PORT`/`EVETEST_API_ADDRESS`, the instance chosen with `evetest use` in
this terminal, the only running instance, and finally, if several are running, an
interactive menu (whose choice is remembered like `evetest use`).

The choice made by `evetest use` is remembered per terminal session (a window or tmux
pane), not globally. It is not remembered when there is no terminal (scripts); use
`--instance` there, or set the variable in the shell with
`eval "$(evetest use --env <instance>)"`.

Instances register themselves in `~/.evetest/instances/` while running. Remote use
(`EVETEST_API_ADDRESS`, below) is not affected: the registry only describes instances
on the local host.

The CLI can also be used from a **remote machine** (e.g. a developer's laptop while
the test runs inside a self-hosted CI runner). Set `EVETEST_API_ADDRESS` to the IP
or hostname of the machine running the evetest container, and `EVETEST_API_PORT` if
a non-default port is used:

```bash
export EVETEST_API_ADDRESS=192.168.1.50   # IP of the machine running evetest
export EVETEST_API_PORT=50021             # omit if using the default

evetest status
evetest eve ssh
evetest eve console
```

All CLI commands work in remote mode, including interactive ones (`ssh`, `scp`,
`console`, `portfwd`), which are tunneled over the gRPC connection, thus no additional
ports need to be reachable.

### Shell Auto-Completion

```bash
# bash
evetest completion bash > evetest-completion.bash
sudo mv evetest-completion.bash /etc/bash_completion.d/evetest

# zsh
evetest completion zsh > ~/.zsh/completions/_evetest

# fish
evetest completion fish > ~/.config/fish/completions/evetest.fish
```

### Test Control

```bash
evetest status                          # current test status
evetest continue                        # resume a paused test
evetest continue --until <checkpoint>   # resume until a specific checkpoint
evetest exit                            # tear down and exit
```

### EVE Device Commands

All EVE commands accept `--devicename <name>` (defaults to the first device).

```bash
evetest eve info [-f]                   # device info (follow with -f)
evetest eve metrics [-f]                # device metrics
evetest eve logs [-f]                   # device logs
evetest eve config                      # get current device config
evetest eve console-output              # full console/boot log

evetest eve app-info <app> [-f]         # application info
evetest eve app-metrics <app> [-f]      # application metrics
evetest eve app-logs <app> [-f]         # application logs
evetest eve flow-logs <app> [-f]        # application flow logs
evetest eve ni-info <ni> [-f]           # network instance info
evetest eve ni-metrics <ni> [-f]        # network instance metrics

evetest eve ssh [command...]            # SSH into EVE device
evetest eve scp --from-device src dst   # copy files from EVE
evetest eve scp --to-device src dst     # copy files to EVE
evetest eve console                     # enter interactive console (telnet)
evetest eve collect-info                # collect diagnostic tarball
evetest eve kubectl [kubectl-args...]   # interact with K3s running on EVE-k

evetest eve hard-reboot                 # hard reboot
evetest eve soft-reboot                 # soft reboot
```

### SDN Commands

```bash
evetest sdn status                      # SDN status and config errors
evetest sdn net-model                   # current network model
evetest sdn graph                       # config graph (Graphviz dot)
evetest sdn logs                        # stream SDN logs
evetest sdn ssh [command...]            # SSH into SDN VM
```

### Cluster Commands

```bash
evetest cluster info [-f]               # Kubernetes cluster info
evetest cluster metrics [-f]            # Kubernetes cluster metrics
```

### Broker Commands

These talk to the evetest-broker at `EVETEST_BROKER_ADDRESS`:`EVETEST_BROKER_PORT`
directly and need no running test.

```bash
evetest broker status [--json]          # broker version, image uploads, client sessions
```

`status` lists the EVE image uploads claimed with `evetest broker image claim-upload`
(see below), with the claimer's address, host and, in GitHub Actions, run, job and
runner, and whether the upload has started or the claimer is still fetching the
image, and every client session: the client's address and host (`make evetest`
passes the host name in `EVETEST_CLIENT_HOSTNAME`), the GitHub Actions run, job and
runner when the client runs in CI, the test it is running, the broker operation in
progress for it (e.g. `SetupDevices`, or `Close` while a finished session's devices
are torn down), and its devices with their VMs and images. It also shows the host
running the devices, as reported by the provider (e.g. the Proxmox node): CPUs and
load, available memory and swap, how many VMs run there and how much memory they are
assigned, and the free space of the storages the devices use.

The `image` commands stage an EVE image built by a workflow run on the broker once
per host, no matter how many suite jobs need it. CI does not use them; it copies
the image to a registry the brokers pull from instead (see "Registry for PR images"
in [CI-CD.md](../docs/CI-CD.md#registry-for-pr-images)):

```bash
# Exits 0 and prints a ticket if this job has to provide the image; exits 10 if the broker
# has it. While another job is uploading it, waits, and takes over if that job fails.
TICKET=$(evetest broker image claim-upload --repo evebuild/pr --version <version> --hypervisor kvm)
# A `docker save` archive tagged <repo>:<version>-kvm-amd64; the ticket says which image it is.
evetest broker image upload --ticket "$TICKET" eve-kvm-amd64-generic.tar
evetest broker image release-claim --ticket "$TICKET"   # give the claim up after a failed download
```

A claim lapses after 60 minutes if the upload does not start (time to fetch the
image) and after 10 minutes without upload progress once it runs, so a job that
died cannot block the others for long. A test that needs the image on the
runner's own Docker (an EVE upgrade target) loads it from the broker when it
cannot pull it; a broker that does not have the image yet pulls it first.

## Configuration

All configuration is done through environment variables; there are no configuration files.
The framework provides sensible defaults; you only need to set variables when you want
non-default behavior.

### Essential Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_NAME` | Test or suite name to run (**required**) | -- |
| `EVETEST_OUTPUT_FORMAT` | `go test` output format: `json` (machine-readable, for `gotestfmt`) or `quiet` (compact, no `-v`); default is verbose (`-v`). **Do not combine `quiet` with `EVETEST_PAUSE_ON_FAILURE` or `EVETEST_PAUSE_ON_CHECKPOINT`** — without `-v`, `go test` buffers all output until the test completes, so a pause appears frozen with no visible output. | -- |
| `EVETEST_EVE_VERSION` | EVE version to test | current repo HEAD |
| `EVETEST_EVE_LIVE_IMAGE` | **How** EVE's bits reach a device: `true` delivers the artifacts `make live` wrote under `EVETEST_EVE_DIST_DIR`, unset/`false` uses an EVE container image. A boolean only -- **which** build to run is `EVETEST_EVE_VERSION`'s business, so this takes no path, and a non-boolean value is an error. See [Testing a Local EVE Build](#testing-a-local-eve-build) | `false` |
| `EVETEST_EVE_DIST_DIR` | EVE build output directory whose `<arch>/<version>/` subdirectories (and the `<arch>/current` symlink) hold the local builds. Must be an absolute path (the harness runs inside a container). Set automatically by `make evetest` when a local `dist/` directory exists | -- |
| `EVETEST_EVE_FIRMWARE_DIR` | Overrides firmware discovery for a local live image, which otherwise looks for `OVMF*.fd` in `installer/firmware` next to the resolved qcow2, and for network-boot devices, which otherwise take the firmware of the EVE image. Must be readable by the broker, e.g. under `~/.evetest` | -- |
| `EVETEST_NETBOOT_SIGNER` | Secure Boot signer image (`tools/secureboot/sign.sh` builds it) run on the `installer_net` bundle of network-boot devices, so that they PXE boot and install under firmware Secure Boot. Needs `EVETEST_NETBOOT_SIGNING_KEYS` | -- |
| `EVETEST_NETBOOT_SIGNING_KEYS` | Host directory with the signer's keys (`tools/secureboot/sign-image.sh` lists the layout). Mounted read-only into the signer. Use lab keys only: the bundle's config is signed on every run | -- |
| `EVETEST_PREFERRED_ARCH` | Preferred CPU architecture (`amd64`, `arm64`) | `amd64` |
| `EVETEST_LOG_LEVEL` | Framework log level (`debug`, `info`, `warn`) | `info` |
| `EVETEST_COLOR_OUTPUT` | Colorize framework log output with ANSI escape codes (`true`/`false`) | auto: enabled only when stdout is a terminal, disabled when piped or redirected |
| `EVETEST_COLLECT_ARTIFACTS` | Host path for artifacts (logs, collect-info) | -- |
| `EVETEST_COLLECT_COVERAGE` | Collect Go coverage profiles (requires `EVETEST_COLLECT_ARTIFACTS` and EVE built with `COVER=y`) | `false` |
| `EVETEST_REGISTRY_MIRROR_DOCKER` | Pull-through cache URL(s) for docker.io — one or more comma-separated `[scheme://]host:port[/path]` (IPv6 hosts bracketed, e.g. `http://[fd11::5]:5000`); see `RequireIPv6OnlyRegistryMirrors` | -- |
| `EVETEST_REGISTRY_MIRROR_GHCR` | Pull-through cache URL(s) for ghcr.io | -- |
| `EVETEST_REGISTRY_MIRROR_QUAY` | Pull-through cache URL(s) for quay.io | -- |
| `EVETEST_REGISTRY_MIRROR_K8S` | Pull-through cache URL(s) for registry.k8s.io | -- |
| `EVETEST_REGISTRY_MIRROR_GCR` | Pull-through cache URL(s) for gcr.io | -- |
| `EVETEST_REGISTRY_MIRROR_MCR` | Pull-through cache URL(s) for mcr.microsoft.com | -- |

### Debugging Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_PAUSE_ON_FAILURE` | Pause when a test fails | `false` |
| `EVETEST_PAUSE_ON_CHECKPOINT` | Pause at the named checkpoint | -- |
| `EVETEST_PAUSE_LIMIT` | Maximum time in seconds to stay paused at a checkpoint or on a failure; after that the test resumes as if `evetest continue` was run (`0` = wait indefinitely) | `0` |
| `EVETEST_SUITE_MAX_FAILURES` | Max failures before aborting suite (`-1` = unlimited) | `1` |
| `EVETEST_RESTART_ONLY_FAILED` | Skip suite subtests that already passed in a previous run (requires `EVETEST_COLLECT_ARTIFACTS`); see [Rerunning Only Failed Subtests](#rerunning-only-failed-subtests) | `false` |
| `EVETEST_CONTROLLER_FAULTS` | Run the controller behind a proxy which a test can tell to answer, delay or drop selected device requests (`ArmControllerFault`). Off by default, except that tests which arm faults ask for it themselves (`evetest.WithControllerFaults()`), so nothing needs setting to run them; an explicit `true` turns it on for every test and `false` turns it off for all, which makes the fault tests skip. With no fault armed the proxy forwards everything unchanged, but it terminates TLS and re-originates the request, so it stays out of the path unless a test needs it. | `false` |
| `EVETEST_PARALLEL` | Maximum number of instances running at the same time when `make evetest` runs several tests; see [Running Several Tests in Parallel](#running-several-tests-in-parallel) | `1` |
| `EVETEST_FAIL_FAST` | In a multi-test run, cancel the other tests once one fails | `false` |
| `EVETEST_UI` | Output mode of a multi-test run: `tmux`, `dashboard`, `prefixed` or `plain` | `dashboard` on a terminal, else `plain` |
| `EVETEST_TMUX_PREFIX` | Prefix key of the tmux session of the `tmux` UI | `C-a` |

### Deployment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_BROKER_ADDRESS` | Broker IP (unset = embedded broker) | -- |
| `EVETEST_BROKER_PORT` | Broker gRPC port | `50221` |
| `EVETEST_CLIENT_HOSTNAME` | Host name reported to the broker (see `evetest broker status`) | set by `make evetest` |
| `EVETEST_BROKER_DEVICE_PROVIDER` | `qemu`, `libvirt`, or `proxmox` | `libvirt` |
| `EVETEST_API_PORT` | gRPC API port exposed by evetest container | `50021` |
| `EVETEST_API_ADDRESS` | IP/hostname of the machine running the evetest container, used by the CLI to connect remotely (unset = `localhost`) | -- |

When running multiple evetests in parallel on the same host, each test must use
a different `EVETEST_API_PORT` to avoid port conflicts. The `evetest` CLI finds
local instances on its own (see [Running Several Instances](#running-several-instances-manually)).
Only when running the CLI against an instance on a remote machine, set
`EVETEST_API_PORT` and/or `EVETEST_API_ADDRESS` in the same terminal session beforehand.

### Version Overrides

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_ORG` | Docker Hub organization for evetest and evetest-broker images | `lfedge` |
| `EVETEST_EVE_REPO` | EVE image repository | `lfedge/eve` |
| `EVETEST_ADAM_VERSION` | Adam controller version *(build-time only, see note below)* | `0.0.89` |
| `EVETEST_SDN_VERSION` | SDN emulator image tag | content hash of `sdn/` (`make sdn-version`) |

> **`EVETEST_ADAM_VERSION` requires evetest container rebuild.** Unlike the other
> variables above, Adam's binary is baked into the evetest image at build time
> (`Dockerfile.evetest` copies it in from `lfedge/adam:$EVETEST_ADAM_VERSION`);
> the evetest image tag is a hash of the evetest sources, so it does not encode
> which Adam version is inside. Setting `EVETEST_ADAM_VERSION` as a runtime environment
> variable before `make evetest` has **no effect** on which Adam binary actually runs.
> To test against a different (e.g. custom-built) Adam version, rebuild the image first:
> `make build-container EVETEST_ADAM_VERSION=<version>`, then run tests as usual
> against that locally-built image.
>
> **If the Adam image was built locally** (e.g. `docker build -t lfedge/adam:<version> .`
> in your own `adam` checkout) rather than pulled from a registry, the build may fail
> with `failed to resolve source metadata for docker.io/lfedge/adam:<version>: not found`
> even though `docker images` shows it present. This happens when your active `docker
> buildx` builder uses the `docker-container` driver, which runs in its own isolated
> BuildKit instance with no visibility into the host's local image store (`docker buildx
> ls` shows which driver is active). Work around it by pointing this one build at the
> `default` builder (which shares the host's Docker image store), without changing your
> global default: `BUILDX_BUILDER=default make build-container EVETEST_ADAM_VERSION=<version>`.

### Broker Variables (for distributed mode)

These are read by `evetest-broker` itself, not the evetest container -- set them in the
broker's own environment (`make libvirt-run-broker-container`, or the Proxmox broker
VM's `/etc/evetest/broker.env`, written by the [Proxmox broker
installer](deploy/proxmox/README.md)). Which ones apply depends on
`EVETEST_BROKER_DEVICE_PROVIDER`.

Common to every provider:

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_BROKER_IMAGE_DIR` | VM image storage directory | `$HOME/.evetest` (all-in-one / qemu provider), `/home/eve-broker/images` (libvirt provider; created and configured by `make libvirt-setup-broker-user`), `/root/.evetest/images` (proxmox provider; set by the Proxmox broker installer) |
| `EVETEST_SDN_UPLINK_IPV4_SUBNET` | IPv4 subnet for SDN uplink | `192.168.170.0/24` |
| `EVETEST_SDN_UPLINK_IPV6_SUBNET` | IPv6 subnet for SDN uplink | `fd11:778b:03dd:2222::/64` |
| `EVETEST_BROKER_PROXY_CA_CHAIN` | Proxy CA certificate chain file | -- |
| `EVETEST_BROKER_MAX_CLIENTS` | Max concurrent evetest clients the broker will accept; new connections are rejected with an error once this many are already connected (reconnects of existing clients are never blocked) | `-1` (unlimited) |
| `EVETEST_BROKER_DOCKER_IMAGE_RETENTION` | How long, in minutes, an unused, evetest-managed Docker image (one the broker itself pulled or built) is kept before the broker's periodic cleanup removes it | `10080` (7 days) |
| `EVETEST_BROKER_DOCKER_DISK_USAGE_THRESHOLD` | Disk usage percent (on the filesystem backing Docker's storage) at or above which the broker aggressively evicts the oldest unused, evetest-managed Docker images, regardless of the retention setting above -- but only while free space is also below `EVETEST_BROKER_DOCKER_MIN_FREE_GIB` | `80` |
| `EVETEST_BROKER_DOCKER_MIN_FREE_GIB` | Free-space floor, in GiB, on the filesystem backing Docker's storage. Aggressive Docker image eviction needs **both** usage at or above `EVETEST_BROKER_DOCKER_DISK_USAGE_THRESHOLD` **and** free space below this floor, so a big disk that is merely over the percentage is left alone. Keep it larger than `EVETEST_BROKER_TEMPLATE_MIN_FREE_GIB` so Docker images are evicted before templates. `0` disables the floor (percentage-only eviction) | `150` |
| `EVETEST_BROKER_TEMPLATE_RETENTION` | How long, in minutes, an unused EVE disk-image template (see [The EVE Image Template Cache](#the-eve-image-template-cache)) is kept before the broker's periodic cleanup removes it. Deliberately generous, since templates let consecutive runs against the same EVE version skip the image build entirely; zero or negative disables age-based eviction, but disk-usage-based eviction still applies regardless. A template still backing a live VM is never removed regardless of this value | `10080` (7 days) |
| `EVETEST_BROKER_TEMPLATE_DISK_USAGE_THRESHOLD` | Disk usage percent (on the filesystem backing the broker's image directory) at or above which the broker evicts the oldest unreferenced EVE image templates, regardless of the retention setting above -- but only while free space is also below `EVETEST_BROKER_TEMPLATE_MIN_FREE_GIB`. Deliberately higher than `EVETEST_BROKER_DOCKER_DISK_USAGE_THRESHOLD`: broker hosts routinely idle above 80%, so an 80% threshold would evict every unreferenced template on every pass and the cache would never stay warm; templates are also the wrong thing to give up first -- one is 1-2 GB, where the Docker image store is tens of GB | `90` |
| `EVETEST_BROKER_TEMPLATE_MIN_FREE_GIB` | Free-space floor, in GiB, on the filesystem backing the broker's image directory. Template eviction under disk pressure needs **both** usage at or above `EVETEST_BROKER_TEMPLATE_DISK_USAGE_THRESHOLD` **and** free space below this floor: on a 3 TB disk at 90% about 300 GB is still free, which is no reason to evict every template. `0` disables the floor (percentage-only eviction) | `100` |
| `EVETEST_BROKER_PPROF_PORT` | Port for the broker's `net/http/pprof` debug endpoint (listens on all interfaces); `0` disables it | `0` (disabled) |
| `EVETEST_BROKER_QEMU_DISK_CACHE` | QEMU cache mode of the EVE devices' disks, qemu provider only: `writeback`, `writethrough`, `none`, `directsync` or `unsafe`. `unsafe` ignores the guests' flushes, which speeds up fsync-heavy workloads such as etcd in a cluster test on a busy host; a disk may be left corrupt if the host crashes. Off by default; see [QEMU Disk Cache Mode](#qemu-disk-cache-mode) | empty (QEMU's default, `writeback`) |

**Disk-pressure eviction floors.** Existing deployments that set only the percentage
variables now also get the 100 GiB (templates) and 150 GiB (Docker) free-space floors, so
on large disks eviction happens less often than before; set
`EVETEST_BROKER_TEMPLATE_MIN_FREE_GIB=0` / `EVETEST_BROKER_DOCKER_MIN_FREE_GIB=0` to
restore the old percentage-only behaviour. The Proxmox broker installer template exposes
only the Docker percentage, so those hosts get the default floors. The floor is compared
against the space *available* to unprivileged users (`statfs` `f_bavail`).

**`libvirt` provider only:**

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_BROKER_LIBVIRT_URI` | Libvirt connection URI (not yet configurable -- the provider always uses this value) | `qemu:///system` |

**`proxmox` provider only** (see [deploy/proxmox/README.md](deploy/proxmox/README.md)
for the full setup guide; in normal use these are generated for you by the Proxmox
broker installer, not set by hand):

| Variable | Description | Default |
|----------|-------------|---------|
| `EVETEST_BROKER_PROXMOX_API_URL` | Proxmox VE REST API base URL, e.g. `https://192.168.1.50:8006/api2/json` | -- (required) |
| `EVETEST_BROKER_PROXMOX_PASSWORD` | Password for the `root@pam` Proxmox user. Must be the literal `root@pam` account, not an API token -- Proxmox hardcodes some VM options (`hookscript`, `args`) as settable only by a real `root@pam` session regardless of a token's ACLs | -- (required) |
| `EVETEST_BROKER_PROXMOX_NODE` | Proxmox node name to create VMs on | auto-detected on a single-node install; required for multi-node clusters |
| `EVETEST_BROKER_PROXMOX_STORAGE` | Proxmox storage ID used for VM disks, e.g. `local-lvm` | -- (required) |
| `EVETEST_BROKER_PROXMOX_IMPORT_STORAGE` | Proxmox storage ID (with the `import` content type enabled) that VM disk images are uploaded to before being imported into VM disk storage | `local` |
| `EVETEST_BROKER_PROXMOX_TLS_SKIP_VERIFY` | Disable TLS certificate verification for the Proxmox API connection (useful with the default self-signed PVE certificate) | `false` |

### QEMU Disk Cache Mode

`EVETEST_BROKER_QEMU_DISK_CACHE` is off by default for every test and every test run:
the EVE devices' disks use QEMU's own default cache mode, `writeback`. It is an opt-in
for slow or busy test hosts, where the guests' disk flushes become slow host fsyncs.
In a cluster test, etcd then misses its deadlines, k3s restarts, and the cluster does
not form within the test's timeout. With `unsafe`, QEMU ignores those flushes.

`unsafe` only skips the host's sync of the image files to its own disk: a guest flush
still writes QEMU's cached data to the host kernel. So a disk can only be lost when
the test host crashes, and the devices' disks are always discarded: they hold no data
to keep, and after a host crash the tests are run again on new disks anyway. Killing
QEMU, as a test's hard power-off may, loses no more than with the default: only the
writes the guest had not flushed, as on real hardware.

The setting belongs to a run, not to a test:

- In all-in-one mode, set it in the environment of `make evetest`. It applies to every
  device of every test in that run.
- In distributed mode, set it in the broker's own environment. It applies to every run
  that broker serves, until the broker is restarted without it.

No test sets it, and a test must pass with the default. A test whose result depends on
the cache mode is a bug in that test.

`none` and `directsync` open the disk images with `O_DIRECT`, which some filesystems,
such as tmpfs, do not support. With the broker's image directory on one of those, the
devices fail to power on.

## Deployment Modes

### All-in-One Mode

In all-in-one mode, everything runs within a single Docker container: the test runner,
Adam controller, an embedded broker, and all VMs (EVE + SDN) are created using QEMU
inside the container.

This is the default mode when `EVETEST_BROKER_ADDRESS` is not set.

![All-in-One evetest setup](pics/evetest-all-in-one.png)

```bash
make evetest NAME=TestDHCPIPv4Only
```

The container is started with `NET_ADMIN` capability and access to the Docker socket.
`/dev/kvm` is passed through when available (on Linux with KVM support; not available
on macOS, where Docker Desktop's Linux VM does not support nested virtualization).
Without KVM, QEMU falls back to TCG software emulation.
The embedded broker uses QEMU directly to start and manage EVE and SDN VMs.
The checkout's `eve-tools/bpftrace-compiler` is mounted read-only at
`/eve-tools/bpftrace-compiler`, with its linuxkit cache and its cache of compiled
scripts persisted under `~/.linuxkit/cache` and
`~/.evetest/bpftrace-compiler-cache`, for tests that compile a bpftrace script
for the device's kernel (see `TestVGAPassthroughNoHostAccess`).

Best for:

- Local development on laptops
- Learning the framework and experimenting with tests
- Quick iteration during test development
- Scenarios where you don't have access to a remote hypervisor

Requires nested virtualization support.

### Distributed Mode

In distributed mode, the evetest container runs on one machine (a CI runner or your
laptop) while the broker runs on a separate, (typically more powerful) hypervisor server.
EVE VMs run directly on the host hypervisor, avoiding nested virtualization
(which would occur in All-in-One Mode when executed inside a virtualized CI runner).

The broker uses a device provider (`libvirt` or `proxmox`; see [Broker
(`evetest-broker`)](#broker-evetest-broker) below) to create VMs and acts as a tunnel
proxy, forwarding IP packets between the evetest container and the SDN VM. From the
test's perspective, this is transparent -- the same test code works in both modes.

![Distributed evetest setup](pics/evetest-distributed.png)

With the **libvirt** provider, the broker runs as a container on the hypervisor host
itself:

```bash
# One-time setup on the hypervisor server:
sudo make libvirt-setup-broker-user
make libvirt-run-broker-container

# On the runner/laptop (192.168.1.100 is example of the server IP address):
EVETEST_BROKER_ADDRESS=192.168.1.100 make evetest NAME=TestDHCPIPv4Only
```

With the **proxmox** provider, the broker instead runs inside a VM on the Proxmox
host, talking to the Proxmox API to create/manage EVE and SDN VMs -- see
[deploy/proxmox/README.md](deploy/proxmox/README.md) for the installer that sets this
up end to end (no manual broker setup step; it prints the `EVETEST_BROKER_ADDRESS` to
use once ready).

Best for:

- CI/CD pipelines (small runners, powerful hypervisors)
- Multiple developers/CI jobs sharing the same hypervisor infrastructure
- Resource-intensive tests (multi-device, cluster testing)

Multiple evetest instances can connect to the same broker concurrently. The broker
tracks resources per client and ensures isolation between concurrent tests.

Example: Running Evetest on a CI Server

![Continuous integration server example](pics/evetest-ci-server.png)

## Architecture

EVETest consists of several components that communicate over gRPC:

### EVETest Container

The container is the execution environment where tests run. Inside it you'll find:

- The **Go test binary** executing your test code
- The **[Adam controller](https://github.com/lf-edge/adam)** -- EVE's open-source
  controller implementation
- The **evetest CLI** for interactive debugging (if you prefer not to install it directly
  on your host)
- Optionally, an **embedded broker** (in all-in-one mode)

The container has the evetest framework and its dependencies baked in. Only
`evetest/tests/` and `evetest/netmodels` are mounted at runtime (allowing live test
edits without rebuilding the image). Optionally, `/artifacts` is mounted for collecting
outputs. It runs with `NET_ADMIN` capability for network configuration and tunnel
management.

Running tests inside a container ensures a consistent, isolated, and reproducible
environment. All dependencies (including QEMU) are encapsulated within the container,
eliminating version mismatch problems and preventing interference with the host system.

### Broker (`evetest-broker`)

The broker is the resource management and hypervisor abstraction layer. It translates
test requirements ("I need an EVE device with 4GB RAM and 2 network interfaces") into
actual VMs on a hypervisor.

Device management is implemented through a **provider interface**, allowing different
hypervisor backends to be plugged in and enabling future implementations for additional
platforms.

The broker currently supports the following **device providers**:

- **QEMU** — direct QEMU invocation, used in all-in-one mode
- **libvirt** — uses libvirt APIs, used in distributed mode; the broker runs as a
  container on the hypervisor host (see `make libvirt-setup-broker-user` /
  `make libvirt-run-broker-container` above). Requires CGO, which is only
  enabled for a **native** broker build (build host arch == target arch) --
  building `make build-broker-container` directly on an amd64 or arm64 host
  gets full libvirt support either way. The **published** arm64 broker image
  is *cross-compiled* from an amd64 CI runner, so it is built with
  `CGO_ENABLED=0` and falls back to a stub that returns an error if the
  libvirt provider is selected (see the note on `make build-broker-container`
  below)
- **proxmox** — uses the Proxmox VE REST API, used in distributed mode; the broker
  itself runs inside a VM on the Proxmox host, set up end to end by the installer in
  [deploy/proxmox/README.md](deploy/proxmox/README.md)

It manages the VM lifecycle (create, power on/off, reboot, destroy), caches EVE images
for reuse across tests, and acts as a tunnel proxy forwarding IP packets between the
evetest container and the SDN VM. This tunneling allows the evetest container to operate
without direct network connectivity to the VMs -- it only needs access to the broker.

#### The EVE Image Template Cache

Building an EVE image used to mean one full container build per device -- roughly 4
minutes and 2 GB of I/O -- run serially, even though most of that work (unpacking the
container, laying out the disk) does not depend on anything device-specific like the
onboarding certificate. The broker now builds a **configuration-independent template**
once per distinct (docker image content ID, disk size, installer flag, arch) and reuses
it across every device and every test run that matches:

- Templates are cached under `$EVETEST_BROKER_IMAGE_DIR/templates/<key>/`, keyed by
  content rather than by EVE version string, so identical image content built under a
  different tag still hits the cache.
- Each device gets its own qcow2 copy-on-write overlay backed by the template's disk,
  with that device's own 5 MiB FAT config partition written into the overlay's CONFIG
  partition -- the template itself is never modified.
- Templates are reference-counted: one currently backing a live VM is never deleted,
  regardless of age or disk pressure.
- An image-directory-wide `flock` guards template creation and eviction, so two brokers
  sharing the same `EVETEST_BROKER_IMAGE_DIR` cannot destroy each other's state.
- Unreferenced templates are evicted by age (`EVETEST_BROKER_TEMPLATE_RETENTION`) and by
  disk pressure (`EVETEST_BROKER_TEMPLATE_DISK_USAGE_THRESHOLD` together with the
  `EVETEST_BROKER_TEMPLATE_MIN_FREE_GIB` floor), mirroring the existing
  Docker image cleanup.

Every provider uses the cache; they differ only in how a device's disk is derived from a
template. `libvirt` and `qemu` use **overlays**, since both attach local image files
directly. `proxmox` uses a **standalone copy**: it uploads each device's disk to the PVE
node, where a backing file would not exist. A live-image template is deliberately keyed
without the disk size, so the per-device disk -- overlay or copy -- is grown to the
requested size instead.

With the `proxmox` provider that copy is what the broker uploads, so the per-device cost
there is one full-size copy plus the upload to the node, against a ~4-minute container
build per device before.

With the `qemu` provider the broker lives inside the short-lived evetest container, so
its 30-minute cleanup loop would rarely tick before the container exits. There the sweep
runs once at broker startup instead -- same age and disk-pressure rules, same variables.

### SDN (Software Defined Network)

The SDN is a lightweight LinuxKit-based VM that models physical network infrastructure
in software. It provides the network environment that EVE devices connect to.

Tests define a declarative **network model** specifying the topology: ports, bridges,
bonds, VLANs, DHCP servers, DNS servers, firewalls, HTTP proxies, SCEP servers, and
802.1X authentication. The SDN applies this model using standard Linux networking tools
(bridges, namespaces, iptables, dnsmasq, hostapd, etc.) and provides a realistic
environment for network testing.

The SDN is implemented as a VM (rather than a container) because it needs multiple
network namespaces for complex topologies and L2 connectivity with EVE VMs.

For a detailed description of the SDN architecture, network model reference, predefined
models, CLI commands, and build instructions, see [sdn/README.md](sdn/README.md).

### EVETest CLI

A Cobra-based command-line tool for interacting with running test instances. It
communicates with the evetest container via gRPC and provides commands for inspecting
device state, viewing logs, SSH access, console access, and test flow control.

The CLI can run inside the container or on the host. Remote access commands
(`ssh`, `scp`, `console`) work transparently regardless of deployment mode -- the
framework handles tunnel and proxy setup automatically.

### Adam Controller

Adam is EVE's open-source controller implementation. It runs inside the evetest
container and handles device onboarding, configuration distribution, and collection
of device info, metrics, and logs. Tests interact with EVE devices through Adam,
and the framework subscribes to Adam's data streams to keep device state up to date.

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make list-tests` | List all available tests and test suites with their configurable parameters |
| `make evetest` | Run a test (requires `NAME=...`) |
| `make version` / `make sdn-version` | Print the image tag (content hash of the sources) of the evetest and broker images / of the SDN image; see [Image Tags](#image-tags) |
| `make build-container` | Build the evetest container; set `DOCKER_PLATFORM=linux/<arch>` to cross-compile for a different architecture (Go build stage runs natively on the host, no QEMU emulation); use `DOCKER_TARGET=push` to publish to a registry instead of loading locally |
| `make build-broker-container` | Build broker Docker image only; set `DOCKER_PLATFORM=linux/<arch>` to cross-compile for a different architecture (Go build stage runs natively on the host, no QEMU emulation); CGO (and therefore the libvirt provider) is only enabled when `DOCKER_PLATFORM` matches the build host's own arch -- e.g. building on an arm64 host with the default `DOCKER_PLATFORM` gets full libvirt support, but cross-compiling to a *different* arch than the host (as CI does to publish the arm64 image from an amd64 runner) sets `CGO_ENABLED=0` and drops libvirt (qemu and proxmox providers are unaffected either way); use `DOCKER_TARGET=push` to publish to a registry instead of loading locally |
| `make build-sdn-container` | Build SDN VM container (requires linuxkit, with the `LINUXKIT` variable pointing to the binary); set `DOCKER_PLATFORM=linux/<arch>` to cross-compile for a different architecture (Go build stage runs natively on the host, no QEMU emulation); use `DOCKER_TARGET=push` to publish to a registry instead of loading locally |
| `make build-test-apps` | Build all test apps under `testapps/` by invoking each app's `build` target; supports the same `DOCKER_PLATFORM`, `DOCKER_TARGET`, and `EVETEST_ORG` variables |
| `make install-cli` | Install the `evetest` CLI binary |
| `make proto` | Regenerate protobuf Go code from `.proto` files (Docker-based) |
| `make libvirt-setup-broker-user` | One-time setup for the libvirt broker (requires sudo) |
| `make libvirt-run-broker-container` | Start the broker container for the libvirt provider (distributed mode) |
| `make proxmox-broker-installer` | Assemble the self-contained Proxmox broker installer script (see [deploy/proxmox/README.md](deploy/proxmox/README.md)) |

## Advanced Host Setup

### Pull-Through Cache (Registry Mirror)

By default, EVE pulls container images directly from the upstream registries
(docker.io, ghcr.io, quay.io, etc.). This can be slow or fail due to rate limits,
especially in CI environments or when running many tests. The `EVETEST_REGISTRY_MIRROR_*`
variables route image pulls for specific registries through a local pull-through cache.

Each variable accepts a full mirror URL including scheme and, if needed, a path
(e.g. a Harbor proxy-cache project): `[scheme://]host:port[/path]`.

> **proxmox provider:** none of the manual setup below is needed. Pass
> `--with-oci-registry-mirrors` to the [Proxmox broker
> installer](deploy/proxmox/README.md) and it runs its own pull-through cache
> containers on the broker VM and sends their addresses to every evetest client
> automatically -- no `EVETEST_REGISTRY_MIRROR_*` variables to set by hand. Set one of
> them yourself only to override a specific registry's mirror.

The mirror is applied in two places automatically:

- Application docker-datastore config: EVE is configured to pull app images from the
  per-registry mirror URL instead of the upstream registry. This applies to any registry
  that has a mirror configured.
- Containerd mirror config: for kubevirt devices, per-registry `hosts.toml` files are
  written under `/etc/containerd/certs.d/` inside the kube container before containerd
  starts, and `config_path` is added to `/etc/containerd/config-k3s.toml`. EVE's K3s
  setup uses an externally-managed containerd (not K3s-managed), so K3s's own
  `registries.yaml` is ineffective; configuring containerd directly is the correct
  approach. Only registries that have a mirror configured get a `hosts.toml` entry.
  This is a temporary solution until EVE is enhanced to allow configuring a registry
  mirror for K3s/containerd through device config.

#### Deploying Docker Registry as a Docker Hub Mirror

The official `registry:2` image can act as a pull-through cache for Docker Hub.
It is lightweight and requires no additional setup beyond a single `docker run`.

```bash
docker run -d --restart=always --name docker-hub-mirror \
  -p 5000:5000 \
  -e REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io \
  -e REGISTRY_PROXY_USERNAME=<your-dockerhub-username> \
  -e REGISTRY_PROXY_PASSWORD=<your-dockerhub-token> \
  registry:2
```

Replace `<your-dockerhub-username>` and `<your-dockerhub-token>` with a Docker Hub
personal access token (create one at hub.docker.com → Account Settings → Personal
Access Tokens). Credentials are required to avoid Docker Hub rate limits.

Run evetest with only the docker.io mirror set:

```bash
HOST_IP=$(ip route get 8.8.8.8 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}')
EVETEST_REGISTRY_MIRROR_DOCKER=http://$HOST_IP:5000 make evetest NAME=MyTest
```

To check what images have been cached so far:

```bash
curl http://$HOST_IP:5000/v2/_catalog
```

> **Note:** `registry:2` only mirrors one upstream registry per instance. For other
> registries (ghcr.io, quay.io, etc.) use Harbor (see below) or separate instances
> on different ports.

#### Deploying Harbor as a Local Pull-Through Cache

[Harbor](https://goharbor.io) is an OCI-compliant registry that supports pull-through
proxy caching. The steps below deploy it locally using its Docker Compose installer.

1. Download and extract the installer

   ```bash
   wget https://github.com/goharbor/harbor/releases/latest/download/harbor-online-installer-v2.15.0.tgz
   tar xzvf harbor-online-installer-v2.15.0.tgz
   cd harbor
   ```

   Replace `v2.15.0` with the latest release from the
   [Harbor releases page](https://github.com/goharbor/harbor/releases).

2. Find your host IP

   Use the host's LAN IP so both the evetest container and EVE VMs can reach Harbor:

   ```bash
   # IP used for outbound traffic (reliable on most setups)
   HOST_IP=$(ip route get 8.8.8.8 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}')
   echo $HOST_IP
   ```

3. Configure Harbor

   ```bash
   cp harbor.yml.tmpl harbor.yml
   ```

   Edit `harbor.yml`:

   - Set `hostname` to `$HOST_IP`
   - Comment out the `https:` block entirely (for a simple HTTP-only internal deployment)
   - Set a strong `harbor_admin_password`

   ```yaml
   hostname: 192.168.1.100        # replace with your $HOST_IP

   # https:                       # comment out for HTTP-only
   #   port: 443
   #   certificate: ...
   #   private_key: ...

   harbor_admin_password: MySecretPassword
   ```

4. Install and start Harbor

   ```bash
   sudo ./install.sh
   ```

   Harbor is now accessible at `http://$HOST_IP`.

5. Configure proxy cache projects in Harbor

   For each upstream registry you want to mirror, create a proxy cache project in Harbor's
   UI (`http://$HOST_IP` → Projects → New Project → check "Proxy Cache"):

   | Project name            | Registry endpoint |
   |-------------------------|---|
   | `docker-io-proxy`       | `https://hub.docker.com` |
   | `ghcr-io-proxy`         | `https://ghcr.io` |
   | `quay-io-proxy`         | `https://quay.io` |
   | `registry-k8s-io-proxy` | `https://registry.k8s.io` |
   | `gcr-io-proxy`          | `https://gcr.io` |
   |  `mcr-proxy`            | `https://mcr.microsoft.com` |

   For each one:

   - Go to **Administration → Registries → New Endpoint**, enter the endpoint URL, and save.
   - Go to **Projects → New Project**, check **Proxy Cache**, select the endpoint.
   - Set the project **Access Level** to **Public** so containerd can pull without authentication.

6. Run evetest with the mirror

   ```bash
   EVETEST_REGISTRY_MIRROR_DOCKER=http://$HOST_IP:80/docker-io-proxy \
   EVETEST_REGISTRY_MIRROR_GHCR=http://$HOST_IP:80/ghcr-io-proxy \
   EVETEST_REGISTRY_MIRROR_QUAY=http://$HOST_IP:80/quay-io-proxy \
   EVETEST_REGISTRY_MIRROR_K8S=http://$HOST_IP:80/registry-k8s-io-proxy \
   EVETEST_REGISTRY_MIRROR_GCR=http://$HOST_IP:80/gcr-io-proxy \
   EVETEST_REGISTRY_MIRROR_MCR=http://$HOST_IP:80/mcr-proxy \
   make evetest NAME=MyTest
   ```

   Each value includes the `http://` scheme and the Harbor project path.
   Only the registries you need to mirror must be set; the others pull directly
   from their origin.

> **Note:** For app image pulls (docker-datastore config), the scheme is stripped before
> being passed to EVE — EVE's `docker://` FQDN prefix is a registry-type marker, not a
> transport scheme. If the mirror requires authentication, add its credentials to your
> Docker credential store on the host so the evetest container can read and forward them
> to EVE.

### NetworkManager Interference (libvirt provider)

In the distributed deployment mode, you must prevent NetworkManager (if present) from
managing the xconnect bridges created by libvirt provider. This configuration must be
applied on the host running the broker; it is **not required** on the test-runner host
system or in the all-in-one deployment mode.

```bash
sudo vim /etc/NetworkManager/conf.d/99-evetest-unmanaged.conf
```

```ini
[device-evetest-xconnect-unmanaged]
match-device=interface-name:evetest-x-*
managed=0
```

These bridges are created to interconnect EVE VMs with the SDN VM and must not be managed
by the host.

```bash
sudo systemctl restart NetworkManager
```

### Docker Bridge MTU vs. a Lower-MTU Network Path

In distributed deployment mode, traffic between the evetest container and the broker
travels over whatever network path connects the two hosts. If that path has a lower
MTU than Docker's default bridge MTU (1500) -- e.g. a VPN tunnel between the
test-runner host and the broker's network -- large gRPC responses can silently stall:
TCP segments sized for the full 1500-byte MTU get dropped on the lower-MTU link, and if
the path also blocks the ICMP "Fragmentation Needed" messages that would normally let
TCP discover and adapt to the real path MTU (common behind corporate firewalls), the
same oversized segment gets retransmitted and dropped repeatedly until the connection
is eventually reset. Symptom: a test fails partway through a long-running RPC (e.g.
`BuildImage`) with `rpc error: code = Unavailable desc = error reading from server:
... connection reset by peer`, even though small messages (including gRPC keepalive
pings) keep flowing fine right up until the failure.

Check for a mismatch:

```bash
ip link show <vpn-interface>   # e.g. ppp0, tun0, wg0
ip link show docker0
```

If the VPN/tunnel interface's MTU is lower than `docker0`'s (1500), lower Docker's
bridge MTU to match (or a little under) it in `/etc/docker/daemon.json`:

```json
{
    "mtu": 1400
}
```

Then restart Docker (`sudo systemctl restart docker`) and recreate any evetest
containers/networks -- this only affects the default bridge and networks created
afterward, not ones already running.

### Enabling IPv6 Connectivity Tests

In all-in-one deployment mode, IPv6 connectivity between EVE devices and the controller
works out of the box and does not require any special host setup, even if the host system
itself does not have IPv6 connectivity.

However, tests that require IPv6 Internet access
(`RequireInternetConnectivity{RequireIPv6: true}`) will be skipped if the host
does not have IPv6 connectivity.

> **proxmox provider:** the steps below don't apply -- IPv6 for the SDN uplink is
> provided by Proxmox's own SDN zone (DHCPv6 + SNAT), not by Docker/host NAT66. The
> [Proxmox broker installer](deploy/proxmox/README.md) sets this up automatically as
> part of creating the `evu` uplink VNet; see that doc's Prerequisites section for the
> (different) host-level IPv6 requirements specific to Proxmox SDN.

For tests requiring IPv6 Internet access, you must also:

1. **Enable IPv6 in Docker** -- all-in-one mode only, skip for distributed modes:

   ```bash
   # Add to the docker daemon config (generate subnet using https://unique-local-ipv6.com/):
   cat /etc/docker/daemon.json
   {
       "ipv6": true,
       "fixed-cidr-v6": "fdbd:e2c4:bec9:8249::/64"
   }
   # Then restart docker daemon:
   sudo systemctl restart docker
   ```

2. **Enable IPv6 forwarding and NAT66 on the host** -- needed for all-in-one mode and
   for distributed mode with the libvirt provider (there, apply this on the host
   running libvirt, not the host running the evetest container):

   ```bash
   sudo sysctl -w net.ipv6.conf.all.forwarding=1
   sudo modprobe ip6table_nat
   sudo ip6tables -t nat -A POSTROUTING -o <egress-interface> -j MASQUERADE
   ```

   Replace `<egress-interface>` with the host interface used for external connectivity.

## Contributing

### Directory Structure

```text
evetest/
├── broker/             # Broker binary (VM lifecycle, tunnel proxy)
│   └── provider/       # Device provider implementations (QEMU, libvirt, Proxmox)
├── cli/                # evetest CLI binary
├── constants/          # Shared constants and Viper config
├── controller/         # Adam controller client (Go wrapper around Adam REST API)
├── grpcapi/
│   ├── proto/          # Protobuf service definitions (broker.proto, sdn.proto, ...)
│   ├── go/             # Generated Go code (do not edit manually)
│   └── eve-api/        # git submodule: lf-edge/eve-api (pinned; proto/ used for imports)
├── logger/             # Logging utilities
├── protobuilder/       # Helpers for building protobuf config messages
├── sdn/
│   └── vm/             # SDN agent (separate Go module, built into LinuxKit VM)
│       └── pkg/configitems/  # Network config item implementations
├── tests/              # Integration tests (mounted into container at runtime)
│   ├── networking/     # Network-related tests and test suites
│   ├── cluster/        # Kubernetes cluster tests
│   └── lps/            # Local Profile Server tests
├── netmodels/          # Reusable network model definitions for tests (mounted into container at runtime)
├── utils/              # Shared utilities (crypto, networking, etc.)
├── content-hash.sh     # Computes the image tags (content hashes of the sources)
├── Makefile
├── Dockerfile.evetest  # Evetest container image
└── Dockerfile.broker   # Broker container image
```

### Go Modules

The project consists of two Go modules:

| Module | Path | Description |
|--------|------|-------------|
| `github.com/lf-edge/eve/evetest` | `evetest/` | Main framework (harness, EdgeDevice API, gRPC server, broker, CLI) and integration tests |
| `github.com/lf-edge/eve/evetest/sdn/vm` | `evetest/sdn/vm/` | SDN agent built into the LinuxKit VM |

**Dependency graph:**

```text
evetest  ◀──depends on──  sdn/vm
(tests are packaged within the evetest module)
```

When you change dependencies, run `go mod tidy` in the affected module's directory.

### Image Tags

There are no version files to bump. The Docker image tags are content hashes of the
sources baked into each image, computed by `evetest/content-hash.sh` from the working
tree (committed, modified and untracked files, but not git-ignored ones; Markdown files
are ignored). A given tag therefore always contains exactly the sources it was hashed
from, and a published image is never overwritten with different content.

| Command | Tag of | Hashed sources |
|---------|--------|----------------|
| `make version` | `lfedge/evetest` and `lfedge/evetest-broker` | `evetest/` except `tests/`, `netmodels/`, `matchers/`, `testapps/`, `sdn/`, `deploy/` and the `eve-api` submodule |
| `make sdn-version` | `lfedge/evetest-sdn` | `evetest/sdn/` except `pics/` |

`make evetest` expects the images with these tags: for each it uses the local one, else
tries to pull it, else builds it. The SDN image is not checked when
`EVETEST_SDN_VERSION` is set. With a remote broker (`EVETEST_BROKER_ADDRESS`) the local
SDN image is still ensured: the broker pulls the image itself, and only if that fails
(e.g. the image was built from an unmerged change) does the harness push the local copy to it.
CI (`publish-evetest.yml`) publishes the images of `master` under the same tags.

Changes to tests (`evetest/tests/`) do not change the tag, because tests are compiled
inside the container at runtime from the mounted source. A `go.mod` change does, which
keeps the module cache baked into the image current.

Every edit of the framework or SDN sources yields a new tag and thus a new local image;
remove the stale ones with `docker image prune -a` or by tag.

### Manual Steps After Changes

Images are rebuilt automatically by `make evetest` (see [Image Tags](#image-tags)).
Only these steps are not automatic:

- **gRPC API** (`grpcapi/proto/`): regenerate the Go code with `make proto`.
- **eve-api submodule** (`grpcapi/eve-api/`): check out the desired commit
  (`git -C grpcapi/eve-api checkout <commit>`), `git add grpcapi/eve-api` from within
  `evetest/`, then run `make proto`.
- **CLI** (`cli/`): `make install-cli` to update the `evetest` binary on the host (the
  copy inside the container is rebuilt automatically).
- **Shared packages used by `sdn/vm`** (`constants/`, `utils/`, `grpcapi/`): `sdn/vm`
  imports them as a pinned Go module version, so bump that version in
  `sdn/vm/go.mod` (and run `go mod tidy` there) for the SDN image to pick up the change.
