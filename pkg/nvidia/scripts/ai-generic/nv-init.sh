#!/bin/sh

# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

# Executed by pillar from /opt/vendor/nvidia/init.d/ to bring up the NVIDIA
# x86 dGPU stack (compute, utility, NVDEC/NVENC video). Headless: no
# display/OpenGL support (see Dockerfile and README.md for why
# nvidia_modeset/nvidia_drm and the GL stack are excluded).

VENDOR=/opt/vendor/nvidia

# This script is executed from pillar, so put the vendor tools first on PATH,
# same pattern as pkg/nvidia's nv-init.sh for the /hostfs case.
export PATH="${VENDOR}/bin:${PATH}"

# The NVIDIA tools are glibc binaries. Their libraries are the vendor tree and
# the host's glibc, which images/modifiers/platform/ai-generic/ai-generic.yq
# bind-mounts into pillar at /lib/x86_64-linux-gnu. pillar's own
# /etc/ld.so.cache is musl's, so the glibc loader needs the path spelled out -
# for those tools only, because musl's loader reads LD_LIBRARY_PATH too.
GLIBC_LIBRARY_PATH="${VENDOR}/dist/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu"

# Bound on each NVML call below (nvidia-smi, nvidia-ctk). device-steps.sh runs
# this script synchronously before zedagent and nim start, so a GPU that wedges
# driver initialisation must not keep the device from reaching its controller.
# Generous, because the first NVML session initialises every GPU, GSP firmware
# included.
NVML_TIMEOUT=${NVML_TIMEOUT:-120}

# Runs an NVIDIA tool with its libraries, bounded by NVML_TIMEOUT.
nvml() {
    timeout -k 10 "${NVML_TIMEOUT}" env LD_LIBRARY_PATH="${GLIBC_LIBRARY_PATH}" "$@"
}

echo "nvidia-dgpu: loading kernel modules"

# Compute-only build: only nvidia and nvidia_uvm are loaded, never
# nvidia_modeset or nvidia_drm (those belong to the display/KMS stack we
# deliberately don't ship). nvidia.ko refuses to load without an NVIDIA GPU,
# which a node may simply not have, and everything below needs it - so stop
# here rather than spend the NVML calls, and their timeouts, on nothing.
modprobe nvidia 2>/dev/null
if [ ! -d /sys/module/nvidia ]; then
    echo "nvidia-dgpu: nvidia module not loaded (no NVIDIA GPU, or the driver rejected it); nothing to configure"
    exit 0
fi

if ! modprobe nvidia_uvm 2>/dev/null; then
    echo "nvidia-dgpu: warning: modprobe nvidia_uvm failed"
fi

# The kernel module comes with eve-kernel and this userland with
# pkg/nvidia, and they must be the same driver release. NVML refuses a
# mismatch ("Driver/library version mismatch"), so nothing below could work,
# and a cached CDI spec - keyed on the module's version - could name libraries
# this userland does not have. Say so plainly and stop.
KMOD_VERSION=$(cat /sys/module/nvidia/version 2>/dev/null)
USER_VERSION=
for lib in "${VENDOR}"/dist/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.*.*; do
    [ -e "${lib}" ] && USER_VERSION=${lib##*/libnvidia-ml.so.}
done
if [ -n "${KMOD_VERSION}" ] && [ "${KMOD_VERSION}" != "${USER_VERSION}" ]; then
    echo "nvidia-dgpu: error: kernel module ${KMOD_VERSION} does not match userland ${USER_VERSION:-(no libnvidia-ml)}; GPU left unconfigured - eve-kernel and pkg/nvidia must ship the same driver version"
    exit 1
fi

# Device nodes come from nvidia-smi below. 71-nvidia.rules is installed for
# what else it does: runtime power management of the GPU's audio and USB
# functions. Its RUN+= lines fail harmlessly - they modprobe nvidia-modeset and
# nvidia-drm, which this compute-only build does not have, and call
# /sbin/ub-device-create, which EVE does not have (the deb's copy needs
# libpciaccess.so.0, which is not shipped).
if [ -d "${VENDOR}/etc/udev/rules.d" ]; then
    mkdir -p /run/udev/rules.d
    cp "${VENDOR}"/etc/udev/rules.d/* /run/udev/rules.d/ 2>/dev/null || true
    udevadm control --reload 2>/dev/null || true
    # Replay add events for NVIDIA PCI functions only, so unrelated hardware is
    # not re-triggered. udevd is persistent on EVE
    # (pkg/udev/etc/init.d/008-udevd starts it with --daemon), so a reload plus
    # a scoped trigger is sufficient.
    udevadm trigger --subsystem-match=pci --attr-match=vendor=0x10de --action=add 2>/dev/null || true
    udevadm settle -t 10 2>/dev/null || true
fi

# nvidia-smi creates the full set of nodes (/dev/nvidia0, nvidiactl, nvidia-uvm,
# nvidia-uvm-tools, nvidia-caps/*) as a side effect of enumerating the GPU as
# root, and it is already shipped here; there is no nvidia-modprobe and no
# usable ub-device-create (see above). A failure here is a warning, not fatal.
if [ ! -e /dev/nvidia0 ]; then
    echo "nvidia-dgpu: no /dev/nvidia0, creating device nodes via nvidia-smi"
    nvml "${VENDOR}/bin/nvidia-smi" -L
    rc=$?
    if [ "${rc}" = 124 ]; then
        echo "nvidia-dgpu: warning: nvidia-smi timed out after ${NVML_TIMEOUT}s"
    elif [ "${rc}" != 0 ]; then
        echo "nvidia-dgpu: warning: nvidia-smi failed (rc ${rc})"
    fi
fi

# CDI spec: nv-cdi.sh writes it, here at boot and from domainmgr whenever a
# GPU moves between nvidia and vfio-pci.
NVML_TIMEOUT="${NVML_TIMEOUT}" "${VENDOR}/host-devices-changed.d/nv-cdi.sh"

echo "nvidia-dgpu: init complete"
