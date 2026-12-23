#!/bin/sh

# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

# Writes the host CDI spec for the NVIDIA GPUs bound to the nvidia driver.
# nv-init.sh runs it at boot; domainmgr runs it, from
# /opt/vendor/nvidia/host-devices-changed.d/, after GPUs moved between nvidia
# and vfio-pci (adapter usage Shared or Dedicated), so the spec lists exactly
# the GPUs pods can get.

VENDOR=/opt/vendor/nvidia
export PATH="${VENDOR}/bin:${PATH}"

# The NVIDIA tools are glibc binaries; see nv-init.sh.
GLIBC_LIBRARY_PATH="${VENDOR}/dist/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu"
NVML_TIMEOUT=${NVML_TIMEOUT:-120}

nvml() {
    timeout -k 10 "${NVML_TIMEOUT}" env LD_LIBRARY_PATH="${GLIBC_LIBRARY_PATH}" "$@"
}

driver_of() {
    basename "$(readlink "$1/driver" 2>/dev/null)" 2>/dev/null
}

[ -d /sys/module/nvidia ] || exit 0


# No GPU on nvidia: no spec, so nothing offers a GPU pods cannot get.
gpus_on_nvidia() {
    for d in /sys/bus/pci/devices/*; do
        [ "$(cat "$d/vendor" 2>/dev/null)" = "0x10de" ] || continue
        case "$(cat "$d/class" 2>/dev/null)" in 0x03*) ;; *) continue ;; esac
        [ "$(driver_of "$d")" = nvidia ] && return 0
    done
    return 1
}

# CDI spec.
#
# --driver-root is what makes the spec usable by an ordinary workload container.
# EVE stages the driver userland under /opt/vendor/nvidia/dist rather than at /,
# and nvidia-ctk derives each mount's containerPath by stripping the driver root
# from its hostPath. Without it, containerPath == hostPath and everything lands
# in the container at /opt/vendor/nvidia/... - libraries still resolve, because
# the update-ldcache hook is pointed at that directory, but nvidia-smi is not on
# PATH and nothing else finds the stack where it conventionally lives.
#
# --dev-root=/ because only the userland is relocated; the device nodes
# nv-init.sh creates above live at the real /dev. It defaults to --driver-root.
#
#   --nvidia-cdi-hook-path  embeds the hook path containerd will invoke
#   --ldconfig-path         embeds the glibc ldconfig the update-ldcache hook runs
#                           against the container rootfs (Alpine's musl ldconfig
#                           cannot write a glibc ld.so.cache)
#
# Both of those stay host paths under the driver-root rewrite, which is correct:
# runc execs them on the host, not inside the container.
#
# Note --library-search-path is deliberately absent: it only applies to CSV
# (Jetson) discovery mode, so in nvml mode it is silently ignored.
#
# /run is a tmpfs, so a spec written there does not survive a reboot. The
# authoritative copy therefore lives under /persist and is restored into /run/cdi,
# regenerating only when the fingerprint below changes. That is the
# "generate once, persist, re-trigger on inventory change"
# behaviour the design calls for; writing only to /run would silently regenerate
# on every boot instead.
CDI_RUN=/run/cdi/nvidia.yaml
CDI_STORE=/persist/nvidia/cdi
CDI_CACHE="${CDI_STORE}/nvidia.yaml"
CDI_FP="${CDI_STORE}/fingerprint"

# Bump whenever the nvidia-ctk invocation below changes in a way that alters the
# generated spec. It is part of the fingerprint so an in-place EVE update
# regenerates instead of restoring a spec built by the previous recipe - the
# driver version and PCI inventory alone do not change across such an update.
CDI_RECIPE=2

# The recipe, the driver version, the kernel, and every NVIDIA PCI device
# present with the driver it is bound to. Changing any of them invalidates the
# cached spec: a driver bump moves the library paths, adding or removing a GPU,
# or moving one between nvidia and vfio-pci, changes the device list the spec
# enumerates (and a GPU that binds again can get another /dev/nvidiaN), and the kernel decides which device nodes exist at all -- a kernel
# built without nvidia-drm creates no /dev/dri/card* or /dev/dri/render* nodes
# for the GPU.
# Without the kernel here, moving between such kernels at the same driver
# version restores a spec naming nodes that no longer exist, and every pod
# requesting a GPU fails at start with "failed to stat CDI host device".
cdi_fingerprint() {
    echo "recipe ${CDI_RECIPE}"
    cat /sys/module/nvidia/version 2>/dev/null
    echo "kernel $(uname -r)"
    for d in /sys/bus/pci/devices/*; do
        [ "$(cat "$d/vendor" 2>/dev/null)" = "0x10de" ] || continue
        echo "${d##*/} $(cat "$d/device" 2>/dev/null) $(driver_of "$d")"
    done
}

mkdir -p /run/cdi
if ! gpus_on_nvidia; then
    rm -f "${CDI_RUN}"
    echo "nvidia-dgpu: no GPU bound to nvidia; no CDI spec"
    exit 0
fi
FP=$(cdi_fingerprint | sha256sum | awk '{print $1}')

if [ -f "${CDI_CACHE}" ] && [ "$(cat "${CDI_FP}" 2>/dev/null)" = "${FP}" ]; then
    echo "nvidia-dgpu: restoring cached CDI spec (inventory unchanged)"
    cp "${CDI_CACHE}" "${CDI_RUN}"
else
    echo "nvidia-dgpu: generating CDI spec at ${CDI_RUN}"
    if nvml "${VENDOR}/bin/nvidia-ctk" cdi generate \
        --mode=nvml \
        --driver-root="${VENDOR}/dist" \
        --dev-root=/ \
        --nvidia-cdi-hook-path="${VENDOR}/bin/nvidia-cdi-hook" \
        --ldconfig-path="${VENDOR}/bin/ldconfig-glibc" \
        --output="${CDI_RUN}"; then

        # Surface anything discovered outside the paths EVE can actually serve,
        # rather than silently shipping a spec that fails at container start.
        BAD=$(grep -oE 'hostPath: .*' "${CDI_RUN}" 2>/dev/null \
              | awk '{print $2}' \
              | grep -vE "^(${VENDOR}/|/dev/|/lib/firmware/)" || true)
        if [ -n "${BAD}" ]; then
            echo "nvidia-dgpu: warning: CDI spec references unexpected host paths:"
            echo "${BAD}" | sed 's/^/nvidia-dgpu:   /'
        fi

        mkdir -p "${CDI_STORE}"
        cp "${CDI_RUN}" "${CDI_CACHE}" && echo "${FP}" > "${CDI_FP}" \
            && echo "nvidia-dgpu: cached CDI spec under ${CDI_STORE}" \
            || echo "nvidia-dgpu: warning: could not cache CDI spec under ${CDI_STORE}"
    else
        # A timed-out generate can leave a partial spec behind.
        rm -f "${CDI_RUN}"
        echo "nvidia-dgpu: warning: nvidia-ctk cdi generate failed or timed out"
    fi
fi
