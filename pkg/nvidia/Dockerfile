# syntax=docker/dockerfile-upstream:1.5.0-rc2-labs

# Copyright (c) 2024 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

ARG PLATFORM=generic

FROM lfedge/eve-alpine:baaf760745e9195ab7785673983a7d9d51586166 AS build-base
ENV BUILD_PKGS="autoconf automake bash build-base coreutils gettext git glib-dev libtool libmd-dev m4 ncurses-dev tar xz-dev yq zstd-dev dpkg"

RUN eve-alpine-deploy.sh

# Set EVE_PLATFORM
ARG PLATFORM
ENV EVE_PLATFORM=$PLATFORM

# Setup git to apply patches
RUN git config --global user.email 'builder@projecteve.dev' && \
    git config --global user.name 'Project EVE'

# Jetpack tarballs
ENV JETSON_JP5=https://developer.nvidia.com/downloads/embedded/l4t/r35_release_v5.0/release/jetson_linux_r35.5.0_aarch64.tbz2
ENV JETSON_JP6=https://developer.nvidia.com/downloads/embedded/l4t/r36_release_v5.0/release/Jetson_Linux_r36.5.0_aarch64.tbz2
ENV JETSON_JP7=https://developer.nvidia.com/downloads/embedded/L4T/r38_Release_v4.0/release/Jetson_Linux_R38.4.0_aarch64.tbz2

# Default NVIDIA distro version
ENV NVIDIA_LINUX=${JETSON_JP5}
ENV NVIDIA_VER=jp5

# This is an arm64 (only) package, nothing to do for other architectures
FROM build-base AS amd64-generic
FROM build-base AS amd64-nvidia-jp5
FROM build-base AS amd64-nvidia-jp6
FROM build-base AS amd64-nvidia-jp7
FROM build-base AS amd64-nvidia-gb
FROM build-base AS riscv64-generic
FROM build-base AS riscv64-nvidia-jp5
FROM build-base AS riscv64-nvidia-jp6
FROM build-base AS riscv64-nvidia-jp7
FROM build-base AS riscv64-nvidia-gb

FROM build-base AS arm64-nvidia-jp5
ENV NVIDIA_LINUX=${JETSON_JP5}
ENV NVIDIA_VER=jp5
# hadolint ignore=DL3020
ADD ${NVIDIA_LINUX} /nvidia_linux.tbz2

FROM build-base AS arm64-nvidia-jp6
ENV NVIDIA_LINUX=${JETSON_JP6}
ENV NVIDIA_VER=jp6
# hadolint ignore=DL3020
ADD ${NVIDIA_LINUX} /nvidia_linux.tbz2

FROM build-base AS arm64-nvidia-jp7
ENV NVIDIA_LINUX=${JETSON_JP7}
ENV NVIDIA_VER=jp7
# hadolint ignore=DL3020
ADD ${NVIDIA_LINUX} /nvidia_linux.tbz2

FROM build-base AS arm64-nvidia-gb
ENV NVIDIA_VER=gb
ARG NVIDIA_DRIVER_BRANCH=595
ARG NVIDIA_DRIVER_RELEASE=595.99.02
ARG NVIDIA_DRIVER_VERSION=${NVIDIA_DRIVER_RELEASE}-0ubuntu0.24.04.1
# The build stage needs the release to name libnvidia-ml.so.<release>
ENV NVIDIA_DRIVER_RELEASE=${NVIDIA_DRIVER_RELEASE}

ADD --checksum=sha256:019c57177f8883ba5d2171289ee636b7e42a59da2a2573ab391d7f2012e25114 https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/sbsa/./libnvidia-egl-wayland1_1.1.21-1ubuntu1_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:d841cf27beff463731493b36080d4358a9b1dff864558a57c540d8b2c54c7035 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-cfg1-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:e382c427919c49ff25460bb3374359d78353ee3684237944b95e7c84dbcfd2ad http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-compute-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:72bcd909cf9ac00ad4ebe0726ccdfebf5f6e3c244aee0054504ab5b6a109e02e http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-decode-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:55532115f802a067344e83f2ed474d5ff7fb4e78c09d73c96928c8978f25fb42 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-encode-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:6935b922b0732586014fe7caa09676888e06d46b2f133dc6d58d651a8a929059 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-extra-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:f5826c87e609a64ee92ff16eda15f5021e649d98bb30352f354daffbfbad53b0 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-fbc1-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:20258be3c8b6a9a1460f08a2696a9da80d6f719266f6fda7da4d01b3daa05d09 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/libnvidia-gl-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:8954914bd57f002d2df2679a49494876b633a0fcc7cb691fd5b0766f6901e86f http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/nvidia-compute-utils-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:ff8be6f81920b4eae5f5f1c6d675ab51274bd66c63641a16c4bf75072b155c47 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/nvidia-firmware-${NVIDIA_DRIVER_BRANCH}-${NVIDIA_DRIVER_RELEASE}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:015f8d56737fb892b6a82e6958b7502bfbead6ac7fffbe0157e218e9d93469a7 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/nvidia-utils-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/
ADD --checksum=sha256:98affa6db7095a17738e0c8d165c9af6406aee9308cb6c462b3a040f87a685c0 http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH}/xserver-xorg-video-nvidia-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_arm64.deb /Linux_for_Tegra/nv_tegra/l4t_deb_packages/

FROM ${TARGETARCH}-${PLATFORM} AS build

RUN echo "${EVE_PLATFORM}" > /eve-platform

# Extract tarball (when needed)
WORKDIR /
RUN test -f /nvidia_linux.tbz2 && tar -xjf /nvidia_linux.tbz2 || true

# Build nvidia-ctk
ENV NVIDIA_CONTAINER_TOOLKIT_REV=v1.20.1
ADD --keep-git-dir=true https://github.com/NVIDIA/nvidia-container-toolkit.git#${NVIDIA_CONTAINER_TOOLKIT_REV} /nvct

WORKDIR /nvct

COPY patches/* /nvct
RUN for x in /nvct/*.patch; do \
        git am "$x" ; \
    done

RUN mkdir -p dist
RUN make cmd-nvidia-ctk && cp nvidia-ctk dist/
RUN make cmd-nvidia-cdi-hook && cp nvidia-cdi-hook dist/
RUN make cmd-nvidia-container-runtime && cp nvidia-container-runtime dist/
RUN make cmd-nvidia-container-runtime-hook && cp nvidia-container-runtime-hook dist/

# Build nvfanctrl
COPY nvfanctrl/ /nvfanctrl
WORKDIR /nvfanctrl
RUN make && mkdir -p dist/ && cp nvfanctrl dist/

# Get and extract ldconfig for glibc, this tool runs over the rootfs of the
# application container, like CUDA application containers (glibc based).
ADD http://ports.ubuntu.com/ubuntu-ports/pool/main/g/glibc/libc-bin_2.31-0ubuntu9_arm64.deb /
RUN mkdir -p /ldconfig-bin && \
    dpkg -x /libc-bin_2.31-0ubuntu9_arm64.deb /ldconfig && \
    cp /ldconfig/sbin/ldconfig.real /ldconfig-bin/ldconfig-glibc

# Register source-built / downloaded NVIDIA components in the APK DB, mandatory
# for them to be included in the SBOM.
RUN case "${NVIDIA_VER}" in \
        jp5) JL_VER=r35.5.0 ;; \
        jp6) JL_VER=r36.5.0 ;; \
        jp7) JL_VER=r38.4.0 ;; \
        *)   JL_VER="${NVIDIA_VER}" ;; \
    esac && \
    case "${NVIDIA_VER}" in \
        jp*) register-sbom-pkg.sh -n jetson-linux -v "${JL_VER}" -l proprietary -u https://developer.nvidia.com/embedded/jetson-linux -o /sbom-out ;; \
    esac && \
    register-sbom-pkg.sh -n nvidia-container-toolkit -v "${NVIDIA_CONTAINER_TOOLKIT_REV}" -l Apache-2.0 -u https://github.com/NVIDIA/nvidia-container-toolkit -o /sbom-out && \
    register-sbom-pkg.sh -n libc-bin -v 2.31-0ubuntu9 -l LGPL-2.1-or-later -u http://ports.ubuntu.com/ubuntu-ports/pool/main/g/glibc -o /sbom-out

# CDI Files
COPY cdi/${NVIDIA_VER} /cdi

# Copy udev rules
COPY udev/${NVIDIA_VER}/rules.d/* /rules.d/

# Copy scripts to processing CDI files and initialization
COPY scripts/*.sh /
COPY scripts/${NVIDIA_VER}/* /

# Process CDI files
WORKDIR /
RUN mkdir -p /ldconfig-bin /nvfanctrl/dist /nvct/dist /cdi /rootfs-dist /cdi-dist /rules.d && \
    mkdir -p /rootfs && \
    if [ -n "$(ls /cdi/* 2> /dev/null)" ]; then \
        for x in /cdi/*.yaml; do \
            OUTFILE=/cdi-dist/$(basename "$x") ; \
            /process-cdi.sh "$x" /rootfs /rootfs-dist &&  \
            yq '. | (.. | select(has("path")) | select(.path == "/usr/bin/nvidia-ctk")).path = "/opt/vendor/nvidia/bin/nvidia-ctk"' -i "$x" && \
            yq '. | (.. | select(has("path")) | select(.path == "/usr/bin/nvidia-cdi-hook")).path = "/opt/vendor/nvidia/bin/nvidia-cdi-hook"' -i "$x" && \
            yq '. | (.. | select(has("path")) | select(.path == "/usr/bin/nvidia-container-runtime")).path = "/opt/vendor/nvidia/bin/nvidia-container-runtime"' -i "$x" && \
            yq '. | (.. | select(has("path")) | select(.path == "/usr/bin/nvidia-container-runtime-hook")).path = "/opt/vendor/nvidia/bin/nvidia-container-runtime-hook"' -i "$x" && \
            /nvct/dist/nvidia-ctk cdi transform root --relative-to host \
                --from /usr --to /opt/vendor/nvidia/dist/usr --input "$x" | \
            /nvct/dist/nvidia-ctk cdi transform root --relative-to host \
                --from /etc --to /opt/vendor/nvidia/dist/etc | \
            /nvct/dist/nvidia-ctk cdi transform root --relative-to host \
                --from /lib --to /opt/vendor/nvidia/dist/lib --output "$OUTFILE" && \
            yq '. | (.. | select(has("args")) | select(.args[] == "update-ldcache")).args += ["--ldconfig-path", "/opt/vendor/nvidia/bin/ldconfig-glibc"]' -i "$OUTFILE" ; \
        done ; \
    fi

# Create libnvidia-ml.so.1 if doesn't exist
RUN if [ "${NVIDIA_VER}" = "gb" ] && \
       [ ! -f /rootfs-dist/usr/lib/aarch64-linux-gnu/libnvidia-ml.so.1 ]; then \
        cp /rootfs-dist/usr/lib/aarch64-linux-gnu/"libnvidia-ml.so.${NVIDIA_DRIVER_RELEASE}" \
           /rootfs-dist/usr/lib/aarch64-linux-gnu/libnvidia-ml.so.1 ; \
    fi

# GB10 and GB300 differ in the GPU's UUID, PCI address and DRM nodes, so the
# CDI device entries are generated at boot by nv-init.sh. Only the
# board-independent part of the spec ships, outside /etc/cdi, for nv-init.sh
# to complete into /run/cdi.
RUN mkdir -p /cdi-base && \
    if [ "${NVIDIA_VER}" = "gb" ]; then \
        yq 'del(.devices)' /cdi-dist/gb.yaml > /cdi-base/nvidia-base.yaml && \
        rm /cdi-dist/gb.yaml ; \
    fi

# Every deb that ships a file goes into the SBOM and ships its copyright file:
# NVIDIA's licence reaches recipients through those files (see ai-generic).
# /rootfs holds all the debs, extracted by process-cdi.sh.
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
WORKDIR /rootfs-dist
RUN find . ! -type d | sort > /shipped && \
    mkdir -p /Linux_for_Tegra/nv_tegra/l4t_deb_packages && \
    find /Linux_for_Tegra/nv_tegra/l4t_deb_packages -name '*.deb' | while IFS= read -r deb; do \
        files=$(dpkg-deb --fsys-tarfile "$deb" | tar -t) ; \
        [ -n "$(printf '%s\n' "$files" | grep -v '/$' | sort | comm -12 - /shipped)" ] || continue ; \
        name=$(dpkg-deb -f "$deb" Package) ; \
        src=$(dpkg-deb -f "$deb" Source) ; \
        doc="usr/share/doc/$name/copyright" ; \
        [ -s "/rootfs/$doc" ] || { echo "ERROR: no copyright file for $name" >&2 ; exit 1 ; } ; \
        mkdir -p "/rootfs-dist/${doc%/*}" && cp -L "/rootfs/$doc" "/rootfs-dist/$doc" ; \
        case "$name" in \
            nvidia-l4t-*) lic=proprietary; url=https://developer.nvidia.com/embedded/jetson-linux ;; \
            libnvidia-egl-wayland*) lic=MIT; url=https://github.com/NVIDIA/egl-wayland ;; \
            *) lic=proprietary; url="https://launchpad.net/ubuntu/+source/${src:-$name}" ;; \
        esac ; \
        register-sbom-pkg.sh -n "$name" -v "$(dpkg-deb -f "$deb" Version)" -l "$lic" -u "$url" \
            -d "$name (prebuilt .deb)" -o /sbom-out ; \
    done && \
    rm -rf /rootfs/* /shipped
WORKDIR /

FROM scratch AS out-jetson

COPY --from=build /cdi-dist/ /etc/cdi/
COPY --from=build /cdi-base/ /opt/vendor/nvidia/etc/cdi/
COPY --from=build /rules.d/* /opt/vendor/nvidia/etc/udev/rules.d/
COPY --from=build /rootfs-dist/ /opt/vendor/nvidia/dist/
COPY --from=build /ldconfig-bin/* /opt/vendor/nvidia/bin/
COPY --from=build /nvfanctrl/dist/* /opt/vendor/nvidia/bin/
COPY --from=build /nvct/dist/* /opt/vendor/nvidia/bin/
COPY --from=build /nv-dev-nodes.sh /opt/vendor/nvidia/bin/
COPY --from=build /nv-init.sh /opt/vendor/nvidia/init.d/
COPY --from=build /eve-platform /opt/vendor/nvidia/
COPY --from=build /sbom-out/lib/apk/db/installed /lib/apk/db/installed

ENTRYPOINT []
CMD []

# ---------------------------------------------------------------------------
# PLATFORM=ai-generic: NVIDIA userland for x86 discrete GPUs: compute, utility
# and video (NVDEC/NVENC), headless.
# Shares nothing with the Jetson stages above except the output layout under
# /opt/vendor/nvidia; buildkit builds only the stages the selected platform
# reaches, so neither pipeline runs for the other.
# ---------------------------------------------------------------------------
FROM lfedge/eve-alpine:baaf760745e9195ab7785673983a7d9d51586166 AS dgpu-base
ENV BUILD_PKGS="dpkg tar zstd"
RUN eve-alpine-deploy.sh && \
    mkdir -p /staging/opt /staging/etc && \
    register-sbom-pkg.sh -o /sbom-out

# Nothing to stage on these architectures - empty package.
FROM dgpu-base AS dgpu-arm64
FROM dgpu-base AS dgpu-riscv64

FROM dgpu-base AS dgpu-amd64
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
# NVIDIA_DRIVER_VERSION must match eve-kernel's Makefile.eve: the kernel module,
# this userland and the GSP firmware are pinned to each other exactly.
ARG NVIDIA_DRIVER_BRANCH=580
ARG NVIDIA_DRIVER_VERSION=580.173.02-0ubuntu0.24.04.1
ARG NVCT_VERSION=1.20.1-1
ARG LIBC_BIN_VERSION=2.39-0ubuntu8.9

# Launchpad's per-file URLs keep every published version; the archive pool
# deletes superseded ones. ADD verifies each checksum and needs no network
# for RUN, so build-ai-generic.yml declares none.
# libnvidia-gl and libc-bin are set aside: one file is taken from each below.
ADD --checksum=sha256:ad87a8a478849efcc47dbe1aefd39dc58d15d7b4852bf3c1ef1671286e623984 https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-compute-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:e04add4fb1f8e644e0d71d45bf0c0f72347e7e85a6427951a4c3c94f41d722b9 https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-cfg1-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:5e57c845e34f119d67164e7a81b73d5fdc7ddc6dc82a9a29c1d7d76cd7664064 https://launchpad.net/ubuntu/+archive/primary/+files/nvidia-utils-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:e685fce27209c2f746105f98c052b134097ff259578cbf7497813f3371e07b12 https://launchpad.net/ubuntu/+archive/primary/+files/nvidia-compute-utils-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:ce1150fd18ecc16e2ceb4df6a1acdf31068dad2e86c71b5bcbd9a8430433ddf1 https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-common-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_all.deb /debs/
ADD --checksum=sha256:35f21f801a14ea75d65504a6fe9e83b95ed7dce1b638e157604c00a697fdbcff https://launchpad.net/ubuntu/+archive/primary/+files/nvidia-kernel-common-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:73e4590815acc5d97b69ddbc72d6a30c6682825328a27b73f909c9d813aff37c https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-extra-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:a31ff39cbbb1f78ca7140e6e25e0e9da350fb33b0e0f3cf9128450045211f523 https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-decode-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:844521f88f097bc60f8b76708c6840598016597e3d19d174564a34b9a8782d2f https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-encode-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:b9a2d3768a672fc4b6cd93c201f0ea95f11f8b5567f5587d98ef8a7d89e77996 https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64/nvidia-container-toolkit-base_${NVCT_VERSION}_amd64.deb /debs/
ADD --checksum=sha256:0eccf4563b0f3aa4f181df00047869213b1890160bf1a85905219607c406529e https://launchpad.net/ubuntu/+archive/primary/+files/libnvidia-gl-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb /gl/
ADD --checksum=sha256:066398a06ef1a218d4109461d4c636eafe83322ad19b179de9ef7af42b3fec58 https://launchpad.net/ubuntu/+archive/primary/+files/libc-bin_${LIBC_BIN_VERSION}_amd64.deb /libc-bin/

# Keep usr/share/doc/*/copyright: NVIDIA's licence (section 1.1(d)) permits
# redistribution with an OSI-licensed kernel only if the agreement reaches every
# recipient, and these files are how it does.
ENV DIST=/staging/opt/vendor/nvidia/dist
RUN mkdir -p "$DIST" && \
    for deb in /debs/*.deb; do dpkg-deb -x "$deb" "$DIST"; done && \
    test -s "$DIST/usr/share/doc/libnvidia-compute-${NVIDIA_DRIVER_BRANCH}/copyright"

# NVDEC (libnvcuvid) and NVENC (libnvidia-encode) link only against libc. The
# VDPAU driver in the same deb needs libX11/libXext, which this image lacks.
RUN rm -rf "$DIST/usr/lib/x86_64-linux-gnu/vdpau" && \
    test -f "$DIST/usr/lib/x86_64-linux-gnu/libnvcuvid.so.${NVIDIA_DRIVER_VERSION%%-*}" && \
    test -f "$DIST/usr/lib/x86_64-linux-gnu/libnvidia-encode.so.${NVIDIA_DRIVER_VERSION%%-*}"

# libnvidia-gpucomp is dlopen'd by libcuda, so nothing notices it missing before
# a workload does. Ubuntu ships it only inside libnvidia-gl; take that one file.
RUN gl="/gl/libnvidia-gl-${NVIDIA_DRIVER_BRANCH}_${NVIDIA_DRIVER_VERSION}_amd64.deb" && \
    dpkg-deb --fsys-tarfile "$gl" | tar -x -C "$DIST" --wildcards './usr/lib/*/libnvidia-gpucomp.so*' && \
    test -f "$DIST/usr/lib/x86_64-linux-gnu/libnvidia-gpucomp.so.${NVIDIA_DRIVER_VERSION%%-*}"

# glibc ldconfig (static) for the CDI update-ldcache hook, which runs it against
# the workload container's glibc rootfs. Ubuntu's ldconfig is a wrapper script;
# ldconfig.real is the binary.
RUN mkdir -p /staging/opt/vendor/nvidia/bin && \
    dpkg-deb --fsys-tarfile /libc-bin/libc-bin_${LIBC_BIN_VERSION}_amd64.deb | \
        tar -x -O ./usr/sbin/ldconfig.real > /staging/opt/vendor/nvidia/bin/ldconfig-glibc && \
    chmod 0755 /staging/opt/vendor/nvidia/bin/ldconfig-glibc && \
    test -s /staging/opt/vendor/nvidia/bin/ldconfig-glibc

# Stable entry points for nv-init.sh; a missing tool fails the build, not the
# device. No nvidia-modprobe (not in Ubuntu's restricted pool) and no
# ub-device-create (needs libpciaccess): nvidia-smi creates the device nodes.
RUN for bin in nvidia-ctk nvidia-cdi-hook nvidia-container-runtime \
               nvidia-smi nvidia-persistenced; do \
        found=$(find "$DIST" -type f -name "$bin" -print -quit) ; \
        [ -n "$found" ] || { echo "ERROR: $bin not found in extracted debs" >&2 ; exit 1 ; } ; \
        ln -s "${found#/staging}" "/staging/opt/vendor/nvidia/bin/$bin" ; \
    done

# NVIDIA's modprobe.d blacklists nouveau and nova, which claim the same PCI IDs.
# Scoped to ai-generic; other images keep nouveau for basic display.
RUN mkdir -p /staging/etc/modprobe.d /staging/opt/vendor/nvidia/etc/udev/rules.d && \
    cp "$DIST/lib/modprobe.d/nvidia-graphics-drivers.conf" /staging/etc/modprobe.d/ && \
    cp "$DIST/lib/udev/rules.d/71-nvidia.rules" /staging/opt/vendor/nvidia/etc/udev/rules.d/

COPY --chmod=0755 scripts/ai-generic/nv-init.sh /staging/opt/vendor/nvidia/init.d/nv-init.sh
# domainmgr runs host-devices-changed.d/* after GPUs move between nvidia and
# vfio-pci; nv-init.sh runs the same script at boot.
COPY --chmod=0755 scripts/ai-generic/nv-cdi.sh /staging/opt/vendor/nvidia/host-devices-changed.d/nv-cdi.sh

# kube-init picks the NVIDIA device plugin manifest by it, as for Jetson.
ARG PLATFORM
RUN echo "${PLATFORM}" > /staging/opt/vendor/nvidia/eve-platform

# Every deb whose contents ship goes into the SBOM: the driver as proprietary,
# the container toolkit as Apache-2.0, libc-bin for ldconfig-glibc.
RUN for deb in /debs/*.deb /gl/*.deb /libc-bin/*.deb; do \
        name=$(dpkg-deb -f "$deb" Package) ; \
        case "$name" in \
            nvidia-container-toolkit*) lic=Apache-2.0; url=https://github.com/NVIDIA/nvidia-container-toolkit ;; \
            libc-bin) lic=LGPL-2.1-or-later; url=https://launchpad.net/ubuntu/+source/glibc ;; \
            *) lic=proprietary; url=https://launchpad.net/ubuntu/+source/nvidia-graphics-drivers-${NVIDIA_DRIVER_BRANCH} ;; \
        esac ; \
        register-sbom-pkg.sh -n "$name" -v "$(dpkg-deb -f "$deb" Version)" -l "$lic" -u "$url" \
            -d "$name (prebuilt .deb)" -o /sbom-out ; \
    done

# hadolint ignore=DL3006
FROM dgpu-${TARGETARCH} AS dgpu

FROM scratch AS out-dgpu
COPY --from=dgpu /staging/opt /opt
COPY --from=dgpu /staging/etc /etc
COPY --from=dgpu /sbom-out/lib/apk/db/installed /lib/apk/db/installed

ENTRYPOINT []
CMD []

# The image for each PLATFORM. linuxkit rejects a FROM whose base name is empty
# once variables are stripped, hence the literal prefix.
FROM out-jetson AS final-generic
FROM out-jetson AS final-nvidia-jp5
FROM out-jetson AS final-nvidia-jp6
FROM out-jetson AS final-nvidia-jp7
FROM out-jetson AS final-nvidia-gb
FROM out-dgpu AS final-ai-generic
# hadolint ignore=DL3006
FROM final-${PLATFORM}
