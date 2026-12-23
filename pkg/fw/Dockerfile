# syntax=docker/dockerfile-upstream:1.5.0-rc2-labs
ARG PLATFORM=generic

FROM lfedge/eve-alpine:3256c32c4036531d61b312f1e660f2f2ce790e42 AS build-base

ARG TARGETARCH

ENV BUILD_PKGS="tar make binutils zstd rdfind coreutils findutils"
RUN eve-alpine-deploy.sh

ENV WIRELESS_REGDB_VERSION=2024.01.23
ENV WIRELESS_REGDB_REPO=https://mirrors.edge.kernel.org/pub/software/network/wireless-regdb/wireless-regdb
ADD ${WIRELESS_REGDB_REPO}-${WIRELESS_REGDB_VERSION}.tar.gz /wireless-regdb.tar.gz
RUN mkdir /wireless-regdb &&\
    tar -xz --strip-components=1 -C /wireless-regdb -f /wireless-regdb.tar.gz &&\
    cp /wireless-regdb/regulatory.db /wireless-regdb/regulatory.db.p7s /lib/firmware

# Nvidia Firmwares for Jetpack 5.1.3, Jetpack 6.2.2, and Jetpack 7.1
ENV JETPACK5_DEB=nvidia-l4t-firmware_35.5.0-20240219203809_arm64.deb
ENV JETPACK5_URL=https://repo.download.nvidia.com/jetson/t194/pool/main/n/nvidia-l4t-firmware/${JETPACK5_DEB}
ENV JETPACK6_DEB=nvidia-l4t-firmware_36.5.0-20260115194252_arm64.deb
ENV JETPACK6_URL=https://repo.download.nvidia.com/jetson/t234/pool/main/n/nvidia-l4t-firmware/${JETPACK6_DEB}
ENV JETPACK7_DEB=nvidia-l4t-firmware-openrm_38.4.0-20251230160601_arm64.deb
ENV JETPACK7_URL=https://repo.download.nvidia.com/jetson/som/pool/main/n/nvidia-l4t-firmware-openrm/${JETPACK7_DEB}

# Nvidia firmware for NVIDIA Grace Blackwell platform
ENV GB_DEB=nvidia-firmware-595-595.99.02_595.99.02-0ubuntu0.24.04.1_arm64.deb
ENV GB_URL=http://ports.ubuntu.com/ubuntu-ports/pool/restricted/n/nvidia-graphics-drivers-595/nvidia-firmware-595-595.99.02_595.99.02-0ubuntu0.24.04.1_arm64.deb

FROM build-base AS generic
ENV NVIDIA_FW_TEGRA=${JETPACK5_DEB}
ENV NVIDIA_FW_URL=${JETPACK5_URL}

FROM build-base AS nvidia-jp5
ENV NVIDIA_FW_TEGRA=${JETPACK5_DEB}
ENV NVIDIA_FW_URL=${JETPACK5_URL}

FROM build-base AS nvidia-jp6
ENV NVIDIA_FW_TEGRA=${JETPACK6_DEB}
ENV NVIDIA_FW_URL=${JETPACK6_URL}

FROM build-base AS nvidia-jp7
ENV NVIDIA_FW_TEGRA=${JETPACK7_DEB}
ENV NVIDIA_FW_URL=${JETPACK7_URL}

FROM build-base AS nvidia-gb
ENV NVIDIA_FW_TEGRA=${GB_DEB}
ENV NVIDIA_FW_URL=${GB_URL}

# Qualcomm IQ uses the generic firmware set, plus the qcom-firmware stage below
FROM generic AS qcom-qli

FROM ${PLATFORM} AS build

ADD ${NVIDIA_FW_URL} /${NVIDIA_FW_TEGRA}
RUN mkdir -p /nvidia-firmware && \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        cd /nvidia-firmware ;\
        ar x ../"${NVIDIA_FW_TEGRA}" ;\
        zstd -d < data.tar.zst > data.tar ;\
        tar -xvf data.tar -C ./ ;\
        rm data.tar.zst data.tar ;\
    else \
        mkdir -p /nvidia-firmware/lib/firmware/ ;\
    fi

# RTL8822ce firmware
ENV RTL8822_FW_VERSION=ca9f4e199efbf8c377e8a1769ba5b05b23f92c82
ADD https://github.com/lwfinger/rtw88.git#${RTL8822_FW_VERSION} /rtw88

ENV LINUX_FIRMWARE_VERSION=20260916
ENV LINUX_FIRMWARE_URL=https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware
ADD ${LINUX_FIRMWARE_URL}-${LINUX_FIRMWARE_VERSION}.tar.gz /linux-firmware.tar.gz
RUN mkdir /linux-firmware &&\
    tar -xz --strip-components=1 -C /linux-firmware -f /linux-firmware.tar.gz &&\
    make -C /linux-firmware FIRMWAREDIR="/lib/firmware" install

# add compat links for pre-5.0 kernel
RUN ln -s brcmfmac43455-sdio.raspberrypi,3-model-b-plus.txt /lib/firmware/brcm/brcmfmac43455-sdio.txt &&\
    ln -s brcmfmac43430-sdio.raspberrypi,3-model-b.txt /lib/firmware/brcm/brcmfmac43430-sdio.txt
# symlinks for Visionfive1 riscv64 boards
RUN ln -s ../cypress/cyfmac43430-sdio.bin /lib/firmware/brcm/brcmfmac43430-sdio.starfive,visionfive-v1.bin
# symlinks for Kontron wifi device (brcmfmac4356)
RUN ln -s brcmfmac4356-pcie.gpd-win-pocket.txt '/lib/firmware/brcm/brcmfmac4356-pcie.Kontron America-Agora Gateway 403.txt'
RUN ln -s brcmfmac4356-pcie.bin '/lib/firmware/brcm/brcmfmac4356-pcie.Kontron America-.bin'
RUN ln -s brcmfmac4356-pcie.gpd-win-pocket.txt /lib/firmware/brcm/brcmfmac4356-pcie.txt
# symlinks for Raspberry Pi. The .txt variants for the 500 and the CM5 are not
# here: linux-firmware declares those links itself in WHENCE, with the same
# targets, and creating them again fails the build with "File exists".
RUN ln -s ../cypress/cyfmac43455-sdio.bin /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.bin
RUN ln -s ../cypress/cyfmac43455-sdio.bin /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-compute-module.bin
RUN ln -s ../cypress/cyfmac43455-sdio.clm_blob /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-compute-module.clm_blob
RUN ln -s ../cypress/cyfmac43455-sdio.clm_blob /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.clm_blob
RUN ln -s ../cypress/cyfmac43455-sdio.bin /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,500.bin
RUN ln -s ../cypress/cyfmac43455-sdio.clm_blob /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,500.clm_blob
RUN ln -s ../cypress/cyfmac43455-sdio.bin /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,5-compute-module.bin
RUN ln -s ../cypress/cyfmac43455-sdio.clm_blob /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,5-compute-module.clm_blob
RUN ln -s ../cypress/cyfmac43455-sdio.bin /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,5-model-b.bin
RUN ln -s ../cypress/cyfmac43455-sdio.clm_blob /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,5-model-b.clm_blob

ENV RPI_FIRMWARE_VERSION=2c8f665254899a52260788dd902083bb57a99738
ENV RPI_FIRMWARE_URL=https://github.com/RPi-Distro/firmware-nonfree/archive
ADD ${RPI_FIRMWARE_URL}/${RPI_FIRMWARE_VERSION}.tar.gz /rpifirmware.tar.gz
RUN if [ "${TARGETARCH}" = "arm64" ]; then \
    mkdir /rpi-firmware &&\
    tar -xz --strip-components=1 -C /rpi-firmware -f /rpifirmware.tar.gz &&\
    cp -a /rpi-firmware/debian/config/brcm80211/brcm/brcmfmac43436* /lib/firmware/brcm ;\
    fi

ENV RPI_BT_FIRMWARE_VERSION=e7fd166981ab4bb9a36c2d1500205a078a35714d
ENV RPI_BT_FIRMWARE_URL=https://github.com/RPi-Distro/bluez-firmware/raw

WORKDIR /lib/firmware/brcm
ADD ${RPI_BT_FIRMWARE_URL}/${RPI_BT_FIRMWARE_VERSION}/broadcom/BCM43430A1.hcd .
ADD ${RPI_BT_FIRMWARE_URL}/${RPI_BT_FIRMWARE_VERSION}/broadcom/BCM4345C0.hcd .
ADD ${RPI_BT_FIRMWARE_URL}/${RPI_BT_FIRMWARE_VERSION}/broadcom/BCM43430B0.hcd .
ADD ${RPI_BT_FIRMWARE_URL}/${RPI_BT_FIRMWARE_VERSION}/broadcom/BCM4345C5.hcd .

# Hailo-8 AI accelerator firmware. It must match the hailo_pci driver the
# kernel builds (HAILO_V4_VERSION in eve-kernel's Dockerfile.gcc).
ENV HAILO_FW_VERSION=4.24.0
ADD https://hailo-hailort.s3.eu-west-2.amazonaws.com/Hailo8/${HAILO_FW_VERSION}/FW/hailo8_fw.${HAILO_FW_VERSION}.bin /lib/firmware/hailo/hailo8_fw.bin

# Register firmware packages in the APK DB, mandatory for them to be included in the SBOM.
RUN register-sbom-pkg.sh -n wireless-regdb -v "${WIRELESS_REGDB_VERSION}" -l ISC -u https://wireless.wiki.kernel.org/en/developers/regulatory/wireless-regdb -o /sbom-out
RUN register-sbom-pkg.sh -n linux-firmware -v "${LINUX_FIRMWARE_VERSION}" -l GPL-2.0-only -u https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git -o /sbom-out
RUN register-sbom-pkg.sh -n rtw88-firmware -v "${RTL8822_FW_VERSION:0:8}" -l GPL-2.0-only -u https://github.com/lwfinger/rtw88 -o /sbom-out
RUN register-sbom-pkg.sh -n hailo8-firmware -v "${HAILO_FW_VERSION}" -l proprietary -u https://hailo.ai -o /sbom-out
RUN register-sbom-pkg.sh -n nvidia-l4t-firmware -v "${NVIDIA_FW_TEGRA}" -l proprietary -u https://repo.download.nvidia.com/jetson -o /sbom-out
RUN if [ "${TARGETARCH}" = "arm64" ]; then \
        register-sbom-pkg.sh -n rpi-firmware-nonfree -v "${RPI_FIRMWARE_VERSION:0:8}" -l proprietary -u https://github.com/RPi-Distro/firmware-nonfree -o /sbom-out && \
        register-sbom-pkg.sh -n rpi-bluez-firmware -v "${RPI_BT_FIRMWARE_VERSION:0:8}" -l proprietary -u https://github.com/RPi-Distro/bluez-firmware -o /sbom-out; \
    fi

# The firmware an architecture's kernels can load, as listed in
# firmware-<arch><variant>.txt by tools/update-fw-lists.py, which reads the
# "build" stage above. FW_VARIANT is "-k" for eve-k (build-k-generic.yml, and
# build-k-ai-generic.yml, a link to it), whose amd64 kernels build more drivers.
# Architectures without a list use the per-device selection in compactor-common
# instead; compactor-generic-<arch> below picks one or the other, and an
# architecture that gets a list is added to both places.
FROM build AS listed
ARG TARGETARCH
ARG FW_VARIANT
COPY firmware-amd64.txt firmware-amd64-k.txt /fw-lists/
WORKDIR /lib/firmware
RUN mkdir -p /fw-listed && \
    list="/fw-lists/firmware-${TARGETARCH}${FW_VARIANT}.txt" && \
    if [ -f "$list" ]; then \
        while read -r f; do \
            case "$f" in ''|'#'*) continue ;; esac; \
            cp -a --parents "$f" /fw-listed/ || exit 1; \
        done < "$list"; \
    fi

# Qualcomm IQ-8275 EVK / IQ-9075 EVK (PLATFORM=qcom-qli) firmware, the same
# files as the Qualcomm Linux BSP (QLI 2.1, meta-qcom) installs on these boards:
#   - linux-firmware 20260910 (meta-lts-mixins linux-firmware recipe), files
#     selected in qcom-firmware.list
#   - camera firmware (meta-qcom camxfirmware-lemans/-monaco)
#   - QPS615 (TC9564) PCIe switch firmware (meta-qcom qps615-firmware)
# This stage is only used by compactor-qcom-qli, other platforms don't build it.
FROM build-base AS qcom-firmware
ENV BUILD_PKGS="tar xz coreutils"
RUN eve-alpine-deploy.sh
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

ENV QCOM_LINUX_FIRMWARE_VERSION=20260910
ENV QCOM_LINUX_FIRMWARE_SHA256=f3937ca282ba256242e2b6dbe523df8a80007d29ffd61f56d270190865492ea8
ADD https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware-${QCOM_LINUX_FIRMWARE_VERSION}.tar.xz /linux-firmware.tar.xz

ENV CAMX_FW_VERSION=1.0.7
ENV CAMX_FW_BUILD=260209.1
ENV CAMX_FW_SHA256=62dd76046c1ae0e34f843285524be02e9fe96093ff68096cb998e9844f729f9d
ENV CAMX_FW_URL=https://qartifactory-edge.qualcomm.com/artifactory/qsc_releases/software/chip/component/camx.qclinux.0.0
ADD ${CAMX_FW_URL}/${CAMX_FW_BUILD}/prebuilt_yocto/camxfirmware-lemans_${CAMX_FW_VERSION}_armv8-2a.tar.gz /camxfirmware.tar.gz

ENV TC956X_FW_VERSION=V6.0.0
ENV TC956X_FW_REV=f9b0e1bc0f7c3dfc74ad1a46a87efa56885b9288
ADD https://github.com/TC956X/TC9564_Firmware.git#${TC956X_FW_REV} /tc956x

COPY qcom-firmware.list /qcom-firmware.list
WORKDIR /
RUN echo "${QCOM_LINUX_FIRMWARE_SHA256}  /linux-firmware.tar.xz" | sha256sum -c && \
    echo "${CAMX_FW_SHA256}  /camxfirmware.tar.gz" | sha256sum -c

# Install linux-firmware (creates the WHENCE symlinks too) and pick the files
RUN mkdir /linux-firmware /linux-firmware-install /qcom-firmware && \
    tar -xJ --strip-components=1 -C /linux-firmware -f /linux-firmware.tar.xz && \
    (cd /linux-firmware && ./copy-firmware.sh /linux-firmware-install > /dev/null) && \
    cd /linux-firmware-install && \
    grep -vE '^\s*(#|$)' /qcom-firmware.list | while read -r pattern; do \
        found=0 ; \
        for f in $pattern; do \
            if [ -e "$f" ] || [ -L "$f" ]; then \
                cp -a --parents "$f" /qcom-firmware/ ; found=1 ; \
            fi ; \
        done ; \
        [ "$found" = 1 ] || { echo "qcom-firmware.list: no match for $pattern" >&2; exit 1; } ; \
    done && \
    for l in LICENCE.linaro LICENSE.Lontium LICENSE.qcom LICENSE.qcom-2 LICENSE.QualcommAtheros_ath10k; do \
        cp "/linux-firmware/LICENSES/$l" /qcom-firmware/ ; \
    done && \
    cd / && rm -rf /linux-firmware /linux-firmware-install

# Camera firmware: qcom/sa8775p/CAMERA_ICP.mbn + qcom/qcs8300 symlink to it
RUN mkdir /camx && tar -xz -C /camx -f /camxfirmware.tar.gz && \
    cp -a /camx/usr/lib/firmware/qcom/. /qcom-firmware/qcom/

# QPS615 PCIe switch firmware
RUN cp /tc956x/Bin/TC956X_Firmware_PCIeBridge.bin /qcom-firmware/ && \
    cp /tc956x/Bin/LICENSE /qcom-firmware/LICENSE.TC956X

# No dangling symlinks (e.g. a WHENCE link whose target wasn't selected)
RUN dangling=$(find -L /qcom-firmware -type l) && \
    { [ -z "$dangling" ] || { echo "dangling symlinks: $dangling" >&2; exit 1; }; } && \
    find /qcom-firmware -type f | wc -l && du -sh /qcom-firmware

RUN register-sbom-pkg.sh -n linux-firmware-qcom -v "${QCOM_LINUX_FIRMWARE_VERSION}" -l proprietary -u https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git -o /sbom-out && \
    register-sbom-pkg.sh -n camxfirmware-lemans -v "${CAMX_FW_VERSION}" -l proprietary -u "${CAMX_FW_URL}" -o /sbom-out && \
    register-sbom-pkg.sh -n tc956x-firmware -v "${TC956X_FW_VERSION}" -l MIT -u https://github.com/TC956X/TC9564_Firmware -o /sbom-out

# generate initrd for Intel's and AMD's microcode
# it makes sense only for x86_64 platform
FROM --platform=${TARGETPLATFORM} lfedge/eve-alpine:3256c32c4036531d61b312f1e660f2f2ce790e42 AS ucode-build-common
RUN mkdir -p /boot /tmp/ucode/intel /tmp/ucode/amd /usr/share/licenses/ucode
# Ensure /sbom-out/lib/apk/db/installed exists for all archs so the COPY in
# compactor-common works even when no ucode registrations run (arm64/riscv64).
RUN register-sbom-pkg.sh -o /sbom-out

FROM ucode-build-common AS ucode-build-amd64
ENV BUILD_PKGS=iucode-tool
RUN eve-alpine-deploy.sh

# build intel microcode
ENV INTEL_UCODE_VERSION=20260812
ADD "https://github.com/intel/Intel-Linux-Processor-Microcode-Data-Files/archive/microcode-$INTEL_UCODE_VERSION.tar.gz" /tmp/ucode/intel
WORKDIR /tmp/ucode/intel
RUN tar -xf "microcode-$INTEL_UCODE_VERSION.tar.gz" --strip=1
RUN find ./intel-ucode/ -maxdepth 1 -type f -print0 \
    | xargs -0 -r -x iucode_tool -l --write-earlyfw=intel-ucode.img --overwrite

# copy license files to /usr/share/licenses
RUN cp license /usr/share/licenses/ucode/intel-license.txt

#build AMD microcode. We use a separate Linux firmware image for that
ENV AMD_UCODE_VERSION=20260916
ENV LINUX_FIRMWARE_URL=https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware
ADD ${LINUX_FIRMWARE_URL}-${AMD_UCODE_VERSION}.tar.gz /linux-firmware-ucode.tar.gz
RUN mkdir /tmp/ucode/amd/linux-firmware \
    && tar -xz --strip-components=1 -C /tmp/ucode/amd/linux-firmware -f /linux-firmware-ucode.tar.gz

RUN mkdir -p /tmp/ucode/amd/kernel/x86/microcode
RUN cat /tmp/ucode/amd/linux-firmware/amd-ucode/*.bin >/tmp/ucode/amd/kernel/x86/microcode/AuthenticAMD.bin
WORKDIR /tmp/ucode/amd
RUN echo kernel/x86/microcode/AuthenticAMD.bin \
    | cpio -o -H newc -R 0:0 >./amd-ucode.img

# copy license files to /usr/share/licenses
RUN cp /tmp/ucode/amd/linux-firmware/LICENSES/LICENSE.amd-ucode /usr/share/licenses/ucode/amd-license.txt

# merge intel and amd microcode
RUN cat /tmp/ucode/intel/intel-ucode.img /tmp/ucode/amd/amd-ucode.img >/boot/ucode.img

# Register intel-ucode and amd-ucode in the APK DB, mandatory for them to be included in the SBOM.
RUN register-sbom-pkg.sh -n intel-ucode -v "${INTEL_UCODE_VERSION}" -l proprietary -u https://github.com/intel/Intel-Linux-Processor-Microcode-Data-Files -o /sbom-out
RUN register-sbom-pkg.sh -n amd-ucode -v "${AMD_UCODE_VERSION}" -l proprietary -u https://www.amd.com -o /sbom-out

FROM ucode-build-common AS ucode-build-arm64
FROM ucode-build-common AS ucode-build-riscv64
FROM ucode-build-${TARGETARCH} AS ucode-build

FROM lfedge/eve-alpine:3256c32c4036531d61b312f1e660f2f2ce790e42 AS compactor-base
ENTRYPOINT []
WORKDIR /
# Reset the APK DB so the final image only reports source-built/firmware packages
RUN rm -f /lib/apk/db/installed && register-sbom-pkg.sh -o /
COPY --from=build /sbom-out/lib/apk/db/installed /tmp/sbom-fw
COPY --from=ucode-build /sbom-out/lib/apk/db/installed /tmp/sbom-ucode
RUN cat /tmp/sbom-fw /tmp/sbom-ucode >> /lib/apk/db/installed && rm -f /tmp/sbom-fw /tmp/sbom-ucode

# Exactly the files in firmware-<arch><variant>.txt
FROM compactor-base AS compactor-listed
COPY --from=listed /fw-listed/ /lib/firmware/
# A firmware update can turn a listed file into a link to one the list lacks.
# Fail rather than ship the dangling link; tools/update-fw-lists.py fixes it.
RUN dangling="$(find /lib/firmware -type l ! -exec test -e {} \; -print)" && \
    if [ -n "$dangling" ]; then \
        echo "dangling firmware links, run tools/update-fw-lists.py:"; \
        echo "$dangling"; \
        exit 1; \
    fi

# A per-device selection, for architectures without a list
FROM compactor-base AS compactor-common
COPY --from=build /lib/firmware/regulatory* /lib/firmware/
COPY --from=build /lib/firmware/bnx2x/* /lib/firmware/bnx2x/
COPY --from=build /lib/firmware/mrvl/*.bin /lib/firmware/mrvl/
COPY --from=build /lib/firmware/rt2870.bin /lib/firmware/rt2870.bin
COPY --from=build /lib/firmware/rtlwifi/*.bin /lib/firmware/rtlwifi/
COPY --from=build /lib/firmware/iwlwifi-3168* /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-8265* /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-7260* /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-9260* /lib/firmware/
# AX210 160MHZ
COPY --from=build /lib/firmware/iwlwifi-ty-a0-gf-a0-72.ucode /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-ty-a0-gf-a0-89.ucode /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-ty-a0-gf-a0.pnvm /lib/firmware/
COPY --from=build /lib/firmware/intel/ibt-0041-0041* /lib/firmware/intel/
# Intel AX211NGW
COPY --from=build /lib/firmware/iwlwifi-so-a0-gf-a0* /lib/firmware/
COPY --from=build /lib/firmware/intel/ibt-0040-0041* /lib/firmware/intel/
# Intel Wi-Fi 6E AX1690i/AX211 (gf4 variant) on Intel-NUC12SNKi7
COPY --from=build /lib/firmware/iwlwifi-so-a0-gf4-a0-89.ucode /lib/firmware/
COPY --from=build /lib/firmware/iwlwifi-so-a0-gf4-a0.pnvm /lib/firmware/
# Intel AX201NGW
COPY --from=build /lib/firmware/iwlwifi-so-a0-hr-b0* /lib/firmware/
# Intel Wi-Fi 6E AX211 160MHz on ASUS-NUC14SRK (Meteor Lake PCH CNVi)
COPY --from=build /lib/firmware/iwlwifi-ma-b0-gf4-a0* /lib/firmware/
# Dell Edge Gateway 300x firmware
COPY --from=build /lib/firmware/rsi* /lib/firmware/rsi/
# Intel Corporation Cannon Point-LP CNVi [Wireless-AC] (rev 30)
COPY --from=build /lib/firmware/iwlwifi-9000-* /lib/firmware/
# Intel Wireless 22000 series (AX200 on NUC9VXQNX)
COPY --from=build /lib/firmware/iwlwifi-cc-a0* /lib/firmware/
# Intel Wireless 22000 series (AX201 on NUC10i7FNH)
COPY --from=build /lib/firmware/iwlwifi-QuZ-a0-hr-b0* /lib/firmware/
# RTL8111/8168/8411 PCI Express Gigabit Ethernet Controller
COPY --from=build /lib/firmware/rtl_nic/* /lib/firmware/rtl_nic/
# Firmware for Raspberry Pi 4/5 and Broadcom wifi
COPY --from=build /lib/firmware/brcm /lib/firmware/brcm
COPY --from=build /lib/firmware/cypress /lib/firmware/cypress
# ath10k firmware
COPY --from=build /lib/firmware/ath10k /lib/firmware/ath10k
# firmware for HiKey
COPY --from=build /lib/firmware/ti-connectivity /lib/firmware/ti-connectivity
# to keep compatibility with the current layout
RUN cp --symbolic-link /lib/firmware/brcm/* /lib/firmware
# Nvidia Jetson related firmwares
COPY --from=build /nvidia-firmware/lib/firmware/ /lib/firmware/
COPY --from=build /lib/firmware/nvidia/tegra210 /lib/firmware/nvidia/tegra210
COPY --from=build /rtw88/*.bin /lib/firmware/rtw88/
# Intel ICE firmware.
COPY --from=build /lib/firmware/intel/ice /lib/firmware/intel/ice
COPY --from=build /lib/firmware/hailo /lib/firmware/hailo

ARG TARGETARCH

# Remove unnecessary firmware based on TARGETARCH and print freed space
RUN if [ "$TARGETARCH" = "arm64" ]; then \
    initial_size=$(du -s /lib/firmware | cut -f1); \
    rm -rf /lib/firmware/ice; \
    final_size=$(du -s /lib/firmware | cut -f1); \
    freed_space=$((initial_size - final_size)); \
    echo "Freed space: ${freed_space} KB"; \
    fi

FROM compactor-listed AS compactor-generic-amd64
FROM compactor-common AS compactor-generic-arm64
FROM compactor-common AS compactor-generic-riscv64
FROM compactor-generic-${TARGETARCH} AS compactor-generic
FROM compactor-common AS compactor-nvidia-jp5
FROM compactor-common AS compactor-nvidia-jp6
FROM compactor-common AS compactor-nvidia-jp7
FROM compactor-common AS compactor-nvidia-gb
COPY --from=build /lib/firmware/nvidia/ /lib/firmware/nvidia/
# HP ZGX related firmwares
COPY --from=build /lib/firmware/mediatek/mt7925 /lib/firmware/mediatek/mt7925

FROM compactor-common AS compactor-qcom-qli
COPY --from=qcom-firmware /qcom-firmware/ /lib/firmware/
COPY --from=qcom-firmware /sbom-out/lib/apk/db/installed /tmp/sbom-qcom
RUN cat /tmp/sbom-qcom >> /lib/apk/db/installed && rm -f /tmp/sbom-qcom

FROM compactor-${PLATFORM} AS compactor

FROM scratch
ENTRYPOINT []
WORKDIR /

COPY --from=compactor /lib/firmware /lib/firmware
COPY --from=compactor /lib/apk/db/installed /lib/apk/db/installed
COPY --from=ucode-build /boot/ /boot/
COPY --from=ucode-build /usr/share/licenses/ucode /usr/share/licenses/ucode
