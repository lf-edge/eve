# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

# Image for sign-image.sh, built by sign.sh. GRUB_BUILD is the grub-build
# stage of pkg/grub, which provides grub-mkimage and the EFI modules of the
# release being signed; the verity context is pkg/mkrootfs-squash.
ARG GRUB_BUILD
# hadolint ignore=DL3006
FROM ${GRUB_BUILD} AS grub

FROM alpine:3.22
# hadolint ignore=DL3018
RUN apk add --no-cache bash coreutils cryptsetup gnupg libarchive-tools libintl mtools openssl sbsigntool sgdisk squashfs-tools util-linux xz xz-libs
COPY --from=grub /grub/grub-mkimage /usr/bin/grub-mkimage
COPY --from=grub /grub-lib/grub /usr/lib/grub
# hadolint ignore=DL3022
COPY --from=verity verity-append /
COPY sign-image.sh stage1.cfg stage2.cfg /
# The memdisk configs lock the menu only under GRUB lockdown (firmware Secure
# Boot): every `superusers=` line in sign-image.sh must carry that condition.
RUN [ "$(grep -c 'superusers=' /sign-image.sh)" = "$(grep -c 'if \[ "\$lockdown" = y \]; then set superusers=' /sign-image.sh)" ]
ENTRYPOINT ["/sign-image.sh"]
