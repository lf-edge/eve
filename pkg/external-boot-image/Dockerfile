# syntax=docker/dockerfile-upstream:1.5.0-rc2-labs

ARG KERNEL=latest
ARG XENTOOLS=a1b7d25072fe2f897bdbd52f5508152a658ce6df

FROM lfedge/eve-xen-tools:$XENTOOLS as initrd-build
FROM lfedge/eve-kernel:$KERNEL as kernel-build

FROM scratch
COPY --from=initrd-build --chmod=666 /usr/lib/xen/boot/runx-initrd /
COPY --from=kernel-build --chmod=666 /kernel /
