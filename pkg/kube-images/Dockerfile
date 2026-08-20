# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# The images kube-init needs at first boot (KubeVirt, CDI, Longhorn, Multus,
# kube-vip, the descheduler) as an OCI layout, layers already converted to
# EROFS; it lands under /images in the kube container. Both stages run natively
# on the builder; TARGETARCH decides what the payload holds.
FROM --platform=$BUILDPLATFORM lfedge/eve-alpine:baaf760745e9195ab7785673983a7d9d51586166 AS erofs-tools

ENV BUILD_PKGS="skopeo python3 build-base autoconf automake libtool pkgconf git \
        lz4-dev zlib-dev xz-dev util-linux-dev"
RUN eve-alpine-deploy.sh

# The same erofs-utils as pkg/kube (the mirror's 1.8.6 breaks usr-merge
# layers): dev pinned by commit plus our patches. Keep the two in step.
ARG EROFS_UTILS_COMMIT=5f61b0fd301c7e7cf7db11b9ddf800a4b1810565
ADD https://github.com/erofs/erofs-utils.git#${EROFS_UTILS_COMMIT} /erofs-src
COPY erofs-utils-patches/ /erofs-patches/
WORKDIR /erofs-src
RUN set -- /erofs-patches/*.patch && \
    for p; do git apply "$p" || exit 1; done && \
    EROFS_UTILS_VERSION="$(head -n1 VERSION)-g$(printf '%.8s' "$EROFS_UTILS_COMMIT")+$#patches" \
        ./autogen.sh && \
    ./configure --enable-lz4 && make -j"$(nproc)" && \
    install -D -m0755 mkfs/mkfs.erofs /usr/local/sbin/mkfs.erofs && \
    install -D -m0755 fsck/fsck.erofs /usr/local/sbin/fsck.erofs && \
    mkfs.erofs --version

FROM erofs-tools AS build

ARG TARGETARCH

# busybox sh has no pipefail.
SHELL ["/bin/ash", "-o", "pipefail", "-c"]

WORKDIR /w
COPY upstream-images.list /w/upstream-images.list
COPY oci-rewrite-layers.py /w/oci-rewrite-layers.py

# /oci-cache persists across builds, so a bump re-pulls only that image.
RUN --mount=type=cache,target=/oci-cache,id=kube-images-$TARGETARCH \
    set -eu; \
    mkdir -p /oci-cache/oci-layout /out; \
    while read -r line; do \
        [ -n "$line" ] || continue; \
        case "$line" in \#*) continue ;; esac; \
        # Pull by digest, name by tag (what pod specs use); --override-arch
        # makes the native build fetch the target's images.
        ref="${line%@*}"; \
        digest="${line#*@}"; \
        dest=$(printf '%s' "$ref" | tr '/:' '__'); \
        echo "[skopeo] $ref ($digest) -> $TARGETARCH"; \
        skopeo copy --preserve-digests \
            --override-os linux --override-arch "$TARGETARCH" \
            "docker://${ref%:*}@$digest" \
            "oci:/oci-cache/oci-layout:$dest"; \
    done < /w/upstream-images.list; \
    # kube-init reads the list to name the images.
    cp /w/upstream-images.list /oci-cache/oci-layout/upstream-images.list; \
    echo "[rewrite] layers -> erofs"; \
    # lz4hc EROFS (the tool's default): the layers are copied to /persist,
    # where nothing else compresses them. Keep the source tars: skopeo reuses
    # only blobs still in the layout.
    # --refs drops the images the list no longer names, which the cache
    # keeps from earlier builds (a bumped image's old tag).
    python3 /w/oci-rewrite-layers.py /oci-cache/oci-layout --keep-unreachable \
        --refs /w/upstream-images.list; \
    # Fail on a ref that did not copy.
    want=$(grep -c '^[^#]' /w/upstream-images.list); \
    got=$(python3 -c "import json;print(sum(1 for m in json.load(open('/oci-cache/oci-layout/index.json'))['manifests'] if m.get('annotations',{}).get('org.opencontainers.image.ref.name')))"); \
    [ "$want" = "$got" ] || { echo "payload has $got named images, list has $want"; exit 1; }; \
    cp -a /oci-cache/oci-layout/. /out/; \
    python3 /w/oci-rewrite-layers.py /out --prune-only

FROM scratch
COPY --from=build /out/ /
