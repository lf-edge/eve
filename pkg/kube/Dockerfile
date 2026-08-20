# syntax=docker/dockerfile-upstream:1.5.0-rc2-labs

# sriov-cni upstream image is used only as a source of the prebuilt sriov
# binary; we copy it into our final image at build time so we don't need a
# DaemonSet at runtime just to stage the binary on each node.  Pinned by
# digest for reproducibility.  v2.7.0 ships amd64 only, matching the
# previous DaemonSet's nodeSelector.
#
# Declare this stage BEFORE `build` so all the build-stage RUN/COPY commands
# below (eve-alpine-deploy, etcdctl, eve-bridge, etc.) execute inside `build`
# and not inside this passthrough stage — otherwise the COPY --from=sriov-cni-bin
# below ends up referencing the stage it's running in (circular dependency).
#
# hadolint DL3029 forbids literal --platform on FROM; we silence it here because
# upstream sriov-cni ships an amd64-only image and we need the amd64 binary
# regardless of the build host's architecture (e.g. arm64 host cross-building
# the kube image).  BUILDPLATFORM/TARGETPLATFORM wouldn't pin the source image
# to amd64, which is what we actually need.
# hadolint ignore=DL3029
FROM --platform=linux/amd64 ghcr.io/k8snetworkplumbingwg/sriov-cni@sha256:fce504e683275ab59215065ddf6433ca80d1b4b53f0d4b0cdf037da6701c7cb4 AS sriov-cni-bin

FROM lfedge/eve-alpine:ce3d0be803cf6912083f71ec01761123faf9144f AS build

ARG TARGETARCH
ENV PKGS="alpine-baselayout musl-utils iproute2 iptables curl openrc \
         open-iscsi libvirt libvirt-client util-linux grep findutils jq \
         cni-plugins nfs-utils inotify-tools sqlite \
         lz4-libs xz-libs zlib libuuid"
# Build-stage-only deps (installed into the build root, not /out) for
# compiling patched erofs-utils from source below.
ENV BUILD_PKGS="build-base autoconf automake libtool pkgconf lz4-dev \
         zlib-dev xz-dev util-linux-dev git"
RUN eve-alpine-deploy.sh

# Alpine 3.22 ships erofs-utils 1.8.6, whose mkfs.erofs --tar mangles
# usr-merge base layers (files under a symlinked dir like lib64 -> usr/lib64)
# into a bogus ~2TiB image and fails. Build erofs-utils from source instead
# and install it over the apk binary; the erofs snapshotter's differ execs
# mkfs.erofs at containerd startup, so it must be the runtime one.
#
# The source is upstream's dev branch, which has the usr-merge fix, pinned
# by commit: a branch or tag moves, and linuxkit's cache would then serve
# an image built from different source under an unchanged package hash.
# erofs-utils-patches/ holds our patches on top, applied in filename order:
# tar and mkfs error-path fixes, then --mem-stream, which converts a
# compressed layer without spooling its file data to a temporary file
# (config-k3s.toml). They are sent upstream and carried here until a
# release has them. pkg/kube-images builds the same pin and patches for
# the payload; keep the two in step.
#
# Source via ADD (BuildKit fetches it out-of-band, no build-sandbox
# network); toolchain + lz4-dev come from the eve-alpine mirror. The apk
# erofs-utils package is deliberately NOT installed: the only thing it
# provided was a mkfs.erofs this build overwrites, so PKGS above asks for
# the shared libs the binaries link against (lz4-libs/xz-libs/zlib/libuuid)
# and nothing else. fsck.erofs is installed alongside mkfs.erofs so a
# device keeps a matching-version tool for inspecting an image.
ARG EROFS_UTILS_COMMIT=5f61b0fd301c7e7cf7db11b9ddf800a4b1810565
ADD https://github.com/erofs/erofs-utils.git#${EROFS_UTILS_COMMIT} /erofs-src
COPY erofs-utils-patches/ /erofs-patches/
WORKDIR /erofs-src
# The source has no .git for erofs-utils' version script to describe, so
# the version is spelled out the way that script would for the pinned
# commit, plus the number of patches: VERSION alone names the last release.
# The SBOM records the same version; erofs-utils is ONLY this build.
RUN set -- /erofs-patches/*.patch && \
    for p; do git apply "$p" || exit 1; done && \
    version="$(head -n1 VERSION)-g$(printf '%.8s' "$EROFS_UTILS_COMMIT")+$#patches" && \
    EROFS_UTILS_VERSION="$version" ./autogen.sh && \
    ./configure --enable-lz4 && make -j"$(nproc)" && \
    install -D -m0755 mkfs/mkfs.erofs /out/usr/bin/mkfs.erofs && \
    install -D -m0755 fsck/fsck.erofs /out/usr/bin/fsck.erofs && \
    /out/usr/bin/mkfs.erofs --version && \
    /out/usr/bin/mkfs.erofs --help > /tmp/mkfs-help && \
    grep -q -e '--mem-stream' /tmp/mkfs-help && grep -q -e '--workers' /tmp/mkfs-help && \
    register-sbom-pkg.sh -n erofs-utils -v "$version" \
        -l GPL-2.0-or-later -u https://github.com/erofs/erofs-utils
WORKDIR /

ENV ETCDCTL_VERSION=v3.5.5
ADD https://github.com/etcd-io/etcd/releases/download/${ETCDCTL_VERSION}/etcd-${ETCDCTL_VERSION}-linux-${TARGETARCH}.tar.gz /tmp/etcd.tar.gz
RUN mkdir -p /out/usr/bin /tmp/etcdtmp && \
    tar -xzf /tmp/etcd.tar.gz -C /tmp/etcdtmp && \
    cp "/tmp/etcdtmp/etcd-${ETCDCTL_VERSION}-linux-${TARGETARCH}/etcdctl" /out/usr/bin/etcdctl && \
    chmod +x /out/usr/bin/etcdctl && \
    rm -rf /tmp/etcd.tar.gz /tmp/etcdtmp
COPY --from=sriov-cni-bin /usr/bin/sriov /out/usr/bin/sriov

# Register etcdctl in the APK DB, mandatory for it to be included in the SBOM.
RUN register-sbom-pkg.sh -n etcdctl -v "${ETCDCTL_VERSION}" -l Apache-2.0 -u https://github.com/etcd-io/etcd

# Note: virtctl itself is downloaded and installed in the final scratch stage below;
# the APK DB entry is added here in the build stage so it propagates via COPY /out/.
# Keep this version aligned with VIRTCTL_VERSION in the final stage.
ENV VIRTCTL_VERSION=v1.7.3
# Register virtctl in the APK DB, mandatory for it to be included in the SBOM.
RUN register-sbom-pkg.sh -n virtctl -v "${VIRTCTL_VERSION}" -l Apache-2.0 -u https://github.com/kubevirt/kubevirt

COPY eve-bridge /plugins/eve-bridge
WORKDIR /plugins/eve-bridge
RUN GO111MODULE=on CGO_ENABLED=0 go build -v -ldflags "-s -w" -mod=vendor -o /out/usr/bin/eve-bridge .

COPY cert-gen /plugins/cert-gen
WORKDIR /plugins/cert-gen
RUN GO111MODULE=on CGO_ENABLED=0 go build -v -ldflags "-s -w" -o /out/usr/bin/cert-gen .

COPY update-component /plugins/update-component
WORKDIR /plugins/update-component
RUN GO111MODULE=on go build -v -ldflags "-s -w" -mod=vendor -o /out/usr/bin/update-component .

COPY stale-mount-cleanup /plugins/stale-mount-cleanup
WORKDIR /plugins/stale-mount-cleanup
RUN GO111MODULE=on CGO_ENABLED=0 go build -v -ldflags "-s -w" -mod=vendor -o /out/usr/bin/stale-mount-cleanup .

# Longhorn snapshot revert tool, see lh-snap-revert/README.md.
COPY lh-snap-revert /plugins/lh-snap-revert
WORKDIR /plugins/lh-snap-revert
RUN GO111MODULE=on CGO_ENABLED=0 go build -v -trimpath -ldflags "-s -w" -mod=vendor -o /out/usr/bin/lh-snap-revert .

# kube-init is the Go daemon that replaces cluster-init.sh. The
# binary built here is the container's entrypoint; k3s-sctl is the
# operator-facing CLI client that talks to its control socket.
COPY kube-init /plugins/kube-init
WORKDIR /plugins/kube-init
ARG COVER=n
# COVERFLAGS holds several flags, so it must be split into words.
# hadolint ignore=SC2086
RUN COVERFLAGS="" && \
    if [ "$COVER" = "y" ]; then COVERFLAGS="-cover -covermode=atomic -tags cover"; fi && \
    GO111MODULE=on CGO_ENABLED=0 go build -v $COVERFLAGS -ldflags "-s -w" -mod=vendor -o /out/usr/bin/kube-init . && \
    GO111MODULE=on CGO_ENABLED=0 go build -v -ldflags "-s -w" -mod=vendor -o /out/usr/bin/k3s-sctl ./cmd/k3s-sctl

FROM scratch
COPY --from=build /out/ /
RUN mkdir -p /usr/bin/kube/

# Kube general path for all manifests before applying to each cluster mode
RUN mkdir -p /etc/kube/
RUN mkdir -p /etc/k3s-manifests
COPY manifests/* /etc/k3s-manifests/

# upgrades
COPY update-component/expected_versions.yaml /etc/
COPY update-component/settings_longhorn.yaml /etc/

# k3s
RUN mkdir -p /etc/rancher/k3s
COPY config.yaml /etc/rancher/k3s
COPY debuguser-role-binding.yaml /etc/
COPY k3s-pod-logs.sh /usr/bin/
COPY all-kube-events.sh /usr/bin/
COPY cfg-manifests/04-multinode-watch-cache.yaml /etc/kube/

# Manifests the daemon applies at first boot. Stays under /etc; the
# Go components/ package reads them by path.
COPY multus-daemonset.yaml /etc
COPY kubevirt-operator.yaml /etc
COPY kubevirt-features.yaml /etc

# Longhorn config
COPY lh-cfg-v1.9.1.yaml /etc/
COPY iscsid.conf /etc/iscsi/
COPY longhorn-generate-support-bundle.sh /usr/bin/
COPY longhorn-snapshot-overhead.sh /usr/bin/
COPY nsmounter /usr/bin/
COPY longhorn_uninstall_settings.yaml /etc/
COPY failover-events.sh /usr/bin/
COPY cfg-manifests/longhorn-cfg.yaml /etc/

# descheduler
COPY descheduler_rbac.yaml /etc/
COPY descheduler-policy-configmap.yaml /etc/

# ACE
# https://ranchermanager.docs.rancher.com/how-to-guides/new-user-guides/kubernetes-clusters-in-rancher-setup/register-existing-clusters
COPY kube-api-authn-webhook.yaml /etc

# Containerd config
RUN mkdir -p /etc/containerd
COPY config-k3s.toml /etc/containerd/
WORKDIR /

# Kube-VIP
COPY kubevip-sa.yaml /etc/
COPY kubevip-ds.yaml /etc/
COPY kubevip-apply.sh /usr/bin/
COPY kubevip-delete.sh /usr/bin/
RUN chmod +x /usr/bin/kubevip-apply.sh /usr/bin/kubevip-delete.sh

# nvidia-container-runtime config
RUN mkdir -p /etc/nvidia-container-runtime
COPY nvidia-container-runtime/config.toml /etc/nvidia-container-runtime
COPY nvidia-container-runtime/nvidia-device-plugin.yml /etc/k3s-manifests/
COPY nvidia-container-runtime/nvidia-cdi-hook-eve.sh /usr/bin/nvidia-cdi-hook-eve
RUN chmod +x /usr/bin/nvidia-cdi-hook-eve

COPY sriov/sriov-device-plugin.yaml /etc/k3s-manifests/

ARG TARGETARCH

# k3s install + config happens at container start, inside kube-init.
# k3s-control is the operator alias set (k3s-start / k3s-stop /
# k3s-status); it just shells into k3s-sctl, which talks to the
# daemon's control socket.
COPY k3s-control.sh /usr/bin/k3s-control
RUN chmod +x /usr/bin/k3s-control /usr/bin/k3s-sctl && \
    ln -s /usr/bin/k3s-control /usr/bin/k3s-stop && \
    ln -s /usr/bin/k3s-control /usr/bin/k3s-start && \
    ln -s /usr/bin/k3s-control /usr/bin/k3s-status

# pillar's RolloutDiskToPVC reads only virtctl image-upload's stderr: it
# relies on the progress bar and status lines going to stdout, and on the
# returned error ("already successfully imported" included) going to stderr.
# Re-verify that split when bumping this version.
ENV VIRTCTL_VERSION=v1.7.3
ADD https://github.com/kubevirt/kubevirt/releases/download/${VIRTCTL_VERSION}/virtctl-${VIRTCTL_VERSION}-linux-${TARGETARCH} .

RUN install virtctl-${VIRTCTL_VERSION}-linux-${TARGETARCH} /usr/bin/virtctl
# We installed under /usr/bin. Remove the downloaded version
RUN rm -f ./virtctl-${VIRTCTL_VERSION}-linux-${TARGETARCH}

# Where a COVER=y kube-init writes its binary coverage data. Must be in the
# environment at process start (the Go cover runtime reads it early). Harmless
# for non-instrumented builds.
ENV GOCOVERDIR=/persist/coverage

ENTRYPOINT []
CMD ["/usr/bin/kube-init"]
