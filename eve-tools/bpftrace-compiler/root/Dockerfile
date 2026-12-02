# Copyright (c) 2024 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

ARG EVE_KERNEL
# bpftrace-compiler --eve-bpftrace overrides this, e.g. with a pkg/bpftrace
# build that is not published yet.
ARG EVE_BPFTRACE=lfedge/eve-bpftrace:b3147383440a44ada4e0fa8e8274113cf315f8ca

# hadolint ignore=DL3006
FROM ${EVE_KERNEL} AS kernel

# hadolint ignore=DL3006
FROM ${EVE_BPFTRACE} AS eve-bpftrace

FROM lfedge/eve-alpine:ce3d0be803cf6912083f71ec01761123faf9144f AS bpftrace

# hadolint ignore=DL3018
RUN apk add --no-cache --initdb binutils make gcc g++ git perl musl-dev cmake zlib-dev bcc-dev libbpf-dev cereal flex bison llvm18-libs llvm18-dev llvm18-static clang18-dev clang18-static pahole gtest-dev bash
WORKDIR /
COPY copy-out.sh /
RUN mkdir /out
RUN mkdir /out/bin
RUN mkdir /out/mnt

COPY --from=kernel /kernel-headers.tar /
WORKDIR /out
RUN tar xvf /kernel-headers.tar

COPY --from=eve-bpftrace /bpftrace/usr/bin/bpftrace /out/usr/bin/bpftrace
COPY --from=eve-bpftrace /bpftrace-aotrt/ /out
RUN /copy-out.sh /out/usr/bin/bpftrace /out

RUN mkdir -p /usr/src/bpftrace-helper
COPY bpftrace-helper /usr/src/bpftrace-helper
WORKDIR /usr/src/bpftrace-helper
RUN CGO_ENABLED=0 GOARCH=${TARGETARCH} go build -o /bpftrace-helper

RUN touch /bpftrace-aotrt # bpftrace wants to call this binary, but does not care about outcome
RUN chmod a+x /bpftrace-aotrt

FROM scratch
WORKDIR /
COPY --from=bpftrace /out /
# init
COPY --from=bpftrace /bpftrace-helper /sbin/init
COPY --from=bpftrace /bpftrace-aotrt /usr/bin/bpftrace-aotrt
COPY --from=alpine:3.21 /bin/busybox /usr/bin/busybox
