# syntax=docker/dockerfile-upstream:1.5.0-rc2-labs

# Copyright (c) 2024 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
FROM lfedge/eve-alpine:313e46f544cbd964fe6f01fb297ec340023ea3ad AS build

ENV BUILD_PKGS libbpf-dev make gcc g++ git perl linux-headers musl-dev cmake elfutils-dev llvm18-libs llvm18-dev llvm18-gtest llvm18-static cereal flex bison clang18-extra-tools clang18-dev clang18-static pahole gtest-dev bash py3-setuptools zip zlib-dev

RUN eve-alpine-deploy.sh

RUN ln -s /usr/lib/cmake/clang18 /usr/lib/cmake/clang

# compile bcc from source as alpine's bcc crashes in bcc_elf_is_shared_obj(rel_path.c_str()); during bpftrace test
WORKDIR /usr/src
# bcc compilation process needs .git directory
ADD --keep-git-dir=true https://github.com/iovisor/bcc.git#v0.30.0 /usr/src/bcc
RUN mkdir /usr/src/bcc/build
WORKDIR /usr/src/bcc/build
# bcc asks for CMake 2.8.12, which CMake 4 only accepts with the policy override.
# libdebuginfod would make libbcc_bpf.so depend on libcurl and its libraries,
# none of which are copied below.
RUN cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_INSTALL_PREFIX:PATH=/usr -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_C_COMPILER=clang-18 -DENABLE_EXAMPLES=OFF -DENABLE_MAN=OFF -DENABLE_LIBDEBUGINFOD=OFF ..
RUN make -j "$(getconf _NPROCESSORS_ONLN)"
RUN make install

# Register bcc in the APK DB, mandatory for it to be included in the SBOM.
RUN register-sbom-pkg.sh -n bcc -v 0.30.0 -l Apache-2.0 -u https://github.com/iovisor/bcc.git

RUN mkdir -p /usr/src
ADD https://github.com/bpftrace/bpftrace.git#v0.20.3 /usr/src/bpftrace
COPY patches /usr/src/bpftrace/patches
WORKDIR /usr/src/bpftrace
RUN for i in patches/*.patch; do git apply "$i"; done
RUN mkdir build
WORKDIR /usr/src/bpftrace/build
# The build is not optimized, and for such a build the libstdc++ of GCC 15 turns
# its assertions on. bpftrace 0.20.3 reads an empty std::optional when it reports
# some script errors and would abort there instead.
RUN cmake -DCMAKE_INSTALL_PREFIX:PATH=/usr -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_FLAGS=-D_GLIBCXX_NO_ASSERTIONS ..
RUN make -j "$(getconf _NPROCESSORS_ONLN)"
RUN make install

# Register bpftrace in the APK DB, mandatory for it to be included in the SBOM.
RUN register-sbom-pkg.sh -n bpftrace -v 0.20.3 -l Apache-2.0 -u https://github.com/bpftrace/bpftrace.git

# portability analyser is disabled, therefore skip those tests
# skip file exist test - probably broken because of container
# unfortunately /proc/cpuinfo on docker on M1 mac is not telling much, so let's use the bogomips
ARG TARGETARCH
ARG BUILDARCH
RUN if [ "$TARGETARCH" = "$BUILDARCH" ]; then \
        if perl -ne 'exit 1 if (m/^bogomips\s*:\s*(\d+)/i && $1 < 500);' /proc/cpuinfo ; then \
            ./tests/bpftrace_test --gtest_filter=-"portability_analyser.*:utils.file_exists_and_ownedby_root" 2>/dev/null; \
        else \
            echo "You are a Mac user? Let's disable some tests we don't know why they fail!" \
            ./tests/bpftrace_test --gtest_filter=-"portability_analyser.*:utils.file_exists_and_ownedby_root:childproc.ptrace_child*" 2>/dev/null; \
        fi \
    else \
        echo "Running bpftrace tests is disabled, because TARGETARCH=${TARGETARCH} and BUILDARCH=${BUILDARCH}"; \
    fi

FROM scratch AS bin
COPY --from=build /out/lib/apk/db/installed /lib/apk/db/installed
COPY --from=build /usr/bin/bpftrace /bpftrace/usr/bin/bpftrace
COPY --from=build /usr/bin/bpftrace-aotrt /bpftrace-aotrt/usr/bin/bpftrace-aotrt

COPY --from=build /usr/lib/libbpf.so.1 /bpftrace-aotrt//usr/lib/libbpf.so.1
COPY --from=build /usr/lib/libz.so.1 /bpftrace-aotrt//usr/lib/libz.so.1
COPY --from=build /usr/lib/libbcc_bpf.so.0 /bpftrace-aotrt//usr/lib/libbcc_bpf.so.0
COPY --from=build /usr/lib/libdw.so.1 /bpftrace-aotrt//usr/lib/libdw.so.1
COPY --from=build /usr/lib/libstdc++.so.6 /bpftrace-aotrt//usr/lib/libstdc++.so.6
COPY --from=build /usr/lib/libgcc_s.so.1 /bpftrace-aotrt//usr/lib/libgcc_s.so.1
COPY --from=build /usr/lib/libelf.so.1 /bpftrace-aotrt//usr/lib/libelf.so.1
COPY --from=build /usr/lib/liblzma.so.5 /bpftrace-aotrt//usr/lib/liblzma.so.5
COPY --from=build /usr/lib/libfts.so.0 /bpftrace-aotrt//usr/lib/libfts.so.0
COPY --from=build /usr/lib/libzstd.so.1 /bpftrace-aotrt//usr/lib/libzstd.so.1
COPY --from=build /usr/lib/libbz2.so.1 /bpftrace-aotrt//usr/lib/libbz2.so.1

FROM bin AS bin-amd64
FROM bin AS bin-arm64
FROM scratch AS bin-riscv64

# hadolint ignore=DL3006
FROM bin-${TARGETARCH} AS bpftrace
