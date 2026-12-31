# Copyright (c) 2023-2025 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# This file is included by the main Makefile.
# Five variables are used as input for the kernel build:
#   ZARCH - architecture (amd64, arm64)
#   PLATFORM - platform (generic, nvidia, rt, imx*) based on these two
#              variables we set kernel version, commit hash and branch
#              when new kernel is built and pushed to the corresponding
#              dockerhub
#   HV - hypervisor (kvm, k, mini)
#   KERNEL_COMMIT_xxx variable must be manually updated
#   KERNEL_CONFIG_FLAVOR - optional, used to select kernel's docker tag
#                          which corresponds to the kernel config file

KERNEL_COMPILER=gcc

# kernel may have severla config files eve-<KERNEL_CONFIG_FLAVOR>_defconfig
# this variable can be passed to the make command line to select
# by default the flavor is empty to keep compatibility with the old EVE version
KERNEL_CONFIG_FLAVOR ?=

PLATFORMS_amd64=generic rt ai-generic
PLATFORMS_arm64=generic nvidia-jp5 nvidia-jp6 nvidia-jp7 nvidia-gb imx8mp_pollux imx8mp_epc_r3720 imx8mq_evk qcom-qli
PLATFORMS_riscv64=generic
ARCHS=amd64 arm64 riscv64

# check if ZARCH is supported
ifeq (, $(filter $(ZARCH), $(ARCHS)))
    $(error "Unsupported architecture $(ZARCH)")
endif

# check if PLATFORM is supported
ifeq (, $(filter $(PLATFORM), $(PLATFORMS_$(ZARCH))))
    $(error "Unsupported combination of ZARCH=$(ZARCH) and PLATFORM=$(PLATFORM)")
endif

ifeq ($(ZARCH), amd64)
    KERNEL_VERSION=v6.18.66
    KERNEL_FLAVOR=generic
    ifeq ($(PLATFORM), rt)
        KERNEL_CONFIG_FLAVOR=rt
    else ifeq ($(PLATFORM), ai-generic)
        # hwe plus the NVIDIA open kernel modules and GSP firmware, which the
        # eve-kernel build signs with its own key (MODULE_SIG_FORCE). eve-k only.
        ifneq ($(HV), k)
            $(error "PLATFORM=ai-generic requires HV=k")
        endif
        KERNEL_CONFIG_FLAVOR=ai
    else ifeq ($(HV), k)
        KERNEL_CONFIG_FLAVOR=hwe
    else
        KERNEL_CONFIG_FLAVOR=core
    endif
else ifeq ($(ZARCH), arm64)
    ifeq (qcom-qli, $(findstring qcom-qli,$(PLATFORM)))
        KERNEL_FLAVOR=qcom-qli
        KERNEL_VERSION=v6.18.44
    else ifeq (, $(findstring nvidia,$(PLATFORM)))
        KERNEL_FLAVOR=generic
        KERNEL_VERSION=v6.1.155
    else
        KVER_nvidia=v5.10.192
        KVER_nvidia-jp5=v5.10.192
        KVER_nvidia-jp6=v5.15.185
        KVER_nvidia-jp7=v6.8.12
        KVER_nvidia-gb=v7.0.14

        KERNEL_FLAVOR=$(PLATFORM)
        KERNEL_VERSION=$(KVER_$(PLATFORM))
    endif
else ifeq ($(ZARCH), riscv64)
    KERNEL_VERSION=v6.1.112
    KERNEL_FLAVOR=generic
endif

include kernel-commits.mk

# check if KERNEL_VERSION is defined
ifeq ($(origin KERNEL_VERSION), undefined)
    $(error "KERNEL_VERSION is not defined. did you introduced new platform or ARCH?")
endif

# at this point ZARCH, KERNEL_VERSION and FLAVOR must be defined.
# Check that we defined a commit for combination
ifeq ($(origin KERNEL_COMMIT_$(ZARCH)_$(KERNEL_VERSION)_$(KERNEL_FLAVOR)), undefined)
    $(error "KERNEL_COMMIT_$(ZARCH)_$(KERNEL_VERSION)_$(KERNEL_FLAVOR) is not defined. did you introduce new platform or ARCH?")
endif

KERNEL_CONFIG_FLAVOR := $(if $(KERNEL_CONFIG_FLAVOR),$(KERNEL_CONFIG_FLAVOR)-,)

KERNEL_COMMIT=$(KERNEL_COMMIT_$(ZARCH)_$(KERNEL_VERSION)_$(KERNEL_FLAVOR))
KERNEL_BRANCH = eve-kernel-$(ZARCH)-$(KERNEL_VERSION)-$(KERNEL_FLAVOR)
KERNEL_DOCKER_TAG = $(KERNEL_BRANCH)-$(KERNEL_CONFIG_FLAVOR)$(KERNEL_COMMIT)-$(KERNEL_COMPILER)

# TEMP: the Secure Boot test kernels (eriknordmark/eve-kernel eve-secureboot-6.18.55,
# lf-edge/eve-kernel#299), built locally. Set here rather than on the command line,
# which would append the kernel tag to the EVE version.
ifeq ($(ZARCH)-$(KERNEL_CONFIG_FLAVOR),amd64-core-)
    KERNEL_TAG ?= docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.18.55-generic-core-71a7091bcd0a-nordmark-gcc
else ifeq ($(ZARCH)-$(KERNEL_CONFIG_FLAVOR),amd64-hwe-)
    KERNEL_TAG ?= docker.io/lfedge/eve-kernel:eve-kernel-amd64-v6.18.55-generic-hwe-71a7091bcd0a-nordmark-gcc
endif

# one can override the whole tag from the command line and set it to
# output of make -f Makefile.eve docker-tag-${KERNEL_COMPILER} in github.com/lf-edge/eve-kernel
KERNEL_TAG ?= docker.io/lfedge/eve-kernel:$(KERNEL_DOCKER_TAG)
