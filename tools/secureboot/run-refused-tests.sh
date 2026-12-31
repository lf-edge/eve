#!/bin/bash
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# run-refused-tests.sh <out dir> [<test>:<variant>...]
#
# Runs the refused-upgrade evetests, one after the other, each on the dist root
# that mk-refused-targets.sh laid out for it under <out dir>/dist-neg/. Without
# arguments it runs all five. One log per test goes to <out dir>/logs/ and a
# verdict line per test to <out dir>/logs/progress.log.
#
# Environment: as for any evetest run with a local live image. EVETEST_ORG and
# EVETEST_API_PORT are passed through when set, so several runs can use
# different ports. A and B are the versions in <out dir>/versions.env.

set -u

OUT=${1:?usage: run-refused-tests.sh <out dir> [<test>:<variant>...]}
shift
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=/dev/null
. "$OUT/versions.env"
mkdir -p "$OUT/logs"

if [ $# -eq 0 ]; then
   set -- TestSecureBootUnsignedStage2Refused:unsigned \
      TestSecureBootVerityBadSignature:badsig \
      TestSecureBootVerityUnsigned:nosig \
      TestSecureBootInitrdRejected:rejinitrd \
      TestSecureBootKernelWithoutInitrd:noinitrd
fi

for TV in "$@"; do
   T=${TV%%:*}
   V=${TV##*:}
   L=$OUT/logs/$T.log
   echo "=== $T [$V] start $(date)" >> "$OUT/logs/progress.log"
   EVETEST_EVE_LIVE_IMAGE=true \
      EVETEST_EVE_DIST_DIR=$OUT/dist-neg/$V \
      EVETEST_EVE_VERSION=$A_VERSION \
      EVETEST_SIGNED_UPGRADE_VERSION=$B_VERSION \
      EVETEST_EVE_FIRMWARE_DIR=$OUT/dist-neg/$V/fw \
      make -C "$REPO" evetest NAME="$T" > "$L" 2>&1
   echo "=== $T [$V] rc=$? $(date) $(grep -aE '^--- (PASS|FAIL)' "$L" | tr '\n' ' ')" >> "$OUT/logs/progress.log"
done
