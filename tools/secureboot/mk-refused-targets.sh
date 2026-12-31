#!/bin/bash
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# mk-refused-targets.sh <variant>...
#
# Lays out the evetest dist roots for the refused-upgrade tests
# (evetest/tests/security/secureboot_refused_test.go). Each root holds a signed
# build A as the initial image and a variant of build B as the upgrade target:
#
#   unsigned    B's unsigned rootfs: its stage-2 is not db-signed
#   badsig      signed B with the root hash signed by a key that is not in db
#   nosig       signed B with the root hash signature stripped (sig_len=0)
#   rejinitrd   signed B whose stage-2 names an initrd that is not in its memdisk
#   noinitrd    signed B whose stage-2 boots the kernel without any initrd
#
# A and B are two kvm builds of the same tree with different versions. The
# variants edit B only.
#
# Environment (all required):
#   A_DIR          the evetest dist directory of signed A, <dist>/amd64/<version>,
#                  holding live.qcow2 and installer/{rootfs.img,eve_version,
#                  config.img,firmware/OVMF*.fd}
#   B_BUILD        the dist directory of B as `make live` wrote it, with the
#                  unsigned installer/{rootfs.img,eve_version,config.img}
#   B_SIGNED       the signed rootfs.img of B
#   SIGNER         the signer image, built from tools/secureboot
#   KEYS           directory with the db key and certificate (db.key, db.crt)
#   SNAKEOIL_KEYS  directory with db.key and db.crt of a key the firmware's db
#                  does not hold (the OVMF snakeoil key)
#   OUT            output directory; the roots are $OUT/dist-neg/<variant>, and
#                  $OUT/versions.env names the two versions for the tests
#
# The target needs a live.qcow2 for the harness to find its version. It is a
# link to A's, which the upgrade does not read: the device downloads B's
# installer/rootfs.img.

set -euo pipefail

: "${A_DIR:?}" "${B_BUILD:?}" "${B_SIGNED:?}" "${SIGNER:?}" "${KEYS:?}" "${SNAKEOIL_KEYS:?}" "${OUT:?}"
REPO=$(cd "$(dirname "$0")/../.." && pwd)
A_V=$(basename "$A_DIR")
B_V=$(cat "$B_BUILD/installer/eve_version")
BU=$B_BUILD/installer/rootfs.img
N=$OUT/work
mkdir -p "$N" "$OUT/dist-neg"
log() { echo "[$(date '+%F %T')] $*" | tee -a "$OUT/mk-refused-targets.log"; }
die() { log "FAIL: $*"; exit 1; }

if [ ! -s "$BU" ] || [ ! -s "$B_SIGNED" ]; then die "no unsigned or signed rootfs of $B_V"; fi
[ "$(cat "$A_DIR/installer/eve_version")" = "$A_V" ] || die "eve_version of $A_V"
printf 'A_VERSION=%s\nB_VERSION=%s\n' "$A_V" "$B_V" > "$OUT/versions.env"

# lay_out <variant> <rootfs.img of B>
lay_out() {
   local V=$1 ROOTFS=$2 D=$OUT/dist-neg/$1 f
   rm -rf "$D"
   mkdir -p "$D/amd64/$A_V/installer" "$D/amd64/$B_V/installer" "$D/fw"
   ln "$A_DIR/live.qcow2" "$D/amd64/$A_V/live.qcow2"
   ln "$A_DIR/live.qcow2" "$D/amd64/$B_V/live.qcow2"
   for f in rootfs.img eve_version config.img; do
      ln "$A_DIR/installer/$f" "$D/amd64/$A_V/installer/$f"
   done
   for f in eve_version config.img; do
      cp "$B_BUILD/installer/$f" "$D/amd64/$B_V/installer/$f"
   done
   cp "$ROOTFS" "$D/amd64/$B_V/installer/rootfs.img"
   for f in "$A_DIR"/installer/firmware/OVMF*.fd; do ln "$f" "$D/fw/"; done
   log "laid out $V: B rootfs $(stat -c %s "$D/amd64/$B_V/installer/rootfs.img") bytes, sha256 $(sha256sum "$D/amd64/$B_V/installer/rootfs.img" | cut -c1-16)"
}

# desc_offset <rootfs.img>: byte offset of the verity descriptor area, the
# squashfs size rounded up to 1 MiB
desc_offset() {
   local BYTES
   BYTES=$(od -An -tu8 -j40 -N8 "$1" | tr -d ' ')
   echo $(( ( (BYTES + 4095) / 4096 * 4096 + 1048575) / 1048576 * 1048576 ))
}

# edit_desc <src rootfs.img> <out rootfs.img> <sig_len> [<p7s>]: the signed
# rootfs with its descriptor's sig_len set and the signature block replaced by
# <p7s>, or zeros
edit_desc() {
   local SRC=$1 OUTIMG=$2 LEN=$3 P7S=${4:-} DOFF
   DOFF=$(desc_offset "$SRC")
   cp "$SRC" "$OUTIMG"
   dd if="$OUTIMG" bs=4096 skip=$((DOFF / 4096)) count=1 status=none | tr -d '\0' > "$N/desc"
   [ "$(head -1 "$N/desc")" = EVE-VERITY-1 ] || die "no descriptor at $DOFF in $SRC"
   sed -i "s/^sig_len=[0-9]*$/sig_len=$LEN/" "$N/desc"
   grep -q "^sig_len=$LEN$" "$N/desc" || die "sig_len not set"
   head -c 4096 /dev/zero | dd of="$OUTIMG" bs=4096 seek=$((DOFF / 4096)) conv=notrunc status=none
   dd if="$N/desc" of="$OUTIMG" bs=4096 seek=$((DOFF / 4096)) conv=notrunc status=none
   head -c 16384 /dev/zero | dd of="$OUTIMG" bs=4096 seek=$((DOFF / 4096 + 1)) conv=notrunc status=none
   if [ -n "$P7S" ]; then
      dd if="$P7S" of="$OUTIMG" bs=4096 seek=$((DOFF / 4096 + 1)) conv=notrunc status=none
   fi
}

# signer_variant <variant>: re-signs B's unsigned rootfs with a copy of
# sign-image.sh edited for the variant (each old/new pair must match once)
signer_variant() {
   local V=$1 O
   O=$N/out-$V
   python3 -I - "$REPO/tools/secureboot/sign-image.sh" "$N/sign-image-$V.sh" "$V" <<'EOF' || die "edit of sign-image.sh for $V"
import sys
src, dst, which = sys.argv[1:4]
s = open(src).read()
edits = {
    "rejinitrd": [(r"set boot_dev=(memdisk)\n'", r"set boot_dev=(memdisk)\nset initrd=$boot_dev/boot/missing.img\n'")],
    "noinitrd": [(
        'cat "$R/EFI/BOOT/grub.cfg"\n   } > $M/grub.cfg\n',
        "sed 's/if \\$load_initrd_cmd \\$ucode \\$initrd; then true/if true; then true/' \"$R/EFI/BOOT/grub.cfg\"\n"
        "   } > $M/grub.cfg\n"
        "   grep -q 'if true; then true; else echo \"initrd rejected\"' $M/grub.cfg\n")],
}[which]
for old, new in edits:
    assert s.count(old) == 1, (which, old, s.count(old))
    s = s.replace(old, new)
open(dst, "w").write(s)
EOF
   chmod +x "$N/sign-image-$V.sh"
   rm -rf "$O"
   mkdir -p "$O"
   docker run --rm -v "$KEYS:/keys:ro" -v "$O:/out" -v "$BU:/in/rootfs.img:ro" \
      -v "$N/sign-image-$V.sh:/sign-image.sh:ro" "$SIGNER" > "$N/sign-$V.log" 2>&1 || die "signer $V ($N/sign-$V.log)"
   docker run --rm -v "$O:/out" --entrypoint chown "$SIGNER" -R "$(id -u):$(id -g)" /out
   [ -s "$O/rootfs.img" ] || die "no signed rootfs for $V"
}

for V in "$@"; do
   log "variant $V"
   case $V in
   unsigned)
      lay_out unsigned "$BU"
      ;;
   badsig)
      DOFF=$(desc_offset "$B_SIGNED")
      dd if="$B_SIGNED" bs=4096 skip=$((DOFF / 4096)) count=1 status=none | tr -d '\0' | sed -n 's/^root_hash=//p' | tr -d '\n' > "$N/roothash"
      [ "$(stat -c %s "$N/roothash")" = 64 ] || die "root hash is not 64 hex digits"
      openssl smime -sign -nocerts -noattr -binary -in "$N/roothash" -inkey "$SNAKEOIL_KEYS/db.key" -signer "$SNAKEOIL_KEYS/db.crt" \
         -outform der -out "$N/roothash-snakeoil.p7s" || die "openssl"
      edit_desc "$B_SIGNED" "$N/badsig.img" "$(stat -c %s "$N/roothash-snakeoil.p7s")" "$N/roothash-snakeoil.p7s"
      lay_out badsig "$N/badsig.img"
      ;;
   nosig)
      edit_desc "$B_SIGNED" "$N/nosig.img" 0
      lay_out nosig "$N/nosig.img"
      ;;
   rejinitrd | noinitrd)
      # shellcheck disable=SC2016 # the pattern holds literal GRUB variables
      unsquashfs -cat "$BU" EFI/BOOT/grub.cfg | grep -q 'if \$load_initrd_cmd \$ucode \$initrd; then true; else echo "initrd rejected"' ||
         die "the boot entry of $B_V has no initrd check"
      signer_variant "$V"
      lay_out "$V" "$N/out-$V/rootfs.img"
      ;;
   *) die "unknown variant $V" ;;
   esac
done
log "done: $*"
