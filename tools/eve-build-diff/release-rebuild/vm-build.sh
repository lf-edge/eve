#!/bin/bash
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside the rebuild VM: docs/SIGNING.md "Approving a release" step 3 for
# each target, with checks that the build environment matches the release
# runners where it shows in the image (eve-build-diff's checkout-umask rule).
#
#   vm-build.sh <owner/repo> <tag> <commit> <arch.hv.platform>...
#   vm-build.sh --check-tree <dir>     # the ownership/mode check alone
#
# Progress goes to ~/rebuild/status, one timestamped line per stage; the last
# line is "done" or "FAILED: <reason>". Rebuilt images are copied to
# ~/rebuild/out/<arch.hv.platform>.rootfs.img.
set -uo pipefail
umask 022
PATH=$HOME/bin:$PATH

# Gids the checkout-umask rule in known-diffs.toml accepts.
ALLOWED_GIDS="0 1000 1001"

W=$HOME/rebuild
STATUS=$W/status
stage() { echo "$(date -u +%FT%TZ) $*" | tee -a "$STATUS"; }
die() { stage "FAILED: $*"; exit 1; }

# verify_cross <target> <arch>: a cross build pulls the eve-cross-compilers image
# the tag's Dockerfiles name, instead of rebuilding it under emulation, so the
# image's index and platform manifests must verify under eve-cosign.sh. The
# script is the one release-rebuild.sh copied from its own checkout, not the
# tag's, so the tag cannot relax the policy it is checked against.
verify_cross() {
  local t=$1 arch=$2 q refs ref index n out sigs
  sigs=$W/cross-compilers.$arch.sigs
  case $arch in
    arm64) q=qemu-aarch64 ;;
    riscv64) q=qemu-riscv64 ;;
    *) die "$t: no qemu binfmt name for $arch" ;;
  esac
  [ -e "/proc/sys/fs/binfmt_misc/$q" ] || die "$t: no $q binfmt; provision the VM with cross"
  [ -x "$HOME/bin/cosign" ] || die "$t: no cosign; provision the VM with cross"
  [ -f "$HOME/eve-cosign.sh" ] || die "$t: no eve-cosign.sh; provision the VM with cross"
  refs=$(grep -rhoE 'lfedge/eve-cross-compilers:[0-9a-f]+' "$W/eve/pkg" --include=Dockerfile | sort -u)
  [ -n "$refs" ] || die "$t: the tag pins no eve-cross-compilers image"
  [ "$(wc -l <<< "$refs")" = 1 ] || die "$t: the tag pins more than one eve-cross-compilers image: $refs"
  ref=docker.io/$refs
  index=$(docker buildx imagetools inspect --format '{{json .Manifest}}' "$ref" | jq -r .digest) || die "$t: cannot resolve $ref"
  case $index in sha256:*) ;; *) die "$t: cannot resolve $ref" ;; esac
  {
    echo "eve-cross-compilers@$index"
    docker buildx imagetools inspect --raw "$ref" |
      jq -r '.manifests[] | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") | "eve-cross-compilers@\(.digest)"'
  } > "$sigs" || die "$t: cannot list the manifests of $ref"
  n=$(wc -l < "$sigs")
  out=$(EVE_COSIGN_ENFORCE=true bash "$HOME/eve-cosign.sh" verify "$sigs" 2>&1) ||
    die "$t: $ref does not verify: $(tail -1 <<< "$out")"
  stage "$t: $ref verified, index $index and $((n - 1)) platform manifests"
}

# Every file COPY'd into a package keeps its checkout gid and mode, so check
# the checkout before spending hours on it.
check_tree() {
  local dir=$1 bad n
  local gidexpr=()
  for g in $ALLOWED_GIDS; do gidexpr+=(-not -gid "$g"); done
  bad=$(find "$dir" "${gidexpr[@]}" -print | head -5)
  [ -z "$bad" ] || { echo "files with a gid outside {$ALLOWED_GIDS}:"; echo "$bad"; return 1; }
  bad=$(find "$dir" -not -type l -perm /022 -print | head -5)
  [ -z "$bad" ] || { echo "group- or other-writable files (umask not 022):"; echo "$bad"; return 1; }
  n=$(find "$dir" | wc -l)
  echo "$n entries, gids within {$ALLOWED_GIDS}, no group/other write"
}

if [ "${1:-}" = --check-tree ]; then
  check_tree "$2"
  exit
fi

[ $# -ge 4 ] || { echo "usage: $0 <owner/repo> <tag> <commit> <arch.hv.platform>..." >&2; exit 2; }
REPO=$1 TAG=$2 COMMIT=$3
shift 3
[ ! -e "$W" ] || { echo "$W exists; a rebuild must start from a fresh VM" >&2; exit 1; }
mkdir -p "$W/out" "$W/logs"

stage "begin $REPO $TAG $COMMIT targets: $*"
gid=$(id -g)
case " $ALLOWED_GIDS " in *" $gid "*) ;; *) die "primary gid $gid is not one of {$ALLOWED_GIDS}" ;; esac
[ "$(umask)" = 0022 ] || die "umask $(umask)"
id -nG | grep -qw docker || die "$(id -un) is not in the docker group"
docker info > /dev/null 2>&1 || die "docker is not usable as $(id -un)"
docker buildx version > /dev/null 2>&1 || die "docker buildx missing"
go version > /dev/null 2>&1 || die "go missing (make builds linuxkit from source)"
stage "env: $(id) umask $(umask) $(go version | cut -d' ' -f3) $(docker --version)"

git clone --branch "$TAG" "https://github.com/$REPO" "$W/eve" > "$W/logs/clone.log" 2>&1 || die "clone failed"
head=$(git -C "$W/eve" rev-parse HEAD)
[ "$head" = "$COMMIT" ] || die "tag $TAG is $head here, $COMMIT on GitHub"
out=$(check_tree "$W/eve") || die "checkout: $out"
stage "clone $head: $out"

cd "$W/eve" || die "cd"
# The Makefile takes the version from git describe, which picks the newest of
# several tags on one commit; the release was built before any later tag.
described=$(git describe --always --tags)
[ "$described" = "$TAG" ] || stage "git describe says $described; building as $TAG (REPO_TAG)"
for t in "$@"; do
  IFS=. read -r arch hv platform <<< "$t"
  img=dist/$arch/$TAG/installer/rootfs.img
  if [ -n "${FAKE_BUILD:-}" ]; then
    # Plumbing test only: the release's own rootfs stands in for the build.
    stage "$t FAKE_BUILD from $FAKE_BUILD"
    mkdir -p "$(dirname "$img")"
    cid=$(docker create "$FAKE_BUILD" /none) || die "docker create $FAKE_BUILD"
    docker cp "$cid:/bits/rootfs.img" "$img" > /dev/null || die "docker cp"
    docker rm "$cid" > /dev/null
    cp "$img" "$W/out/$t.rootfs.img" || die "copy $img"
    stage "$t rootfs $(sha256sum < "$W/out/$t.rootfs.img" | cut -d' ' -f1)"
    continue
  fi
  extra=()
  if [ "$arch" != "$(dpkg --print-architecture)" ]; then
    verify_cross "$t" "$arch"
    extra=(-o eve-cross-compilers -o pkg/cross-compilers)
  fi
  stage "$t pkgs start"
  plog=$W/logs/$t.pkgs.log
  make HV="$hv" ZARCH="$arch" PLATFORM="$platform" REPO_TAG="$TAG" FORCE_BUILD=--force \
    -o eve-alpine -o eve-alpine-base -o pkg/alpine -o pkg/alpine-base "${extra[@]}" pkgs > "$plog" 2>&1 &
  pid=$! seen=0
  while kill -0 "$pid" 2> /dev/null; do
    sleep 60
    n=$(grep -c '^Building "lfedge/' "$plog" || true)
    [ "$n" = "$seen" ] && continue
    seen=$n
    stage "$t pkgs: $n started, now $(grep -o '^Building "lfedge/[^:]*' "$plog" | tail -1 | sed 's|.*lfedge/||')"
  done
  wait "$pid" || die "$t pkgs failed, see $plog"
  stage "$t rootfs start"
  make HV="$hv" ZARCH="$arch" PLATFORM="$platform" REPO_TAG="$TAG" rootfs > "$W/logs/$t.rootfs.log" 2>&1 ||
    die "$t rootfs failed, see $W/logs/$t.rootfs.log"
  [ -f "$img" ] || die "$t: no $img"
  cp "$img" "$W/out/$t.rootfs.img" || die "copy $img"
  stage "$t rootfs $(sha256sum < "$W/out/$t.rootfs.img" | cut -d' ' -f1)"
done
stage "done"
