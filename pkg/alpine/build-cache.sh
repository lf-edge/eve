#!/bin/sh
set -e

bail() {
  echo "$*"
  exit 1
}

[ "$#" -gt 2 ] || bail "Usage: $0 <alpine version> <path to the cache> [packages...]"

if echo "$1" | grep -q edge; then
  ALPINE_VERSION=$1
else
  ALPINE_VERSION=v$1
fi

ALPINE_URL="$(cat /etc/apk/cache.url)"
ALPINE_REPO="$ALPINE_URL/$ALPINE_VERSION"
ALPINE_RELEASE="$ALPINE_URL/$(dirname "$ALPINE_VERSION")"
CACHE="$2/$(apk --print-arch)"
ROOTFS="$CACHE/../rootfs"
shift 2

# optionally initialize the cache
[ ! -d "$CACHE" ] && mkdir -p "$CACHE"

# check for existing packages in the cache: we NEVER overwrite packages
#shellcheck disable=SC2068
for p in ${@}; do
  if ! ls "$CACHE/${p}"-[0-9]*.apk >/dev/null 2>&1; then
    PKGS="$PKGS $p"
  fi
done

# apk resolves dependencies only in the repositories it is given, and the
# packages of community and testing depend on the ones in main. apk 3
# fetches nothing and still exits 0 when a dependency cannot be resolved.
REPOS="-X $ALPINE_RELEASE/main -X $ALPINE_RELEASE/community"
case "$ALPINE_VERSION" in
  */main|*/community) ;;
  *) REPOS="$REPOS -X $ALPINE_REPO" ;;
esac

# fetch the missing packages
# shellcheck disable=SC2086
if [ -n "$PKGS" ]; then
   apk fetch $REPOS --no-cache --recursive -o "$CACHE" $PKGS
   for p in $PKGS; do
      ls "$CACHE/$p"-[0-9]*.apk > /dev/null 2>&1 || bail "$p was not fetched from $ALPINE_VERSION"
   done
fi

# index the cache
rm -f "$CACHE"/APKINDEX*
apk index --rewrite-arch "$(apk --print-arch)" -o "$CACHE/APKINDEX.unsigned.tar.gz" "$CACHE"/*.apk
cp "$CACHE/APKINDEX.unsigned.tar.gz" "$CACHE/APKINDEX.tar.gz"
abuild-sign "$CACHE/APKINDEX.tar.gz"

mkdir -p "$ROOTFS/etc/apk"
cp -r /etc/apk/keys "$ROOTFS/etc/apk"
cp ~/.abuild/*.rsa.pub "$ROOTFS/etc/apk/keys/"
cp ~/.abuild/*.rsa.pub /etc/apk/keys/
echo "$CACHE/.." > "$ROOTFS/etc/apk/repositories"
apk add -X "$CACHE/.." --no-cache --no-logfile --initdb -p "$ROOTFS" busybox
# apk 2 created these directories when it initialized a root, apk 3 does not.
# Every package image starts from this root and most of them never install
# alpine-baselayout, which would bring them.
mkdir -p "$ROOTFS/proc" "$ROOTFS/tmp" "$ROOTFS/var/cache/apk" "$ROOTFS/var/cache/misc"
chmod 0555 "$ROOTFS/proc"
chmod 1777 "$ROOTFS/tmp"
