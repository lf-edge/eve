#!/bin/bash
#
# Copyright (c) 2024 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0

#SRCDIR is the container rootfs directory of the image
# ie /persist/vault/volumes/*container directory
#DESTFILE is the qcow2 file
#RAWFILE is the temporary raw image, removed on exit
# 1) Build an ext4 filesystem image populated from SRCDIR (mke2fs -d)
# 2) Convert it to a qcow2 file

echo "$(date -Ins -u) Starting copy-image-to-qcow.sh"

SRCDIR=$1
DESTFILE=$2
RAWFILE=$3

if [ ! -d "$SRCDIR" ]; then
   echo "$SRCDIR does not exist"
   exit 1
fi

if [ -z "$RAWFILE" ]; then
   echo "Usage: $0 SRCDIR DESTFILE RAWFILE"
   exit 1
fi

if [ -f "$DESTFILE" ]; then
   echo "$DESTFILE already exists"
   exit 1
fi

trap 'rm -f "$RAWFILE"' EXIT

SIZEMB=$(du -sm "$SRCDIR"/ | awk '{print $1}')
#Allocate twice the size of SRCDIR to leave room for the ext4 metadata.
#It does not cost us anything allocating more space here since the files are sparse.
SIZEMB=$((SIZEMB * 2))

rm -f "$RAWFILE"
if ! mke2fs -q -t ext4 -d "$SRCDIR" "$RAWFILE" "$SIZEMB""M"; then
   echo "Failed to build ext4 image $RAWFILE from $SRCDIR"
   exit 1
fi

if ! qemu-img convert -O qcow2 "$RAWFILE" "$DESTFILE"; then
   echo "Failed to convert $RAWFILE to qcow2 file $DESTFILE, deleting it"
   rm -f "$DESTFILE"
   exit 1
fi
qemu-img info -U --output=json "$DESTFILE"
echo "$(date -Ins -u) Converted $SRCDIR to $DESTFILE"
exit 0
