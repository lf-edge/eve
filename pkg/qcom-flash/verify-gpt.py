#!/usr/bin/env python3
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Check a qcom-ptool generated LUN 0 GPT against the EVE layout.

Usage: verify-gpt.py <eve-lun0.yaml> <gpt_main0.bin> <gpt_backup0.bin>

Parses the primary GPT (protective MBR + header + entries) and the backup
partition entries written by qcom-ptool, and checks that every partition of
the EVE layout is present in order with the expected label, type GUID, unique
GUID, size and attributes. This guards the GRUB gptprio priority/successful
bits (49 and 56) that qcom-ptool sets on IMGA.
"""
# pylint: disable=invalid-name  # the module name is the script's name

import struct
import sys
import uuid
import zlib

import yaml

SECTOR = 4096


def _bool(value):
    return value is True or str(value).lower() == "true"


def parse_layout(path):
    """Return the expected partitions of the EVE layout file."""
    with open(path, encoding="utf-8") as layout:
        nodes = yaml.safe_load(layout)["partitions"]
    parts = []
    for node in nodes:
        size = str(node["size"])
        assert size.endswith("KB"), size
        # bits 2 (bootable) and 60 (readonly) come from the named fields,
        # everything else of "attributes" is kept as-is
        attrs = int(str(node.get("attributes", "0")), 16) & ~((1 << 2) | (1 << 60))
        # GRUB gptprio fields (ChromeOS layout)
        attrs |= (int(node.get("gptprio-priority", 0)) & 0xF) << 48
        attrs |= (int(node.get("gptprio-tries-left", 0)) & 0xF) << 52
        if _bool(node.get("gptprio-successful", False)):
            attrs |= 1 << 56
        parts.append({
            "name": str(node["name"]),
            "type": uuid.UUID(str(node["type-guid"])),
            "uuid": uuid.UUID(str(node["unique-guid"])) if "unique-guid" in node else None,
            "size_kb": int(size[:-2]),
            "attrs": attrs,
            "readonly": _bool(node.get("readonly", True)),
        })
    return parts


def parse_entries(blob, count, size):
    """Return the used entries of a GPT partition entry array."""
    entries = []
    for i in range(count):
        raw = blob[i * size:(i + 1) * size]
        type_guid = uuid.UUID(bytes_le=raw[0:16])
        if type_guid.int == 0:
            continue
        uniq = uuid.UUID(bytes_le=raw[16:32])
        first, last, attrs = struct.unpack("<QQQ", raw[32:56])
        name = raw[56:128].decode("utf-16-le").rstrip("\0")
        entries.append({"name": name, "type": type_guid, "uuid": uniq,
                        "first": first, "last": last, "attrs": attrs})
    return entries


def fail(msg):
    """Print an error and exit."""
    print("verify-gpt: ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def read_entries(main_bin, backup_bin):
    """Check the primary GPT and the backup entries, return the used entries."""
    with open(main_bin, "rb") as fh:
        primary = fh.read()
    with open(backup_bin, "rb") as fh:
        backup = fh.read()

    hdr = primary[SECTOR:SECTOR + 92]
    if hdr[0:8] != b"EFI PART":
        fail(f"no GPT header at LBA 1 (sector size {SECTOR})")
    hdr_crc = struct.unpack("<I", hdr[16:20])[0]
    check = bytearray(primary[SECTOR:SECTOR + struct.unpack("<I", hdr[12:16])[0]])
    check[16:20] = b"\0\0\0\0"
    if zlib.crc32(check) != hdr_crc:
        fail("primary GPT header CRC mismatch")
    entries_lba, num_entries, entry_size, entries_crc = struct.unpack("<QIII", hdr[72:92])
    # UEFI requires at least 16KB for the partition entry array, EVE's GRUB
    # (gptprio.next) refuses smaller ones ("invalid GPT entry table size")
    table_size = num_entries * entry_size
    if table_size < 16384:
        fail(f"partition entry array is {table_size} bytes "
             f"({num_entries} x {entry_size}), the minimum is 16384")
    first_usable = struct.unpack("<Q", hdr[40:48])[0]
    if entries_lba * SECTOR + table_size > first_usable * SECTOR:
        fail("partition entry array overlaps the first usable sector")
    blob = primary[entries_lba * SECTOR:entries_lba * SECTOR + table_size]
    if zlib.crc32(blob) != entries_crc:
        fail("primary GPT partition entries CRC mismatch")
    # gpt_backup0.bin holds the backup entries followed by the backup header
    if backup[:len(blob)] != blob:
        fail("backup GPT partition entries differ from the primary ones")
    return parse_entries(blob, num_entries, entry_size)


def check_partition(exp, act):
    """Check one GPT entry against its expected partition."""
    tag = f"partition '{exp['name']}'"
    if act["name"] != exp["name"]:
        fail(f"{tag}: found label '{act['name']}'")
    if act["type"] != exp["type"]:
        fail(f"{tag}: type {act['type']}, expected {exp['type']}")
    if exp["uuid"] is not None and act["uuid"] != exp["uuid"]:
        fail(f"{tag}: unique GUID {act['uuid']}, expected {exp['uuid']}")
    size = (act["last"] - act["first"] + 1) * SECTOR
    # size 0: last partition, grown to the end of the LUN by patch0.xml
    if exp["size_kb"] and size != exp["size_kb"] * 1024:
        fail(f"{tag}: size {size} bytes, expected {exp['size_kb'] * 1024}")
    want = exp["attrs"] | ((1 << 60) if exp["readonly"] else 0)
    if act["attrs"] != want:
        fail(f"{tag}: attributes 0x{act['attrs']:016X}, expected 0x{want:016X}")
    print(f"verify-gpt: {act['name']:<12} {act['type']} {act['uuid']} "
          f"{size >> 20:4d} MiB attrs=0x{act['attrs']:016X}")


def main():
    """Check the GPT files given on the command line against the layout."""
    layout, main_bin, backup_bin = sys.argv[1:4]
    expected = parse_layout(layout)
    actual = read_entries(main_bin, backup_bin)
    if len(actual) != len(expected):
        fail(f"expected {len(expected)} used entries, found {len(actual)}: "
             f"{[e['name'] for e in actual]}")
    for exp, act in zip(expected, actual):
        check_partition(exp, act)


if __name__ == "__main__":
    main()
