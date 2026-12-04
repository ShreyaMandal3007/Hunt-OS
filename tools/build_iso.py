#!/usr/bin/env python3
"""
Hunt OS - ISO-9660 El Torito Base Image Builder (Base ISO without Tor)
Generates a standards-compliant bootable ISO-9660 El Torito image
(`target/hunt_base_no_tor.iso`) wrapping `target/disk.img` (Hard Disk Emulation)
so QEMU/BIOS boots identically via `-cdrom` while keeping base ISO well under 50 MB.
"""

import argparse
import os
import struct


def pad_to(data: bytes, align: int) -> bytes:
    rem = len(data) % align
    return data if rem == 0 else data + (b"\x00" * (align - rem))


def build_pvd(total_sectors: int) -> bytes:
    pvd = bytearray(2048)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"LINUX".ljust(32, b" ")
    pvd[40:72] = b"HUNT_OS_BASE".ljust(32, b" ")
    struct.pack_into("<II", pvd, 80, total_sectors, total_sectors)  # little+big? Both-endian:
    pvd[80:84] = struct.pack("<I", total_sectors)
    pvd[84:88] = struct.pack(">I", total_sectors)
    pvd[120:124] = struct.pack("<HH", 1, 1)[0:2] + struct.pack(">H", 1)
    pvd[124:128] = struct.pack("<H", 1) + struct.pack(">H", 1)
    pvd[128:132] = struct.pack("<H", 2048) + struct.pack(">H", 2048)
    # Minimal Root Directory Record at offset 156 (34 bytes)
    root = bytearray(34)
    root[0] = 34
    root[2:6] = struct.pack("<I", 20)
    root[6:10] = struct.pack(">I", 20)
    root[10:14] = struct.pack("<I", 2048)
    root[14:18] = struct.pack(">I", 2048)
    root[25] = 0x02  # Directory
    root[28:32] = struct.pack("<H", 1) + struct.pack(">H", 1)
    root[32] = 1
    root[33] = 0
    pvd[156 : 156 + 34] = root
    return bytes(pvd)


def build_boot_record(catalog_lba: int) -> bytes:
    br = bytearray(2048)
    br[0] = 0
    br[1:6] = b"CD001"
    br[6] = 1
    br[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", br, 71, catalog_lba)
    return bytes(br)


def build_terminator() -> bytes:
    t = bytearray(2048)
    t[0] = 255
    t[1:6] = b"CD001"
    t[6] = 1
    return bytes(t)


def build_boot_catalog(img_lba: int) -> bytes:
    cat = bytearray(2048)
    # Validation Entry (32 bytes)
    val = bytearray(32)
    val[0] = 0x01  # Header ID
    val[1] = 0x00  # 80x86
    val[4:28] = b"HUNT OS EL TORITO".ljust(24, b"\x00")
    val[30] = 0x55
    val[31] = 0xAA
    words = struct.unpack("<16H", val)
    csum = (-sum(words)) & 0xFFFF
    struct.pack_into("<H", val, 28, csum)
    cat[0:32] = val

    # Initial / Default Entry (32 bytes): 0x88 bootable, media=0x04 (Hard Disk Emulation)
    ent = bytearray(32)
    ent[0] = 0x88
    ent[1] = 0x04  # Hard disk emulation (sets DL=0x80 and exposes image sectors cleanly)
    struct.pack_into("<H", ent, 6, 1)  # Sector count (MBR first 512B sector)
    struct.pack_into("<I", ent, 8, img_lba)
    cat[32:64] = ent
    return bytes(cat)


def build_root_dir() -> bytes:
    d = bytearray(2048)
    # '.' and '..'
    for off, name in ((0, b"\x00"), (34, b"\x01")):
        rec = bytearray(34)
        rec[0] = 34
        rec[2:6] = struct.pack("<I", 20)
        rec[6:10] = struct.pack(">I", 20)
        rec[10:14] = struct.pack("<I", 2048)
        rec[14:18] = struct.pack(">I", 2048)
        rec[25] = 0x02
        rec[28:32] = struct.pack("<H", 1) + struct.pack(">H", 1)
        rec[32] = 1
        rec[33] = name[0]
        d[off : off + 34] = rec
    return bytes(d)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--disk", default="target/disk.img")
    parser.add_argument("--out", default="target/hunt_base_no_tor.iso")
    args = parser.parse_args()

    disk = pad_to(open(args.disk, "rb").read(), 2048)
    img_sectors = len(disk) // 2048
    img_lba = 21
    total_sectors = img_lba + img_sectors

    iso = (
        b"\x00" * (16 * 2048)        # LBA 0..15 System Area
        + build_pvd(total_sectors)   # LBA 16 Primary Volume Descriptor
        + build_boot_record(19)      # LBA 17 El Torito Boot Record -> Catalog at 19
        + build_terminator()         # LBA 18 Volume Set Terminator
        + build_boot_catalog(img_lba)# LBA 19 Boot Catalog -> disk image at 21
        + build_root_dir()           # LBA 20 Root Directory
        + disk                       # LBA 21.. Disk Image
    )
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(iso)
    print(f"[ISO] Built base ISO (no Tor bundled) -> {args.out} ({len(iso)} bytes / {len(iso)/(1024*1024):.2f} MiB)")


if __name__ == "__main__":
    main()
