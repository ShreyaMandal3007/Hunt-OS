#!/usr/bin/env python3
"""
Hunt OS - External Host-Side PCAP Leak Auditor
Inspects raw Ethernet frames captured OUTSIDE the guest VM (via QEMU filter-dump
or host/VPS tcpdump) for:
  1) Valid encrypted WireGuard traffic on UDP :51820 (Type 1 148B & Type 4)
  2) IP leaks (clearnet TCP/UDP outside tunnel, e.g., :80/:443 or plaintext payload)
  3) DNS leaks (UDP/TCP :53 outside encrypted tunnel)
  4) WebRTC / STUN / TURN IP-discovery leaks (UDP :3478/:5349/:19302 or RFC 5389 magic)
  5) Plaintext secret confidentiality & non-zero source MAC randomization check
"""

import argparse
import struct
import subprocess
import sys

LEAK_SIGNATURES = [
    b"CLEARNET_IP_LEAK_PROBE",
    b"dnsleak-probe",
    b"WEBRTC_STUN",
    b"MID_TRANSFER_LEAK",
    b"HUNT_CONFIDENTIAL_PAYLOAD_MUST_NOT_LEAK!",
]
STUN_MAGIC = b"\x21\x12\xa4\x42"


def parse_pcap(path: str):
    with open(path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            raise ValueError(f"PCAP file too short ({len(ghdr)} bytes)")
        magic = ghdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError(f"Unsupported PCAP magic: {magic.hex()}")

        packets = []
        while True:
            phdr = f.read(16)
            if not phdr:
                break
            if len(phdr) < 16:
                raise ValueError("Truncated PCAP packet header")
            _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack(endian + "IIII", phdr)
            data = f.read(incl_len)
            if len(data) < incl_len:
                raise ValueError("Truncated PCAP packet data")
            packets.append(data)
        return packets


def fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def fmt_ip(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def audit_pcap(pcap_path: str, forbidden_mac: str | None) -> int:
    packets = parse_pcap(pcap_path)
    print(f"[HOST-PCAP] Captured {len(packets)} Ethernet frame(s) in {pcap_path}")

    wg_type1_count = 0
    wg_type4_count = 0
    leaks = []
    seen_src_macs = set()

    for idx, frame in enumerate(packets):
        if len(frame) < 14:
            continue
        dst_mac = fmt_mac(frame[0:6])
        src_mac = fmt_mac(frame[6:12])
        seen_src_macs.add(src_mac)
        ethertype = struct.unpack("!H", frame[12:14])[0]

        for sig in LEAK_SIGNATURES:
            if sig in frame:
                leaks.append(f"Frame #{idx}: Plaintext forbidden marker {sig!r} leaked onto wire!")

        if STUN_MAGIC in frame:
            leaks.append(f"Frame #{idx}: RFC 5389 WebRTC STUN magic cookie 0x2112A442 leaked onto wire!")

        if forbidden_mac and src_mac.lower() == forbidden_mac.lower():
            leaks.append(f"Frame #{idx}: Burnt-in hardware MAC {src_mac} leaked instead of randomized session MAC!")

        if ethertype == 0x0800 and len(frame) >= 34:  # IPv4
            ihl = (frame[14] & 0x0F) * 4
            proto = frame[23]
            src_ip = fmt_ip(frame[26:30])
            dst_ip = fmt_ip(frame[30:34])
            l4_off = 14 + ihl

            if proto == 6 and len(frame) >= l4_off + 20:  # TCP
                sport, dport = struct.unpack("!HH", frame[l4_off : l4_off + 4])
                leaks.append(f"Frame #{idx}: Clearnet TCP {src_ip}:{sport} -> {dst_ip}:{dport} leaked!")
            elif proto == 17 and len(frame) >= l4_off + 8:  # UDP
                sport, dport, ulen, _csum = struct.unpack("!HHHH", frame[l4_off : l4_off + 8])
                payload = frame[l4_off + 8 : l4_off + ulen]
                print(
                    f"  [PKT #{idx}] {src_mac} -> {dst_mac} | IPv4 UDP {src_ip}:{sport} -> {dst_ip}:{dport} ({len(payload)}B payload)"
                )

                if dport == 53 or sport == 53:
                    leaks.append(f"Frame #{idx}: DNS leak detected on UDP {src_ip}:{sport} -> {dst_ip}:{dport}")
                elif dport in (3478, 5349, 19302) or sport in (3478, 5349, 19302):
                    leaks.append(f"Frame #{idx}: WebRTC STUN/TURN leak detected on UDP {src_ip}:{sport} -> {dst_ip}:{dport}")
                elif dport == 51820:
                    if len(payload) == 148 and payload[:4] == b"\x01\x00\x00\x00":
                        wg_type1_count += 1
                    elif len(payload) >= 32 and payload[:4] == b"\x04\x00\x00\x00":
                        wg_type4_count += 1
                    else:
                        leaks.append(f"Frame #{idx}: Non-WireGuard or malformed UDP:51820 payload ({len(payload)}B)")
                else:
                    leaks.append(f"Frame #{idx}: Unexpected clearnet UDP {src_ip}:{sport} -> {dst_ip}:{dport}")
            elif proto not in (1, 17):
                leaks.append(f"Frame #{idx}: Unexpected IPv4 protocol {proto} ({src_ip} -> {dst_ip})")

    # Optional cross-check via tcpdump if present
    try:
        out = subprocess.check_output(["tcpdump", "-nnr", pcap_path], stderr=subprocess.STDOUT, text=True)
        for line in out.strip().splitlines():
            print(f"  [tcpdump] {line}")
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass

    print(
        f"[HOST-PCAP] Summary: WireGuard Type1={wg_type1_count}, WireGuard Type4={wg_type4_count}, SrcMACs={sorted(seen_src_macs)}, Leaks={len(leaks)}"
    )

    if wg_type1_count < 1 or wg_type4_count < 1:
        print("FAIL: Expected encrypted WireGuard Type 1 and Type 4 packets on wire!", file=sys.stderr)
        return 1
    if leaks:
        for err in leaks:
            print(f"LEAK DETECTED: {err}", file=sys.stderr)
        return 1

    print("==> [LEAK AUDIT PASSED] 0 IP leaks, 0 DNS leaks, 0 WebRTC/STUN leaks, encrypted WireGuard wire capture verified!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Hunt OS External Host PCAP Leak Auditor")
    parser.add_argument("pcap", help="Path to captured PCAP file")
    parser.add_argument(
        "--forbidden-mac",
        default="52:54:00:12:34:56",
        help="QEMU hardware EEPROM MAC that must NOT appear due to randomized MAC enforcement",
    )
    args = parser.parse_args()
    return audit_pcap(args.pcap, args.forbidden_mac)


if __name__ == "__main__":
    sys.exit(main())
