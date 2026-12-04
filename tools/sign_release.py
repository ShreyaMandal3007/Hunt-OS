#!/usr/bin/env python3
"""
Hunt OS - Release Image Signer & Verifier (ISO / USB Raw Image / SHA256SUMS)
Produces deterministic RFC 8032 Ed25519 signatures and canonical SHA-256 manifests:
  - target/release/hunt-os-base-no-tor.iso (.ed25519.sig)
  - target/release/hunt-os-usb-raw.img     (.ed25519.sig)
  - target/release/SHA256SUMS              (.ed25519.sig)
  - target/release/RELEASE_PUBLIC_KEY.ed25519.json
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sign_happ import publickey, sign

# Ephemeral deterministic CI/dev key for repeatable CI verification builds.
# For production releases, generate an offline air-gapped key via `keygen` and pass `--key`.
DEV_RELEASE_SEED = bytes.fromhex(
    "68756e742d6f732d63692d6465762d72656c656173652d6b65792d3230323621"
)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def load_seed(key_path: str) -> tuple[bytes, bool]:
    if key_path:
        with open(key_path, "r", encoding="utf-8") as f:
            seed = bytes.fromhex(f.read().strip())
        if len(seed) != 32:
            raise ValueError("Signing seed file must contain 32 hex-encoded bytes")
        return seed, False
    return DEV_RELEASE_SEED, True


def verify_ed25519(pubkey_bytes: bytes, data: bytes, sig_bytes: bytes) -> bool:
    if len(pubkey_bytes) != 32 or len(sig_bytes) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pubkey_bytes).verify(sig_bytes, data)
        return True
    except InvalidSignature:
        return False


def cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        os.chmod(out_dir, 0o700)
    seed = os.urandom(32)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(seed.hex() + "\n")
    os.chmod(args.out, 0o600)
    pk = publickey(seed)
    print(f"[RELEASE-KEYGEN] Wrote offline Ed25519 release seed -> {args.out} (mode 0600)")
    print(f"[RELEASE-KEYGEN] Public key (hex): {pk.hex()}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    seed, is_dev = load_seed(args.key)
    if is_dev:
        print(
            "[RELEASE-SIGN] Using deterministic CI/dev key; pass `--key` with offline key for production.",
            file=sys.stderr,
        )
    pk = publickey(seed)

    os.makedirs(args.out_dir, exist_ok=True)
    iso_dst = os.path.join(args.out_dir, "hunt-os-base-no-tor.iso")
    usb_dst = os.path.join(args.out_dir, "hunt-os-usb-raw.img")
    shutil.copyfile(args.iso, iso_dst)
    shutil.copyfile(args.disk, usb_dst)

    artifact_names = [
        "hunt-os-base-no-tor.iso",
        "hunt-os-usb-raw.img",
    ]

    # Include kernel ELF & core .happ bundles when staged in target/
    target_dir = os.path.dirname(os.path.abspath(args.disk))
    for extra in ("hunt_kernel_stripped.elf", "hello_app.happ", "anomaly_service.happ"):
        src = os.path.join(target_dir, extra)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(args.out_dir, extra))
            artifact_names.append(extra)

    lines = []
    for name in sorted(artifact_names):
        digest = sha256_file(os.path.join(args.out_dir, name))
        lines.append(f"{digest}  {name}\n")

    sums_path = os.path.join(args.out_dir, "SHA256SUMS")
    sums_bytes = "".join(lines).encode("utf-8")
    with open(sums_path, "wb") as f:
        f.write(sums_bytes)

    # Detached Ed25519 signatures for SHA256SUMS, ISO, and USB raw image
    for target_name in ("SHA256SUMS", "hunt-os-base-no-tor.iso", "hunt-os-usb-raw.img"):
        p = os.path.join(args.out_dir, target_name)
        with open(p, "rb") as tf:
            payload = tf.read()
        sig = sign(payload, seed, pk)
        with open(p + ".ed25519.sig", "wb") as sf:
            sf.write(sig)

    pub_meta = {
        "algorithm": "Ed25519-RFC8032",
        "key_scope": "ci-dev-deterministic" if is_dev else "offline-release",
        "public_key_hex": pk.hex(),
        "signed_artifacts": [
            "SHA256SUMS",
            "hunt-os-base-no-tor.iso",
            "hunt-os-usb-raw.img",
        ],
    }
    with open(os.path.join(args.out_dir, "RELEASE_PUBLIC_KEY.ed25519.json"), "w", encoding="utf-8") as pf:
        json.dump(pub_meta, pf, indent=2, sort_keys=True)
        pf.write("\n")

    # Optional hardware-token co-signatures (YubiKey FIDO2 SSH `-Y sign` or OpenPGP smartcard `--detach-sign`)
    if getattr(args, "ssh_sk_key", ""):
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-n", "hunt-os-release", "-f", args.ssh_sk_key, sums_path, iso_dst, usb_dst],
            check=True,
        )
        print(f"[RELEASE-SIGN] Hardware FIDO2/SSH co-signatures (.sig) created using {args.ssh_sk_key}")

    if getattr(args, "gpg_key", ""):
        for target_path in (sums_path, iso_dst, usb_dst):
            subprocess.run(
                ["gpg", "--batch", "--yes", "--armor", "--detach-sign", "--local-user", args.gpg_key, target_path],
                check=True,
            )
        print(f"[RELEASE-SIGN] OpenPGP smartcard co-signatures (.asc) created using {args.gpg_key}")

    print(f"[RELEASE-SIGN] Signed ISO, USB image & SHA256SUMS into {args.out_dir}/ (pk={pk.hex()[:16]}..)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    rel_dir = args.release_dir
    with open(os.path.join(rel_dir, "RELEASE_PUBLIC_KEY.ed25519.json"), "r", encoding="utf-8") as pf:
        meta = json.load(pf)
    pk = bytes.fromhex(args.pubkey if args.pubkey else meta["public_key_hex"])

    sums_path = os.path.join(rel_dir, "SHA256SUMS")
    sums_bytes = open(sums_path, "rb").read()
    sums_sig = open(sums_path + ".ed25519.sig", "rb").read()
    if not verify_ed25519(pk, sums_bytes, sums_sig):
        print("FAIL: SHA256SUMS Ed25519 signature verification failed!", file=sys.stderr)
        return 1

    # Verify each checksum entry matches file on disk
    for line in sums_bytes.decode("utf-8").splitlines():
        expected_hex, rel_name = line.split("  ", 1)
        actual_hex = sha256_file(os.path.join(rel_dir, rel_name))
        if actual_hex != expected_hex:
            print(f"FAIL: SHA-256 mismatch for {rel_name}: expected {expected_hex}, got {actual_hex}", file=sys.stderr)
            return 1

    # Verify detached signatures on ISO and USB raw image
    for img in ("hunt-os-base-no-tor.iso", "hunt-os-usb-raw.img"):
        img_bytes = open(os.path.join(rel_dir, img), "rb").read()
        sig_bytes = open(os.path.join(rel_dir, img + ".ed25519.sig"), "rb").read()
        if not verify_ed25519(pk, img_bytes, sig_bytes):
            print(f"FAIL: Detached Ed25519 signature failed for {img}!", file=sys.stderr)
            return 1

    print(f"[RELEASE-VERIFY] Ed25519 signatures + SHA256SUMS verified cleanly in {rel_dir}/")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Hunt OS release image signer & verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_k = sub.add_parser("keygen")
    p_k.add_argument("--out", default=".keys/release_signing.key")

    p_s = sub.add_parser("sign")
    p_s.add_argument("--disk", default="target/disk.img")
    p_s.add_argument("--iso", default="target/hunt_base_no_tor.iso")
    p_s.add_argument("--out-dir", default="target/release")
    p_s.add_argument("--key", default="")
    p_s.add_argument("--ssh-sk-key", default="", help="Optional YubiKey/FIDO2 sk-ssh-ed25519 key for `ssh-keygen -Y sign` co-signature")
    p_s.add_argument("--gpg-key", default="", help="Optional OpenPGP smartcard key ID for `gpg --detach-sign --armor` co-signature")

    p_v = sub.add_parser("verify")
    p_v.add_argument("--release-dir", default="target/release")
    p_v.add_argument("--pubkey", default="")

    args = parser.parse_args()
    if args.cmd == "keygen":
        return cmd_keygen(args)
    if args.cmd == "sign":
        return cmd_sign(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
