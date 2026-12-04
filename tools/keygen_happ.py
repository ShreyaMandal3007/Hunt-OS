#!/usr/bin/env python3
"""
Hunt OS - Offline / Air-Gapped Ed25519 App-Signing Key Generator
Generates a fresh 256-bit CSPRNG Ed25519 signing seed (`os.urandom(32)`)
for signing `.happ` application bundles (`tools/sign_happ.py --key <path>`).

SECURITY: Run ONLY on your offline/air-gapped signing machine.
`.keys/` and `*.key` are gitignored so private seeds are never committed.
"""

import argparse
import os
from sign_happ import publickey


def main():
    parser = argparse.ArgumentParser(description="Generate offline Hunt OS .happ Ed25519 signing key")
    parser.add_argument(
        "--out",
        default=".keys/app_signing.key",
        help="Output path for private 32-byte hex signing seed (chmod 0600)",
    )
    args = parser.parse_args()

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        os.chmod(out_dir, 0o700)

    seed = os.urandom(32)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(seed.hex() + "\n")
    os.chmod(args.out, 0o600)

    pk = publickey(seed)
    print(f"[KEYGEN] Generated offline 256-bit Ed25519 seed -> {args.out} (mode 0600)")
    print("[KEYGEN] Embed this public key in kernel/src/app_loader.rs (`TRUSTED_APP_SIGNING_PUBKEY`):")
    print(f"pub const TRUSTED_APP_SIGNING_PUBKEY: [u8; 32] = {[b for b in pk]};")


if __name__ == "__main__":
    main()
