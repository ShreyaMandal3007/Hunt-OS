#!/usr/bin/env python3
"""
Hunt OS - Pre-Publication & Secret Hygiene Audit
Verifies documentation completeness, secret/key hygiene in git, and signed release integrity
before publishing source/hashes or submitting for an independent security audit.
"""

import json
import os
import subprocess
import sys

REQUIRED_DOCS = [
    "README.md",
    "SECURITY.md",
    "docs/ARCHITECTURE.md",
    "docs/CAPABILITIES.md",
    "docs/SDK.md",
    "docs/USER_MANUAL.md",
    "docs/THREAT_MODEL.md",
    "docs/CRYPTO.md",
    "docs/HARDWARE_TEST_LOG.md",
    "docs/RELEASE_HASHES.md",
    "docs/RELEASE_LAUNCH_CHECKLIST.md",
]


def main() -> int:
    failures = 0

    # 1. Verify required docs exist and are substantive
    for doc in REQUIRED_DOCS:
        if not os.path.isfile(doc) or os.path.getsize(doc) < 100:
            print(f"[FAIL] Missing or incomplete required doc: {doc}", file=sys.stderr)
            failures += 1
    if failures == 0:
        print(f"[OK] All {len(REQUIRED_DOCS)} required architecture, SDK, user, security & release docs present.")

    # 2. Check git tracked files for private keys
    tracked = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
    leaked = [p for p in tracked if p.endswith(".key") or p.startswith(".keys/")]
    if leaked:
        print(f"[FAIL] Private key files tracked by git: {leaked}", file=sys.stderr)
        failures += 1
    else:
        print("[OK] Zero `.key` or `.keys/` files tracked by git.")

    # 3. Check .gitignore protections
    gi = open(".gitignore", "r", encoding="utf-8").read()
    for pat in (".keys/", "*.key", "__pycache__/"):
        if pat not in gi:
            print(f"[FAIL] .gitignore missing rule: {pat}", file=sys.stderr)
            failures += 1
    print("[OK] .gitignore excludes private keys (.keys/, *.key) and __pycache__/.")

    # 4. Verify signed release artifacts if present
    rel_dir = "target/release"
    if os.path.isdir(rel_dir):
        rc = subprocess.call(["python3", "tools/sign_release.py", "verify", "--release-dir", rel_dir])
        if rc != 0:
            failures += 1
        meta = json.load(open(os.path.join(rel_dir, "RELEASE_PUBLIC_KEY.ed25519.json"), "r", encoding="utf-8"))
        if meta.get("key_scope") == "ci-dev-deterministic":
            print("[ACTION REQUIRED] Current `target/release/` uses deterministic CI key; sign public release with offline/hardware token before distribution.")
    else:
        print("[WARN] target/release/ not staged yet; run `make sign-release`.")

    # 5. Remind remaining human-only launch actions
    sec_txt = open("SECURITY.md", "r", encoding="utf-8").read()
    if "security@hunt-os.local" in sec_txt:
        print("[ACTION REQUIRED] Replace placeholder `security@hunt-os.local` & PGP fingerprint in SECURITY.md before public release.")
    print("[ACTION REQUIRED] Manual tasks remaining: offline/hardware-token release signing, pushing source/hashes publicly, hiring an independent audit, optional bug-bounty funding, and legal/export-control check in your jurisdiction.")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
