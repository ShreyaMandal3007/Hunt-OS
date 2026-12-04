# Hunt OS — Release Signing, Audit & Publication Checklist

This checklist separates automated repository checks (`just pre-publish-check`) from **manual human, physical, external, and legal actions** required before announcing public trust or shipping production images.

---

## 1. Automated Pre-Publish Audit (`just pre-publish-check`)

Verified automatically by `tools/pre_publish_check.py`:
- Core docs present (`README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `CAPABILITIES.md`, `SDK.md`, `USER_MANUAL.md`, `RELEASE_HASHES.md`, `HARDWARE_TEST_LOG.md`).
- Zero private keys (`*.key`, `.keys/`) tracked in `git ls-files`, and `.gitignore` excludes `.keys/`, `*.key`, and `__pycache__/`.
- Signed release bundle (`target/release/`) verifies against `SHA256SUMS` and detached RFC 8032 Ed25519 signatures.

---

## 2. Generate & Safeguard Release Signing Keys (Offline / Hardware Token)

Do **not** ship builds signed only with the deterministic CI development seed (`DEV_RELEASE_SEED` in `tools/sign_release.py`). Use a physical hardware security token or an air-gapped signing laptop:

### Option A — YubiKey / FIDO2 Hardware Token (`ssh-keygen -Y sign`)
1. Generate a resident FIDO2 hardware-backed Ed25519 key on your physical token:
   ```bash
   ssh-keygen -t ed25519-sk -O resident -O verify-required -C "hunt-os-release" -f ~/.keys/hunt_release_sk
   ```
2. Sign release artifacts using the hardware token (`--ssh-sk-key` co-signs `SHA256SUMS`, `hunt-os-base-no-tor.iso`, and `hunt-os-usb-raw.img` with touch confirmation):
   ```bash
   python3 tools/sign_release.py sign --disk target/disk.img --iso target/hunt_base_no_tor.iso --key .keys/release_signing.key --ssh-sk-key ~/.keys/hunt_release_sk
   ```

### Option B — OpenPGP Hardware Smartcard (YubiKey / Nitrokey `gpg`)
1. Configure an offline primary PGP key stored off-device (hardware/encrypted USB in tamper-evident physical storage) and subkey on your smartcard (`gpg --card-edit`).
2. Attach `.asc` smartcard signatures cleanly:
   ```bash
   python3 tools/sign_release.py sign --disk target/disk.img --iso target/hunt_base_no_tor.iso --key .keys/release_signing.key --gpg-key <YOUR_PGP_KEYID>
   ```

### Option C — Air-Gapped `.happ` & Release Ed25519 Seeds
1. On an air-gapped machine with persistent storage disabled:
   ```bash
   python3 tools/keygen_happ.py --out .keys/app_signing.key
   python3 tools/sign_release.py keygen --out .keys/release_signing.key
   ```
2. Update `TRUSTED_APP_SIGNING_PUBKEY` in `kernel/src/app_loader.rs` and `docs/RELEASE_HASHES.md` with your offline public keys.
3. Back up revocation certificates and split cold storage across physically separated locations; store private keys strictly off-repo.

---

## 3. Publish Source, Hashes & Disclosure Policy

1. Replace the placeholder mailbox `security@hunt-os.local` in `SECURITY.md` with your real security contact and PGP key fingerprint.
2. Enable **GitHub Private Vulnerability Reporting** in repository settings (`Settings -> Code security -> Private vulnerability reporting`).
3. Verify locally before pushing:
   ```bash
   just test-repro
   just test-all
   just pre-publish-check
   ```
4. Tag an immutable release commit (`git tag -s v0.1.0 -m "Hunt OS v0.1.0"`) and publish:
   - Source tree (`git push origin main --tags`)
   - Signed artifacts (`hunt-os-base-no-tor.iso`, `hunt-os-usb-raw.img`, `SHA256SUMS`, `.ed25519.sig`, `.asc` / SSH `.sig`, `RELEASE_PUBLIC_KEY.ed25519.json`)
   - Verified hashes in `docs/RELEASE_HASHES.md` and disclosure terms in `SECURITY.md`.

---

## 4. Independent Third-Party Security Audit (Required Before Recommending Trust)

Provide external auditors the exact scope package prior to any "trusted / production-ready" claim:
- **Boot & Memory Isolation**: `boot/stage1.asm`, `boot/stage2.asm`, `kernel/src/gdt.rs`, `kernel/src/idt.rs`, `kernel/src/syscall.rs`.
- **Capability Model & Formal Spec**: `kernel/src/capability.rs`, `kernel/src/app_loader.rs`, `docs/formal/Capability.tla`.
- **Cryptographic Implementation & Side-Channels**: `kernel/src/crypto/` (CSPRNG seeding, Dudect, Argon2id/FDE/LFS key schedule, duress deniability, TPM PCR binding, zeroization).
- **Network Isolation & Fail-Closed Paths**: `kernel/src/net/` (WireGuard Noise state machine, Kernel Kill Switch, Tor isolation, host PCAP leak harness `net/vps/external_leak_audit.py`).
- **Unsafe Code & Assurance**: `docs/UNSAFE.md` (`UNSAFE-0001..0032`), `tools/unsafe_audit.py`, `host_audit/`, and `fuzz/`.

---

## 5. Optional Bug-Bounty Setup

If establishing a paid bounty alongside `SECURITY.md`:
- Suggested tiers aligned to impact:
  - **Critical**: Ring 3 -> Ring 0 kernel escape, `.happ` signature/manifest bypass, or remote pre-tunnel IP/DNS leak bypassing Kernel Kill Switch.
  - **High**: Capability rights escalation / CDT revocation bypass, CSPRNG bias / key recovery, crash-consistency metadata corruption.
  - **Medium / Low**: Trusted Input SAS spoof, audit log truncation, deterministic build drift.
- Set explicit safe-harbor rules, reproducible PoC criteria, and non-qualifying exclusions (third-party VPS targets, already-documented hardware quarantines in `docs/HARDWARE_TEST_LOG.md`).

---

## 6. Legal & Export-Control Check (Not Legal Advice)

Publishing strong cryptography and anonymity software carries jurisdiction-specific compliance obligations:
- Consult qualified legal counsel in your country of residence/citizenship **before** publishing encryption binaries or source code.
- Examples to verify with counsel (depending on jurisdiction):
  - **United States (EAR / BIS)**: Publicly available open-source encryption software commonly relies on License Exception **TSU (15 CFR § 740.13(e))** / **742.15(b)** public email notification to BIS & NSA ENC Coordinator before posting binaries/source; verify classification (`ECCN 5D002`) and exempted countries (`E:1`/`E:2`).
  - **EU / Wassenaar Participating States**: Verify national dual-use open-source public-domain exemption rules (EU Dual-Use Regulation Category 5 Part 2 Note 3 Cryptography Note / public-domain carve-outs).
  - **Other Jurisdictions**: Check domestic import, possession, key-disclosure, and distribution laws governing VPN, Tor, and disk-encryption tools.
