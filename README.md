# Hunt OS

**Hunt OS** is a clean-room, capability-secured, privacy-first `x86_64` operating system implemented in Rust (`#![no_std]` kernel + `libc-lite` Ring 3 userland) and NASM assembly.

> **Pre-Audit Warning:** Hunt OS has **not yet undergone an independent third-party security audit**. Treat this repository and test images as pre-production engineering builds and complete the steps in [`docs/RELEASE_LAUNCH_CHECKLIST.md`](docs/RELEASE_LAUNCH_CHECKLIST.md) (hardware-token signing, independent audit, and jurisdictional legal review) before advising others to rely on it.

---

## Core Guarantees & Architecture

- **No Ambient Authority**: Capability-based microkernel core (`CNode` / `CDT` revocation, volatile zeroization, confined `Ring 3` `.happ` v1 bundles).
- **Isolated Personas & Network Fail-Closed Routing**: `smoltcp`, `WireGuard` Noise, `Arti/Tor` stream isolation, per-session randomized MAC/hostname, coarse jittered clocks, and a fail-closed Kernel Kill Switch.
- **Verified Cryptography & Storage**: NIST/RFC/Wycheproof KAT-verified algorithms (`SHA-256/512`, `BLAKE2/3`, `ChaCha20-Poly1305`, `AES-256-GCM`, `X25519`, strict `Ed25519`, `Argon2id`, `HKDF`), Dudect side-channel timing checks, Real/Decoy plausible-deniability LFS encrypted volumes, and Shamir backup.
- **Graphical Desktop & Hardening**: Minimal `1024x768x32` compositor & tiling WM, Trusted Input SAS (`Ctrl+Alt+Home`), `hsh` shell (`hex`, `disasm`, `kmem`, `why`), hash-chained audit log, Dead-Man's Switch RAM zeroization, TPM PCR sealing, deterministic Time-Travel Debugging, and confined Ring 3 int8 anomaly flagging.
- **Reproducible, Signed, Measured CI**: Deterministic double-build SHA-256 verification (`just test-repro`), Ed25519 signed ISO/USB bundles (`tools/sign_release.py`), Miri/ASan/Fuzzing/TLA+ checks, and hard merge-blocking gates (`< 1s` boot to `[SHELL]`, `< 1MB` kernel, `< 50MB` base ISO without Tor).

---

## Quick Start

```bash
just build           # Build kernel, Ring 3 .happ apps & raw disk image (target/disk.img)
make iso             # Build base El Torito ISO without Tor (target/hunt_base_no_tor.iso)
just run             # Run headless automated verification in QEMU
just run-gui         # Launch interactive Bochs VBE graphical desktop
just test-all        # Run all integrated kernel, security, network, GUI, matrix & release tests
just test-repro      # Verify bit-identical reproducibility across 2 clean builds
just sign-release    # Stage & sign target/release/ (ISO, USB raw image, SHA256SUMS)
```

---

## Documentation Index

- **Architecture Guide**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Capability Specification**: [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md)
- **Syscall ABI**: [`docs/SYSCALLS.md`](docs/SYSCALLS.md)
- **Application SDK & `.happ` Format**: [`docs/SDK.md`](docs/SDK.md)
- **User Manual**: [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md)
- **Threat Model & Crypto**: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/CRYPTO.md`](docs/CRYPTO.md)
- **Hardware / Hypervisor Test Matrix**: [`docs/HARDWARE_TEST_LOG.md`](docs/HARDWARE_TEST_LOG.md)
- **Published Release Hashes**: [`docs/RELEASE_HASHES.md`](docs/RELEASE_HASHES.md)
- **Pre-Launch & Audit Checklist**: [`docs/RELEASE_LAUNCH_CHECKLIST.md`](docs/RELEASE_LAUNCH_CHECKLIST.md)
- **Security & Disclosure Policy**: [`SECURITY.md`](SECURITY.md)
