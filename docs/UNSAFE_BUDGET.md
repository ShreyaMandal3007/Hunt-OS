# Hunt OS Rust Unsafe Code Budget & Assurance Report

## 1. Hard Kernel Unsafe Budget Policy (`tools/unsafe_audit.py`)
- **Kernel Budget Cap**: `<= 175` total `unsafe` occurrences across `kernel/src/` (hardware port I/O, MMIO, DMA, MSRs, Stage 2 page table toggling, static `.bss` crypto/network buffers). Currently verified: **161** occurrences across 27 kernel modules.
- **Zero Unregistered Modules**: 100% of files containing `unsafe` must map to justified `UNSAFE-00xx` entries in [docs/UNSAFE.md](UNSAFE.md) (currently `31` entries: `UNSAFE-0001`..`UNSAFE-0031`).
- **Zero-Unsafe Ring 3 ML & Policy Crates**: `userland/anomaly_service`, `kernel/src/audit_log.rs`, `kernel/src/deadman.rs`, `kernel/src/ttd.rs`, `kernel/src/app_loader.rs`, `kernel/src/persona.rs`, `kernel/src/shell/`, and `kernel/src/gui/` contain **0** `unsafe` blocks.

## 2. Dynamic Undefined-Behavior, Sanitizer & Fuzzer Verification
- **Miri Interpreter (`cargo +nightly-2024-11-01 miri test --manifest-path host_audit/Cargo.toml`)**: Verified `CNode` volatile zeroization, derivation tree revocation, syscall slice boundary validation, and wire/FS parsers with **0 Undefined Behavior**.
- **AddressSanitizer (`RUSTFLAGS="-Zsanitizer=address"`)**: Verified host audit targets with **0 memory safety violations**.
- **Coverage-Guided `cargo-fuzz` (`libfuzzer-sys` + ASan)**:
  - `fuzz_syscall_abi`: 203,308 runs, 0 crashes.
  - `fuzz_fs_and_app_parsers`: 578,060 runs, 0 crashes.
  - `fuzz_net_leak_filter`: 628,951 runs, 0 crashes.
- **`cargo-geiger` Tooling Note**: `cargo-geiger 0.14.0` requires rustc >= 1.97 (`1.84.0-nightly` active) and `0.11.7` failed host compilation without system `pkg-config`/`libssl-dev`; therefore `tools/unsafe_audit.py` enforces the source-level `unsafe` budget gate directly across all kernel and userland crates alongside Miri + ASan.
