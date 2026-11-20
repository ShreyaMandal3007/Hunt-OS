# Kernel Core Subsystem (`/kernel`)

This directory contains the Hunt OS microkernel / core operating system written in Rust nightly `no_std`.

## Architecture
- Target: Custom bare-metal specification `x86_64-hunt.json` (no red zone, soft-float, `panic = "abort"`).
- Memory layout: Kernel loaded at physical address `0x100000` (1MB).
- Entry point: `kmain(boot_info: &'static BootInfo) -> !` in `kernel/src/main.rs`.
- UEFI entry: `main()` in `kernel/src/uefi_main.rs` via `uefi-rs`.
- Limine fallback: optional bootloader protocol support behind `--features limine`.

## Submodules
- `kernel/src/main.rs`: Custom BIOS kernel entry point, `BootInfo` verification, visualizer, cryptographic integrity check.
- `kernel/src/lib.rs`: Kernel core routines, serial COM1 driver (`0x3F8`), visualizer helpers, panic handler.
- `kernel/src/uefi_main.rs`: UEFI 64-bit boot application.
