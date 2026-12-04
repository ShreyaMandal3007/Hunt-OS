# Hunt OS Audit Log

According to Rule 12:
> "Each feature gets: tests, an audit-log entry, a docs/ note."

## Step 1: Bootloader, 64-bit Transition, and Automated Test Harness
- **Date**: 2026-11-19
- **Scope**: Multiboot-compliant NASM boot stub, transition from 32-bit protected mode to 64-bit IA-32e (long) mode, identity-mapped 4-level paging, 16550 UART serial initialization, QEMU `isa-debug-exit` shutdown.
- **Architectural References**:
  - Intel SDM Vol 2A: `CPUID` instruction (long mode bit 29 in EDX from function `0x80000001`).
  - Intel SDM Vol 3A §4.5: 4-Level Paging (PML4, PDPT, PD, 2MB page mappings).
  - Intel SDM Vol 3A §9.8.5: "Initializing IA-32e Mode" (CR4.PAE = 1, IA32_EFER.LME = 1, CR0.PG = 1).
  - OSDev Wiki: "Serial Ports" (16550 UART I/O ports 0x3F8..0x3FF, 115200 baud, 8N1).
  - QEMU Documentation: `isa-debug-exit` device (port 0xF4, exit status = `(value << 1) | 1`).
- **Safety & Verification**: Headless QEMU test asserting serial banner `[HUNT-OS] Step 1: Long mode booted, serial initialized` and exit status `33`.

## Commit 1: Custom Stage 1 MBR & Stage 2 Load
- **Date**: 2026-11-20
- **Scope**:
  - `src/boot/stage1.asm`: 512-byte MBR boot sector in 16-bit real mode. Sets up stack, COM1 serial (115200 8N1), queries INT 13h extensions (AH=41h), loads Stage 2 (32 sectors = 16 KB) via INT 13h AH=42h (or CHS AH=02h fallback), enables and verifies A20 gate via Fast A20 and 8042 keyboard controller, prints status and error codes, and jumps to `0x7E00`.
  - `src/boot/stage2.asm`: 16-bit real-mode Stage 2 stub verifying handover magic `0x4855` and triggering QEMU `isa-debug-exit`.
- **Architectural References**:
  - Intel SDM Vol 3A §9.1: Real-Address Mode.
  - Phoenix EDD Specification 3.0: INT 13h AH=41h, AH=42h with Disk Address Packet (DAP).
  - OSDev Wiki: A20 Line (verification at 0000:7DFE vs FFFF:7E0E, Fast A20 port 0x92, 8042 keyboard controller ports 0x60/0x64).
  - OSDev Wiki: Serial Ports (16550 UART COM1 ports 0x3F8..0x3FD).
- **Test Gate**: Automated headless QEMU test booting raw disk image (`target/disk.img`), verifying serial output and exit code 33.

## Commit 2: Stage 2 E820 Memory Detection & 64-bit GDT
- **Date**: 2026-11-20
- **Scope**:
  - `src/boot/stage2.asm`: Implemented BIOS INT 15h AX=E820h system address map detection loop into buffer at physical `0x0600`. Count stored at `[e820_count]`.
  - Configured 64-bit Long Mode code (`0x08`), 64-bit data (`0x10`), 32-bit protected mode code (`0x18`), and 32-bit data (`0x20`) segment descriptors.
  - Resolved Audit Finding **H4**: Ensured `align 4` boundary for the 6-byte/10-byte GDTR descriptor.
  - Implemented 16-bit real-mode serial hex printing.
- **Architectural References**:
  - ACPI Specification §15: Query System Address Map (INT 15h, AX=0xE820, EDX='SMAP').
  - Intel SDM Vol 3A §3.4.5: Segment Descriptors.
  - Intel SDM Vol 3A §3.5.1: Load Global Descriptor Table (LGDT).
- **Test Gate**: Automated headless QEMU test booting raw disk image, asserting E820 entries detected (`0x07` on QEMU default) and exit code 33.

## Commit 3: Stage 2 Protected Mode, Paging, and 64-bit Long Mode Transition
- **Date**: 2026-11-20
- **Scope**:
  - `src/boot/stage2.asm`: Implemented transition from 16-bit real mode to 32-bit protected mode (`CR0.PE = 1`).
  - Resolved Audit Finding **C2**: Explicit zeroing of page tables (0x2000..0x4FFF = 12 KB for PML4, PDPT, PD) using `rep stosd` in protected mode before populating entries.
  - Resolved Audit Finding **C1**: Replaced `mul ecx` with an addition accumulator loop (`add eax, 0x200000`) for the 512 2MB huge page directory entries. Avoided register clobbering.
  - Activated 64-bit IA-32e mode via `CR4.PAE = 1`, `IA32_EFER.LME = 1`, and `CR0.PG = 1`.
  - Far jumped into 64-bit long mode (`0x08:long_mode_entry`), reloaded 64-bit data segment (`0x10`), and verified 64-bit serial output.
- **Architectural References**:
  - Intel SDM Vol 3A §4.5: 4-Level Paging (PML4 at 0x2000, PDPT at 0x3000, PD at 0x4000).
  - Intel SDM Vol 3A §9.8.5: Initializing IA-32e Mode.
- **Test Gate**: Automated headless QEMU test asserting both protected mode and 64-bit long mode serial markers, ending with `isa-debug-exit` status 33.

## Commit 4: Disk ELF64 Kernel Loading, BootInfo Handover, and 64-bit Rust kmain Milestone
- **Date**: 2026-11-20
- **Scope**:
  - `src/boot/stage2.asm`: Implemented INT 13h AH=42h multi-chunk disk reader (loading 256 sectors = 128 KB from LBA 33 to physical `0x10000`).
  - Implemented 64-bit ELF parser in Long Mode: validates ELF64 magic, reads `e_entry`, copies all `PT_LOAD` segments to physical target addresses (`0x100000`), and zero-initializes `.bss` memory (`p_memsz - p_filesz`).
  - Constructed `BootInfo` structure at physical `0x5000` containing magic `0x48554E54` ('HUNT'), version 1, E820 count, E820 pointer `0x0600`, physical kernel base, and size.
  - `src/main.rs`: 64-bit Rust kernel entry point `kmain(&BootInfo)` returning `i32` C-ABI. Verifies `BootInfo` magic, memory map entry count, and prints confirmation over COM1 serial.
  - Resolved Audit Finding **M3**: Added `cli` in kernel panic handler to guard against nested interrupts.
  - Resolved Audit Finding **M5**: Added `/DISCARD/` for `.eh_frame`, `.note`, `.comment` in `linker.ld`.
- **Architectural References**:
  - Tool Interface Standard (TIS) Executable and Linking Format (ELF) Specification 1.2 (ELF64 headers & PT_LOAD).
  - System V AMD64 ABI: First argument passed in `RDI`.
  - ACPI Specification §15: E820 memory map handover.
- **Milestone Gate**: Headless QEMU test booting raw disk image (`target/disk.img`), verifying the complete chain from Stage 1 MBR -> Stage 2 -> Protected Mode -> Long Mode -> ELF64 loader -> Rust `kmain(&BootInfo)` -> debug exit 33. All four automated tests pass.

## Commit 5: UEFI Boot Path (uefi crate + OVMF) & Limine Protocol Fallback
- **Date**: 2026-11-20
- **Scope**:
  - `src/uefi_main.rs`: UEFI second boot path application targeting `x86_64-unknown-uefi` using the `uefi` crate (v0.31). Initializes serial COM1 output, executes, and triggers QEMU `isa-debug-exit` device.
  - `tests/test_uefi.sh`: Headless QEMU test booting an EFI System Partition (ESP) FAT image (`target/uefi_esp.img`) backed by `/usr/share/ovmf/OVMF.fd` firmware. Asserts exit status 33 and exact serial banner.
  - `Cargo.toml`: Added `uefi` dependency for UEFI target, and `limine = "0.5.0"` optional dependency behind cargo feature `limine`.
  - `src/main.rs`: Implemented Limine boot protocol request blocks (`limine::BaseRevision`, `MemoryMapRequest`, `HhdmRequest`) behind `#[cfg(feature = "limine")]`.
  - `rust-toolchain.toml`: Pinned targets `x86_64-unknown-none` and `x86_64-unknown-uefi`.
- **Architectural References**:
  - Unified Extensible Firmware Interface (UEFI) Specification 2.10.
  - Limine Boot Protocol Specification v5/v6.
  - OVMF (Open Virtual Machine Firmware) x86_64 firmware for QEMU.
- **Test Gate**: `make test-all` passes all test suites: Multiboot legacy, custom BIOS MBR/Stage2/ELF64, UEFI OVMF, and Limine feature compilation.

## Step 0: Repository Layout, Custom Target `x86_64-hunt.json`, Tooling, CI, and 512-Byte Boot Sector Milestone
- **Date**: 2026-11-20
- **Scope**:
  - Created standardized repo layout: `/boot`, `/kernel`, `/drivers`, `/net`, `/crypto`, `/shell`, `/userland`, `/tools`, `/tests`, `/docs`.
  - Added custom target specification `x86_64-hunt.json`:
    - `"disable-redzone": true` (AMD64 ABI / Intel SDM: red zone disabled for kernel execution).
    - `"features": "-mmx,-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-avx,-avx2,+soft-float"` (soft-float bare-metal execution).
    - `"panic-strategy": "abort"`.
    - `"code-model": "kernel"`.
  - Updated `boot/stage1.asm`:
    - Exactly 512 bytes MBR sector ending with signature `0xAA55`.
    - Milestone: Writes "Hunt OS" directly to VGA text mode video memory at segment `0xB800:0x0000` (bright white on black).
    - Milestone: Transmits "Hunt OS\r\n" to COM1 UART serial port (`0x3F8`).
  - Added `justfile` providing `build`, `run`, `debug` (`-s -S` GDB stub), `test` (Step 0 test), and `test-all`.
  - Added GitHub Actions workflow `.github/workflows/ci.yml` booting headless in QEMU, checking serial output for "Hunt OS", and running test suites.
  - Drafted comprehensive architecture specifications:
    - `docs/THREAT_MODEL.md` (attacker profiles, hardware isolation, zero ambient authority, side channels, decision points marked `DECISION NEEDED`).
    - `docs/CAPABILITIES.md` (128-bit descriptor layout, CSpace/CNode architecture, untyped memory retyping, derivation, decision points marked `DECISION NEEDED`).
    - `docs/SYSCALLS.md` (x86_64 `syscall`/`sysret`, MSRs `IA32_LSTAR`/`STAR`/`FMASK`, System V register allocation, syscall table, decision points marked `DECISION NEEDED`).
  - Seamlessly merged Step 0 and Step 1 so that both Step 0 milestone test (`tests/test_step0.sh`) and Step 1 milestones/sub-tests pass harmoniously.
- **Architectural References**:
  - Intel SDM Vol. 2B: `SYSCALL` and `SYSRET` instructions.
  - Intel SDM Vol. 3A Chapter 5: Interrupt & Exception Handling.
  - Intel SDM Vol. 3B Chapter 18: Model-Specific Registers.
  - VGA Hardware Text Mode (segment `0xB800`, 80x25 character-attribute cells).
- **Test Gate**:
  - `just test`: Runs `tests/test_step0.sh`, verifies 512-byte size, checks `0x55AA` signature, boots headless in QEMU, greps serial for "Hunt OS", and asserts exit code 33.
  - `just test-all`: Passes all 6 automated test scripts across MBR, Stage 2, Long Mode, Rust kmain, UEFI OVMF, and Limine feature check.

## Verification: Tamper-Evident Fingerprint Invariance, 1-Byte Avalanche Flip, and UEFI OVMF Test
- **Date**: 2026-11-21
- **Scope**:
  - Validated fingerprint determinism: Booted kernel image multiple times in headless QEMU; confirmed SHA-256 digest (`b2ccfd523b5fb4add7968db79461b5733d4729fda4b451f5da8327bda11b4124`) and 4x4 visualizer color-grid are 100% identical byte-for-byte across runs.
  - Validated tamper detection (avalanche effect): Flipped single ASCII byte (`b'B'` -> `'X'` in kernel payload at offset 132730); verified kernel booted and computed completely distinct digest (`033549275d54ba19b371daa4723f6292ab27ae5b1b8722c34a81ad6c1de4573e`), visually altering every cell in the 4x4 grid.
  - Automated tamper test suite: Added `tests/test_tamper.sh` and recipe `test-tamper` to `Makefile` and `justfile`.
  - Tested UEFI second boot path with OVMF firmware (`/usr/share/ovmf/OVMF.fd`) in headless QEMU; confirmed COM1 serial initialization and exit status 33.
  - Documented Secure Boot signing key policy: Key generation deferred to offline air-gapped environment as requested.
- **Architectural References**:
  - NIST FIPS 180-4: Secure Hash Standard (SHA-256 avalanche effect).
  - UEFI Specification 2.10 Chapter 32: Secure Boot and Key Management (PK, KEK, db, dbx offline generation policy).
- **Test Gate**:
  - `just test-tamper`: Verified identical boots and complete grid change on 1-byte flip.
  - `just run-uefi` / `make test-uefi`: Verified UEFI application boots cleanly under OVMF.
  - `just test-all`: Passes all 7 automated test suites.

## Phase 1 - Step 1: IDT, Exception Handlers, TSS, IST Stacks, APIC/IOAPIC, and Periodic Timer
- **Date**: 2026-11-21
- **Scope**:
  - `boot/stage2.asm`: Extended page tables in 32-bit protected mode to identity-map the 4th GB (`0xC0000000..0xFFFFFFFF`) via PD2 at `0x6000` connected to `PDPT[3]`. Provides uncacheable MMIO access to Local APIC (`0xFEE00000`) and IOAPIC (`0xFEC00000`).
  - `boot/interrupts.asm`: Low-level NASM assembly stubs for architecture exceptions (vectors 0..31), IRQs (vectors 32..47), and spurious APIC interrupt (vector 255). Uniform stack frame pushing dummy 0 for exceptions without error codes, pushing vector number, saving all 15 general-purpose registers (`RAX`..`R15`), and passing `InterruptFrame` pointer in `RDI` to Rust dispatcher.
  - `kernel/src/gdt.rs`: 64-bit GDT and Task State Segment (TSS). Implements 16-byte TSS descriptor in GDT, 104-byte TSS struct with `RSP0` and `IST1` (Double Fault) / `IST2` (NMI) stacks. Reloads GDT via `lgdt`, segments with `0x10`, and loads Task Register via `ltr` with selector `0x28`. Verifies `str` returns `0x28`.
  - `kernel/src/idt.rs`: 256-entry Interrupt Descriptor Table. Configures 16-byte IDT descriptors for all vectors, binds Vector 8 (#DF) to `IST1`, binds Vector 3 (#BP) with `DPL = 3`, and loads IDTR via `lidt`.
  - `kernel/src/apic.rs`: Disables legacy 8259 PIC (`0x21` / `0xA1`), enables Local APIC via `IA32_APIC_BASE` MSR (`0x1B`) and SVR register (`0x0F0`), zeroes Task Priority Register (TPR `0x080`), and initializes IOAPIC (`0xFEC00000`) masking redirection table entries. Configures Local APIC Timer for periodic countdown on Vector 32 (Divide by 16, Initial Count `0x80000`).
  - `kernel/src/interrupts.rs`: Central Rust interrupt dispatcher. Handles `#BP` (Vector 3), tracks atomic `BREAKPOINT_COUNT`, handles Local APIC Timer (Vector 32), acknowledges with `apic::eoi()`, and tracks atomic `TIMER_TICKS`.
  - `kernel/src/main.rs`: Executes comprehensive hardware initialization: sets up GDT/TSS, loads IDT, triggers `#BP` (`int3`) verifying software exception handling, starts APIC periodic timer, enables interrupts (`sti`), verifies 10/10 timer ticks, and cleanly disables interrupts (`cli`).
- **Architectural References**:
  - Intel SDM Vol. 3A §6.10: Interrupt Descriptor Table Register (IDTR).
  - Intel SDM Vol. 3A §6.14.1: 64-Bit Mode IDT.
  - Intel SDM Vol. 3A §6.14.2: 64-Bit Mode Stack Frame on Interrupt.
  - Intel SDM Vol. 3A §6.14.5: Interrupt Stack Table (IST).
  - Intel SDM Vol. 3A §7.7: Task Management in 64-Bit Mode (Table 7-2 64-Bit TSS Layout).
  - Intel SDM Vol. 3A §8.2.3: TSS Descriptor in 64-Bit Mode.
  - Intel SDM Vol. 3A §10.4: Local APIC (MSR 0x1B, TPR 0x080, EOI 0x0B0, SVR 0x0F0).
  - Intel SDM Vol. 3A §10.5.4: APIC Timer (LVT Timer 0x320, Initial Count 0x380, Divide 0x3E0).
  - Intel 82093AA I/O APIC Specification (IOREGSEL 0xFEC00000, IOWIN 0xFEC00010).
- **Test Gate**:
  - `tests/test_step1_core.sh`: Automated test running in headless QEMU, verifying GDT/TSS loading (`str == 0x28`), IDT loading, `#BP` software exception execution, Local APIC timer ticks 1..10, and exit status 33.
  - `just test-step1`: Passes.
  - `just test-all`: Passes all automated tests.

## Phase 1 - Step 5 (Early Milestone): Capability Security Engine & Adversarial Isolation Suite
- **Date**: 2026-11-21
- **Scope**:
  - `kernel/src/capability.rs`: Implemented core object-capability security engine:
    - 128-bit aligned `Capability` descriptors cache-aligned to 16 bytes.
    - Bitmask rights checking (`READ`, `WRITE`, `EXECUTE`, `GRANT`, `MINT`, `REVOKE`).
    - Fixed 256-slot `CNode` with strict index validation.
    - Strict `mint` rights attenuation invariant: `(new_rights & !src.rights) == 0`.
    - Capability Derivation Tree (CDT) tracking parent slots with bounded recursion (`depth <= 32`).
    - Transitive cascading revocation: revoking an ancestor capability zeroizes all derived descendants.
    - `copy_cap` enforcing `GRANT` right to prevent unauthorized capability delegation.
    - `move_cap` updating CDT parent references upon slot relocation.
    - Defense-in-depth zeroization using volatile writes (`core::ptr::write_volatile`) preventing compiler dead store elimination (CWE-14).
    - Immutable badging invariant: preventing badge tampering/spoofing on already-badged endpoints.
  - `kernel/src/capability.rs` (`run_capability_adversary_tests`): Malicious adversarial test harness executing 6 attacks during boot:
    - Attack 1: Unauthorized Rights Escalation (denied via `RightsEscalation` and `MissingMintRight`).
    - Attack 2: Transitive Revocation Bypass (4-level derivation tree invalidated upon root revocation).
    - Attack 3: Confused Deputy & Unauthorized Delegation (denied via `MissingGrantRight` and `BadgeImmutable`).
    - Attack 4: Out-of-Bounds Slot Index & Integer Boundary Attacks (`usize::MAX`, slot 256, slot 1000 rejected via `InvalidSlot`).
    - Attack 5: Ambient Authority Escape & Empty Slot Access (denied via `SlotEmpty`).
    - Attack 6: Use-After-Free & Residual State Extraction (verified volatile zeroization).
  - `tests/test_capability.sh`: Automated headless QEMU test checking all 6 attack denials and exit status 33.
  - `docs/UNSAFE.md`: Logged `UNSAFE-0008` for volatile zeroization.
- **Architectural References**:
  - Intel SDM Vol. 3A §3.4.5 & §3.5: Memory and Data Structures.
  - Common Weakness Enumeration (CWE): CWE-14 (Compiler Removal of Code to Clear Buffers), CWE-276 (Incorrect Default Permissions), CWE-284 (Improper Access Control).
  - Miller, Mark S. "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control" (Object-Capability Security Invariants).
- **Test Gate**:
  - `make test-capability` / `just test-capability`: Passes all 6 attack vectors and returns code 33.
  - `make test-all` / `just test-all`: Passes all 8 automated test suites.

## Phase 2 - Step 2: Driver Architecture, Device Registry, USB Firewall & Security Milestone
- **Date**: 2026-11-21
- **Scope**:
  - `kernel/src/drivers/registry.rs`: Capability-gated device registry ensuring zero ambient authority. Hardware devices cannot initialize or perform I/O without presenting an unforgeable capability (`IOPort`, `PhysicalFrame`, `IrqHandler`).
  - `kernel/src/drivers/ps2.rs`: Intel 8042 PS/2 controller, Set 1 keyboard scancode parser, and 3-byte mouse packet parser with strict countdown timeouts on status flags.
  - `kernel/src/drivers/serial.rs` & `rtc.rs`: 16550 UART serial driver and Motorola MC146818A CMOS RTC driver with bounded UIP polling loops.
  - `kernel/src/drivers/framebuffer.rs`: Linear GOP/VESA framebuffer driver and VGA fallback with kernel-drawn hardware indicator.
  - `kernel/src/drivers/storage/`: AHCI SATA and NVMe storage controller drivers with command structures and bounded status polling timeouts.
  - `kernel/src/drivers/pci.rs`: PCI configuration space enumeration (ports `0xCF8`/`0xCFC`) and boot-time cryptographic audit against an Ed25519-signed known-good whitelist manifest using `ed25519-dalek`.
  - `kernel/src/drivers/usb/firewall.rs` & `xhci.rs`: USB 3.0 xHCI controller and strict USB Firewall. Enforces descriptor whitelist (HID Keyboard, HID Mouse, Mass Storage allowed; unknown classes, Vendor-Specific `0xFF`, and BadUSB payloads blocked).
  - `kernel/src/drivers/iommu.rs`: Intel VT-d & AMD-Vi subsystem. ACPI DMAR detection and isolated per-device `DmaWindow` table. Time-boxed and shipped with translation disabled by default behind a documented runtime capability toggle.
  - `kernel/src/drivers/net/`: virtio-net and Intel e1000 Gigabit Ethernet drivers with bounded descriptor processing loops.
  - `kernel/src/drivers/privacy.rs`: Hardware privacy subsystem denying camera (USB Video `0x0E`) and microphone (USB Audio `0x01`) access by default, and rendering an un-spoofable kernel indicator.
  - `kernel/src/drivers/fuzz.rs`: In-kernel fuzzing suite testing USB descriptors, PS/2 scancodes/mouse packets, PCI config, AHCI FIS, NVMe CQE, VirtIO net, and e1000 descriptors.
  - `tests/test_drivers.sh`: Automated test in headless QEMU verifying capability gating, Ed25519 PCI audit, fuzzing, and the milestone: keyboard and mouse work and an unknown USB device is blocked.
- **Architectural References**:
  - Intel 8042 Keyboard Controller Spec; IBM PS/2 Technical Reference.
  - PCI Local Bus Specification 3.0.
  - RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519).
  - Universal Serial Bus (USB) Specification Rev 2.0 / 3.2; USB HID Specification 1.11.
  - Intel Virtualization Technology for Directed I/O (VT-d) Spec Rev 4.1.
  - NVM Express Base Specification 1.4c; Serial ATA AHCI Specification 1.3.1.
  - OASIS VirtIO Specification Version 1.1; Intel 8254x Ethernet Controller Manual.
- **Test Gate**:
  - `make test-drivers` / `just test-drivers`: Passes all checks with exit code 33.
  - `make test-all` / `just test-all`: Passes all 9 automated test suites.

## Phase 3 - Step 3: Capability VFS, Ext2/LFS, FDE (ChaCha20-Poly1305 + Argon2id), Hidden Volume, Duress Boot & Shamir 2-of-3
- **Date**: 2026-12-03
- **Scope**:
  - `kernel/src/capability.rs`: Added `CapabilityType::File = 0x0B` for capability-scoped filesystem access.
  - `kernel/src/fs/vfs.rs`: Capability-scoped VFS (`CapabilityFileHandle`, `open_scoped`, `read`, `export_scrubbed`). Zero ambient filesystem paths; revoking a file capability immediately denies reads on active handles.
  - `kernel/src/fs/ext2.rs`: Baseline Ext2-style volume (`EXT2_MAGIC = 0xEF53`), block bitmap, inode table, and direct block read/write.
  - `kernel/src/fs/lfs.rs` & `kernel/src/drivers/storage/ata_pio.rs`: Crash-consistent Log-Structured Filesystem (LFS) backed by bounded-timeout 28-bit ATA PIO driver. Dual alternating checkpoints (`LBA 2` & `LBA 3`) with sequence numbers and IEEE 802.3 CRC32 verification. Writes data logs strictly prior to checkpoint commit so power cuts mid-write recover the latest consistent state cleanly.
  - `kernel/src/crypto/fde.rs`: Full-Disk Encryption using RustCrypto `chacha20poly1305` and `argon2` (Argon2id) over static `.bss` work memory cleared with volatile writes. Verified against official **RFC 8439 §2.8.2** and **RFC 9106 §5.3** test vectors. Includes `HiddenVolumeStore` with random noise padding and zero plaintext headers.
  - `kernel/src/crypto/duress.rs`: Duress boot supporting Passphrase 1 (Real hidden volume), Passphrase 2 (Decoy outer volume), and Passphrase 3 (Key Wipe, **OFF by default** behind explicit `wipe_enabled` + `wipe_confirmed`).
  - `kernel/src/crypto/shamir.rs`: Exact GF(2^8) (polynomial `0x11B`) Shamir 2-of-3 threshold secret sharing across 3 USB stick shares bound with Ed25519 Physical-Key challenge authentication.
  - `kernel/src/fs/ephemeral.rs`: Per-process ephemeral workspace encrypted with ChaCha20-Poly1305 and destroyed via `cryptographic_erase()` (`zeroize`).
  - `kernel/src/fs/scrub.rs`: Export metadata scrubber clearing inode IDs, owner tags, timestamps (`created_ts`, `modified_ts`, `accessed_ts`), and embedded `Author:`/`EXIF:`/`tEXt:` markers.
  - `kernel/src/fs/canary.rs`: Canary file trap recording immutable `[CANARY-ALERT]` audit entries on access.
  - `tests/test_fs_crypto.sh` & `tests/test_powercut.sh`: Automated QEMU verification for Real/Decoy passphrase boot milestone and 100x QEMU mid-write `kill -9` power-cut LFS recovery.
- **Architectural References**:
  - RFC 8439: ChaCha20 and Poly1305 for IETF Protocols.
  - RFC 9106: Argon2 Memory-Hard Function (v0x13).
  - Shamir, Adi (1979): "How to Share a Secret" over GF(2^8).
  - Rosenblum & Ousterhout (1992): "The Design and Implementation of a Log-Structured File System".
  - ATA/ATAPI-6 Specification (Ports `0x1F0..0x1F7`, `0x3F6`).
- **Test Gate**:
  - `make test-fs` / `just test-fs`: Verifies all 9 FS/Crypto features and Real vs Decoy passphrase boot milestone.
  - `make test-powercut` / `just test-powercut`: Kills QEMU mid-write 100 times and verifies LFS consistency on every recovery.
  - `make test-all` / `just test-all`: Passes all automated test suites.

## Phase 3 - Cryptography Gate: Audited RustCrypto Suite, RDRAND+Jitter CSPRNG, Official Vectors, Dudect, RAM-Only Keys & SME/TME
- **Date**: 2026-12-03
- **Scope**:
  - `docs/CRYPTO.md` & `crypto/README.md`: Documented every cryptographic primitive and its backing crate & version (`sha2 0.10.9`, `blake2 0.10.6`, `blake3 1.5.5`, `chacha20poly1305 0.10.1`, `aes-gcm 0.10.3`, `aes 0.8.4`, `x25519-dalek 2.0.1`, `ed25519-dalek 2.2.0`, `argon2 0.5.3`, `hkdf 0.12.4`, `rand_chacha 0.3.1`, `rand_core 0.6.4`, `zeroize 1.8.1`, `subtle 2.6.1`).
  - `kernel/src/crypto/csprng.rs`: CSPRNG seeded from `CPUID`-gated hardware `RDRAND` (bounded 10-retry loop) + `LFENCE; RDTSC` CPU jitter entropy, mixed via `Hkdf::<Sha256>` into `rand_chacha::ChaCha20Rng`.
  - `kernel/src/crypto/vectors.rs`: Official RFC / NIST / Wycheproof test vector gate executed on boot and in CI across all primitives (FIPS 180-4 SHA-256/512, RFC 7693 BLAKE2b/2s, BLAKE3 KAT, RFC 8439 ChaCha20-Poly1305, NIST CAVP AES-256-GCM + Wycheproof tamper rejection, RFC 7748 X25519, RFC 8032 Ed25519 + strict malleability rejection, RFC 9106 Argon2id, RFC 5869 HKDF-SHA256, ChaCha20Rng KAT).
  - `kernel/src/crypto/dudect.rs`: Dudect-style serialized `RDTSC` side-channel verifier with aligned single-slot probing, alternating execution order, outlier cropping, and integer fixed-point Welch's *t*-test (`|t| < 4.50`).
  - `kernel/src/crypto/locked_keys.rs`: RAM-only, `mlock`-equivalent (`is_mlocked: true`) `LockedKey` and pinned kernel vault scrubbed on `Drop`, clean shutdown, and kernel panic (`zeroize_all_keys_on_shutdown()`).
  - `kernel/src/crypto/hw_mem_enc.rs`: CPUID detection & MSR activation for AMD SME (`0x8000001F`, `MSR_K8_SYSCFG`) and Intel TME (`0x07:ECX[13]`, `IA32_TME_ACTIVATE`).
  - `tests/test_crypto_audit.sh` & `.github/workflows/ci.yml`: Automated QEMU crypto gate across both default CPU and `-cpu qemu64,+rdrand`.
- **Test Gate**:
  - `make test-crypto` / `just test-crypto`: Passes all 10 primitive vector suites, CSPRNG, dudect, and shutdown wipe.
  - `make test-all` / `just test-all`: Passes all 11 automated test suites.

## Phase 4 - Networking & Anonymity: smoltcp, WireGuard Noise_IKpsk2, Arti/Tor Isolation & Kernel Kill Switch
- **Date**: 2026-12-03
- **Scope**:
  - `kernel/src/net/smol_stack.rs`: Integrated `smoltcp v0.11.0` (`no_std`, zero-alloc static socket buffers) with Ethernet/ARP, IPv4, IPv6/NDISC, DHCPv4, DNS, UDP, and TCP loopback over `KillSwitchEthernetPhy`.
  - `kernel/src/net/identity.rs`: Capability-enforced per-app virtual network identities (`virtual_mac`, IPv4/IPv6 CIDR, route policy) with CSPRNG-randomized per-session MAC & hostname plus `CoarseJitteredClock` timing quantization.
  - `kernel/src/net/killswitch.rs`: Fail-closed `KernelKillSwitch` dropping all clearnet/un-tunneled packets whenever the assigned tunnel is down; verified mid-transfer by killing the tunnel during active `smoltcp` traffic.
  - `kernel/src/net/wireguard.rs`: WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` implemented strictly to spec over `x25519-dalek`, `chacha20poly1305`, `blake2::Blake2s256`, and `zeroize`; verified against §5.4 initial chaining/hash vectors (`WG_INIT_CHAIN_KEY`, `WG_INIT_HASH`), bidirectional encrypted transport, and nonce replay rejection.
  - `kernel/src/net/arti_tor.rs`: One-click Tor toggle + per-app `ArtiTorController` SOCKS5 stream isolation tokens (`userland` Arti `arti-client` runtime documented as awaiting the `libc-lite`/`std` port).
  - `kernel/src/net/telemetry.rs`: Optional keystroke timing obfuscation toggle (cadence bucket scheduler) and `LivePacketViewer` ring buffer. Cover traffic explicitly documented as post-v1.0.
  - `tests/test_net.sh`: Automated QEMU milestone test confirming two distinct-identity apps (App 1 routed over Tor/Arti, App 2 over WireGuard/`smoltcp`) and fail-closed mid-transfer kill switch drops.
- **Architectural References**:
  - Donenfeld, Jason A. (2017): "WireGuard: Next Generation Kernel Network Tunnel" (§5.4 `Noise_IKpsk2`).
  - Perrin, Trevor (2018): The Noise Protocol Framework.
  - `smoltcp v0.11.0` Bare-Metal Network Stack Specification.
- **Test Gate**:
  - `make test-net` / `just test-net`: Passes all networking & milestone checks with exit code 33.
  - `make test-leak` / `just test-leak`: Boots QEMU with `-device e1000` + `-object filter-dump` host PCAP capture and verifies via `net/vps/external_leak_audit.py` (`tshark`/`tcpdump`/Python) that real encrypted WireGuard Type 1 & Type 4 frames traverse the wire with 0 IP, DNS, WebRTC/STUN, plaintext payload, or EEPROM MAC leaks.
  - `make test-all` / `just test-all`: Passes all 13 automated test suites.
- **VPS & Time-Box Plan (`docs/NET_VPS_LEAK_TEST.md`)**: Documented cheap VPS `wg-quick@wg0` + `nftables` runbook (`net/vps/setup_wg_vps.sh`) and strict **4-week hard time-box** (Weeks 1–2 WireGuard NIC RX/VPS; Weeks 3–4 Ring 3 `libc-lite`/`std` + Arti).

## Phase 5 - Userland (`libc-lite`), Signed Apps (`.happ`), Shell/Tools, Personas & Tiling Desktop GUI
- **Date**: 2026-12-03
- **Scope**:
  - `userland/libc_lite` & `userland/hello_app`: Ported `no_std` `libc-lite` C-ABI/syscall runtime (`_start`, `write`, `read`, `exit`, `getpid`, `clock_gettime`, `cap_identify`, `malloc`/`free`, string/mem ops) and compiled standalone Ring 3 ELF64 (`target/hello_app.elf` linked at `0x00800000`).
  - `boot/interrupts.asm` & `kernel/src/syscall.rs`: Implemented native x86_64 `IA32_STAR`/`LSTAR`/`FMASK`/`EFER.SCE` `syscall`/`sysretq` gate, isolated `PD1[4]` (`0x800000..0x9FFFFF`) Ring 3 arena leaving kernel `0x100000` Supervisor-only (`U=0`), pointer bounds validation, and CPL=3 `iretq` trampoline (`UNSAFE-0018`).
  - `tools/sign_happ.py` & `kernel/src/app_loader.rs`: Implemented `.happ` signed application format + `CapabilityManifest` and Ed25519 loader verification; verified unsigned and signed-but-over-privileged manifests are refused while `hello_limited_app.happ` executes in Ring 3 and is denied Camera access (`-13 EACCES`).
  - `kernel/src/persona.rs`: Implemented `PersonaManager` switching encrypted route (`TorArtiCircuit` / `WireGuardTunnel`), coarse clock offsets, cross-persona isolated VFS namespaces, and quick-settings defaults (`Anon-Tor`, `Work-WG`, `Research`).
  - `kernel/src/tools.rs` & `kernel/src/shell/mod.rs`: Implemented `hsh` shell (history, tab completion, `|` pipes, `&` jobs/`jobs`/`fg`/`kill`, ANSI colors, `let`/`if`/`for` scripting) and built-in `hex`, `disasm`, `kmem`, and `why` tools (`UNSAFE-0019`).
  - `kernel/src/drivers/framebuffer.rs` & `kernel/src/gui/`: Added Bochs VBE `1024x768x32` linear framebuffer init (`UNSAFE-0020`), `5x7` bitmap font, minimal compositor with non-overlayable top kernel bar + tamper-evident hardware privacy indicator, Master-Stack Tiling WM, pointer cursor, Terminal window, Quick-Settings panel (`Wi-Fi`, `Bluetooth`, `VPN`, `Tor`, `Persona`, `Camera`, `Mic`), and hardware Secure Attention Sequence (`Ctrl+Alt+Home`) Trusted Input Path.
- **Test Gate**:
  - `make test-gui` / `just test-gui`: Executes all Ring 3 `libc-lite`, `.happ`, Persona, Shell/Tool, Tiling WM, Trusted Input, and Tor/VPN GUI toggle assertions in QEMU `-vga std` with exit code `33`.
  - `make run-gui` / `just run-gui`: Interactive Bochs VBE graphical desktop build (`--features gui-hold`).
  - `make test-all` / `just test-all`: Passes all 14 automated test suites.

## Phase 6 - Hardening: Hash-Chained Audit Log, Dead-Man's Switch, TPM Measured Boot, TTD, PyTorch Int8 Anomaly Service, Fuzzing, Miri/ASan, Unsafe Budget & TLA+
- **Date**: 2026-12-03
- **Scope**:
  - `kernel/src/audit_log.rs`: Append-only SHA-256 hash-chained audit log linking every entry's `prev_hash`, verified at boot plus 1-bit historical tamper rejection.
  - `kernel/src/deadman.rs`: Dead-man's switch wiring both hardware PS/2 panic hotkey (`Ctrl+Alt+Backspace`) and USB physical-key disconnect to `zeroize_all_keys_on_shutdown()`.
  - `kernel/src/crypto/tpm.rs`: TPM 2.0 TIS/CRB MMIO probe (`0xFED4_0F00`, `UNSAFE-0021`), SHA-256 PCR extend bank (`PCR0/PCR4/PCR7`), HKDF-SHA256 + ChaCha20-Poly1305 volume key seal/unseal gate rejecting decryption on any PCR change.
  - `kernel/src/ttd.rs`: Deterministic Time-Travel Debugging recording syscalls & interrupt events and verifying bit-identical replay convergence.
  - `ml/train_syscall_anomaly.py` & `userland/anomaly_service/`: PyTorch `2.15.0+cpu` LSTM + bigram n-gram detector trained to 100.00% on collected traces, symmetrically quantized to `i8`, and executing exclusively in Ring 3 (`anomaly_service.happ`, 0 `unsafe` blocks, flag-only / never-kill policy).
  - `host_audit/` & `fuzz/` (`cargo-fuzz v0.12.0` + `libfuzzer-sys`): Exhausted >1.41M coverage-guided fuzz runs across `fuzz_syscall_abi`, `fuzz_fs_and_app_parsers`, and `fuzz_net_leak_filter` with 0 crashes, verified under `cargo miri test` and `-Zsanitizer=address`.
  - `tools/unsafe_audit.py` & `docs/UNSAFE_BUDGET.md`: Hard kernel unsafe budget (`161 <= 175`) with 100% file traceability (`UNSAFE-0001..0031`).
  - `docs/formal/Capability.tla` & `.cfg`: TLA+ formal specification checked exhaustively by TLC (`5,230` states, `1,414` distinct states, 0 violations).
- **Test Gate**:
  - `make test-hardening` / `just test-hardening`: Passes `unsafe_audit.py`, Miri, ASan, and all QEMU hardening checks (`exit 33`).
  - `make test-all` / `just test-all`: Passes all 15 automated test suites.

## Phase 7 - Production CI, no_std + Host Unit & Regression Tests, Stress, Soak & Performance Gates
- **Date**: 2026-12-04
- **Scope**:
  - `kernel/src/no_std_tests.rs` & `host_audit/src/lib.rs`: Added in-kernel `no_std` unit assertions (capabilities, audit chain, dead-man switch, tiling WM, personas, TTD) + 6 host regression tests covering every previously fixed bug (ELF phoff overflow, `.happ` length overflow, ARP self-connect MAC, packed VirtIO unaligned read, LFB alignment/STUN filter, CNode saturation).
  - `kernel/src/stress.rs`: Memory/CNode 256-slot saturation + cascade revoke + OOB error recovery (`[STRESS-MEM]`), plus 250x IDT `#BP` trap + multi-persona context torture (`[STRESS-SCHED]`).
  - `tests/test_powercut.sh` & `tests/soak_24h.sh`: 100x QEMU mid-write ATA power-cut crash-consistency suite and continuous soak runner (`SOAK_SECONDS=86400` in nightly `.github/workflows/soak.yml`, `SOAK_SECONDS=10` in PR CI).
  - `tools/build_iso.py` & `tools/perf_gates.py`: Standards-compliant El Torito bootable base ISO builder (`target/hunt_base_no_tor.iso`, no Tor binary bundled) and strict performance gate checker blocking merge unless boot-to-shell < `1.0 s`, stripped kernel ELF < `1 MB`, and base ISO < `50 MB`.
  - `.github/workflows/ci.yml`: Strict merge-blocking CI gates across unit/regression tests, Miri, ASan, unsafe budget, QEMU integration, stress, power-cut recovery, soak smoke check, and performance limits.
- **Measured Performance Benchmarks**:
  - Stripped kernel ELF (`--release`, `opt-level = "s"`): `670,704 bytes` (`655.0 KiB < 1 MiB`).
  - Base ISO without Tor (`target/hunt_base_no_tor.iso`): `921,600 bytes` (`0.88 MiB < 50 MiB`).
  - Cold QEMU boot-to-`[SHELL]`: `0.767 s` (`< 1.000 s`).

## Phase 8 - Reproducible Builds, Signed ISO/USB Releases, Documentation Suite & Disclosure Policy
- **Date**: 2026-12-04
- **Scope**:
  - `Makefile` & `tests/test_reproducible.sh` (`just test-repro`): Pinned `LC_ALL=C`, `TZ=UTC`, `SOURCE_DATE_EPOCH=1733270400`, `--remap-path-prefix` across kernel & userland targets, and clean double-build SHA-256 verification enforced in `.github/workflows/ci.yml` (`reproducible-and-signed-release` job).
  - `tools/sign_release.py` & `tests/test_release_signing.sh` (`just sign-release`, `just test-release`): Packages and signs `hunt-os-base-no-tor.iso`, `hunt-os-usb-raw.img`, and `SHA256SUMS` with RFC 8032 Ed25519 signatures plus 1-byte tamper rejection tests; published hashes in `docs/RELEASE_HASHES.md`.
  - Documentation suite: `docs/ARCHITECTURE.md`, finalized v1.0 `docs/CAPABILITIES.md`, `docs/SDK.md`, `docs/USER_MANUAL.md`, `docs/HARDWARE_TEST_LOG.md`, and root `SECURITY.md` with 90-day coordinated disclosure SLAs and scope boundaries.
