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
