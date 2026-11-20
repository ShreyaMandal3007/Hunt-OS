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
