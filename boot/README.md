# Boot Subsystem (`/boot`)

This directory contains the low-level assembly and linker scripts responsible for system initialization, CPU mode transitions, and loading the 64-bit kernel into physical memory.

## Contents
- `stage1.asm`: 512-byte MBR boot sector loaded at physical address `0x7C00` in 16-bit real mode. Initializes COM1 UART, writes "Hunt OS" to VGA text mode and COM1 serial, checks for INT 13h extensions (LBA mode), loads Stage 2 from disk, enables the A20 gate, and transfers control to Stage 2.
- `stage2.asm`: Stage 2 loader loaded at `0x7E00`. Detects system memory via BIOS INT 15h E820, loads the 64-bit ELF kernel from disk into RAM, sets up 64-bit GDT, transitions through 32-bit protected mode, creates 4-level paging structures (identity mapping first 1GB), enters 64-bit long mode, parses ELF64 headers, loads `PT_LOAD` segments to `0x100000`, constructs `BootInfo` at `0x5000`, and jumps to the kernel entry point.
- `boot.asm`: Multiboot-compliant 32-bit/64-bit entry stub for legacy QEMU direct-boot fallback.
- `linker.ld`: Linker script defining the physical layout of the 64-bit ELF kernel at `0x100000`.
- `linker_multiboot.ld`: Linker script for the Multiboot ELF binary.
