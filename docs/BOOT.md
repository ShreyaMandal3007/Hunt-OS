# Hunt OS Boot Architecture

## Step 1: Multiboot & 64-bit Long Mode Initialization

Hunt OS boots via the Multiboot specification into 32-bit protected mode, performs CPU feature checks, establishes 4-level paging, transitions to 64-bit IA-32e (long) mode, initializes serial console I/O, and hands control to the Rust kernel core (`kmain`).

### 1. Boot Stages
1. **Multiboot Entry (`src/boot/boot.asm: _start`)**:
   - Multiboot header with magic `0x1BADB002` and flags `0x03` (4KB aligned modules, memory map requested).
   - Validates bootloader magic (`EAX == 0x2BADB002`).
   - Stores multiboot information structure pointer from `EBX` into `EDI` (System V AMD64 ABI 1st parameter register).
2. **CPU Feature Verification**:
   - **CPUID Check**: Toggles `EFLAGS.ID` (bit 21) to confirm CPUID instruction availability (*Intel SDM Vol 2A, CPUID*).
   - **Long Mode Check**: Queries extended CPUID function `0x80000001` and tests `EDX` bit 29 (`LM` flag) (*Intel SDM Vol 2A*).
3. **Paging Setup (4-Level Paging)**:
   - Allocates 4KB page tables: PML4, PDPT, and Page Directory (PD).
   - Identity maps the initial 1GB of physical address space using 512 entries of 2MB huge pages (`PD` entry bit 7 `PS=1`, bit 1 `R/W=1`, bit 0 `P=1`) (*Intel SDM Vol 3A §4.5*).
4. **Transition to IA-32e Mode**:
   - Loads `CR3` with physical base of PML4.
   - Sets `CR4.PAE` (bit 5) to enable Physical Address Extension.
   - Sets `IA32_EFER.LME` (bit 8) via MSR `0xC0000080` (*Intel SDM Vol 3A §9.8.5*).
   - Sets `CR0.PG` (bit 31) and `CR0.PE` (bit 0) to enable paging.
   - Loads 64-bit GDT (`gdt64`) with 64-bit code segment (`L=1, D=0, Access=0x9A`) and data segment (`Access=0x92`) (*Intel SDM Vol 3A §3.4.5*).
   - Executes far jump to `0x08:long_mode_entry`.
5. **64-bit Long Mode & Serial Console**:
   - Reloads data segment registers (`ds, es, fs, gs, ss`) with selector `0x10`.
   - Initializes COM1 (0x3F8) at 115200 baud, 8N1 (*OSDev Serial Ports, 16550 UART*).
   - Prints 64-bit boot banner to COM1.
   - Calls Rust `kmain(multiboot_info)` with System V AMD64 ABI.
6. **Execution Result & Debug Exit**:
   - Receives return status from `kmain` in `EAX`.
   - On success (0), writes `0x10` to QEMU `isa-debug-exit` port `0xF4`, producing exit code 33 (`(0x10 << 1) | 1`).
   - On error, writes `0x11` (exit code 35).
