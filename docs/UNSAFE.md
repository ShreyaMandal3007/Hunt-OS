# Hunt OS Unsafe Code Register

This file logs and justifies every usage of `unsafe` in Hunt OS according to Rule 7:
> "Every `unsafe` block gets a // SAFETY: comment and an entry in docs/UNSAFE.md."

| ID | File | Function / Block | Justification | Hardware / Architecture Reference |
|---|---|---|---|---|
| UNSAFE-0001 | `kernel/src/main.rs` | `outb` / `inb` serial port I/O | Direct 16550 UART port access (ports 0x3F8, 0x3FD) to output kernel diagnostic messages | Intel SDM Vol 2B, IN/OUT instructions; OSDev 16550 UART |
| UNSAFE-0002 | `kernel/src/main.rs` | `vga_write` / `render_vga_grid` | Direct write to memory-mapped VGA text buffer at physical 0xB8000 | Intel SDM Vol 3A §9.1; OSDev VGA text mode buffer (0xB8000..0xB8FA0) |
| UNSAFE-0003 | `kernel/src/main.rs` | `panic` handler `cli` | Disable interrupts on kernel panic to prevent nested exceptions/NMIs | Intel SDM Vol 2A, CLI instruction |
| UNSAFE-0004 | `kernel/src/gdt.rs` | `init_gdt_and_tss` / `read_tr` | Load GDT via `lgdt`, reload segment registers, load and verify Task Register via `ltr` / `str` | Intel SDM Vol 3A §3.5.1, §7.7, §8.2.3 |
| UNSAFE-0005 | `kernel/src/idt.rs` | `init_idt` | Populate 256 IDT descriptors and load IDTR via `lidt` | Intel SDM Vol 3A §6.10, §6.14.1 |
| UNSAFE-0006 | `kernel/src/apic.rs` | `init_apic` / `start_apic_timer` / `eoi` | Access Local APIC MMIO (0xFEE00000), IOAPIC MMIO (0xFEC00000), `IA32_APIC_BASE` MSR (0x1B), and disable 8259 PIC | Intel SDM Vol 3A §10.4, §10.5.4, §10.8.5; Intel 82093AA I/O APIC Spec |
| UNSAFE-0007 | `kernel/src/main.rs` | `int3`, `sti`, `cli` | Software breakpoint exception test (`int3`), enable interrupts (`sti`), disable interrupts (`cli`) | Intel SDM Vol 2A (INT 3, STI, CLI); Intel SDM Vol 3A §6.14.2 |
| UNSAFE-0008 | `kernel/src/capability.rs` | `Capability::zeroize` | Volatile memory writes and byte clearing to eliminate residual capability credentials and prevent compiler dead store elimination | CWE-14; CERT C MEM03-C; SEI CERT Rust |
| UNSAFE-0009 | `kernel/src/drivers/pci.rs` | `outl` / `inl` PCI config port I/O | Access PCI configuration mechanism #1 (ports 0xCF8, 0xCFC) | PCI Local Bus Spec 3.0; Intel SDM Vol 2B, IN/OUT |
| UNSAFE-0010 | `kernel/src/drivers/framebuffer.rs` | `put_pixel` / `draw_privacy_indicator` | Volatile writes to linear framebuffer / VGA buffer for tamper-evident indicator | Intel SDM Vol 3A §9.1; UEFI GOP Spec |
| UNSAFE-0011 | `kernel/src/drivers/storage/ata_pio.rs` | `inb` / `outb` / `inw` / `outw` ATA PIO | Primary IDE slave disk PIO 28-bit LBA read/write/identify (ports 0x1F0..0x1F7, 0x3F6) | ATA/ATAPI-6 Spec; Intel SDM Vol 2B |
| UNSAFE-0012 | `kernel/src/crypto/fde.rs` | `ARGON2_WORK_MEM` access & `zeroize_argon2_work_mem` | Static 64 KiB BSS Argon2id work buffer cleared with volatile writes after KDF | CWE-14; RFC 9106 Argon2id |
| UNSAFE-0013 | `kernel/src/crypto/csprng.rs` | `read_rdtsc_serialized` / `sample_rdrand_u64` | Serialized `lfence; rdtsc` timing sampling and `CPUID`-gated `rdrand` instruction | Intel SDM Vol 1 §7.3.17.1; Vol 2B `RDRAND`, `RDTSC`, `LFENCE` |
| UNSAFE-0014 | `kernel/src/crypto/locked_keys.rs` | `LockedKey::wipe_now` / `PINNED_KEY_VAULT` | Volatile key clearing and non-pageable static RAM vault scrub on shutdown | CWE-14; CERT C MEM03-C |
| UNSAFE-0015 | `kernel/src/crypto/hw_mem_enc.rs` | `rdmsr` / `wrmsr` SME/TME MSRs | CPUID-gated access to AMD `MSR_K8_SYSCFG` (`0xC001_0010`) and Intel `IA32_TME_*` (`0x981`/`0x982`) | AMD64 APM Vol 2 §7.10; Intel SDM Vol 2A/3B |
| UNSAFE-0016 | `kernel/src/net/smol_stack.rs` | Static `smoltcp` PHY & TCP/UDP buffers | Serialized kernel-mode access to static zero-alloc `PHY_STORAGE` and socket ring buffers | Rust Embedded `smoltcp` static buffer pattern |
| UNSAFE-0017 | `kernel/src/drivers/net/e1000.rs` | `mmio_read32` / `mmio_write32` / `send_raw_frame` | Volatile MMIO register access (BAR0 in 0xC0000000..0xFFFFF000 identity-mapped window) and static DMA TX descriptor ring for Intel 82540EM | Intel 8254x Ethernet Controller SDM §13-14 |
| UNSAFE-0018 | `kernel/src/syscall.rs` | `init_syscalls` / `set_user_arena_mapping` / `execute_ring3_elf` | MSR `IA32_EFER`/`STAR`/`LSTAR`/`FMASK` programming, isolated PD1[4] User-bit page table toggle (`0x800000..0x9FFFFF`), and CPL=3 `iretq` trampoline | Intel SDM Vol. 2B `SYSCALL`/`SYSRET`; Vol. 3A §4.5-4.6 |
| UNSAFE-0019 | `kernel/src/tools.rs` | `run_kmem` CR3 & PDE read | Ring 0 diagnostic read of `CR3` and Stage 2 page directory entries (`0x4000`, `0x4020`) | Intel SDM Vol. 3A §4.5 |
| UNSAFE-0020 | `kernel/src/drivers/framebuffer.rs` | `vbe_write` / `vbe_read` / `init_bochs_vbe` | Bochs VBE DISPI I/O ports `0x01CE`/`0x01CF` programming linear framebuffer inside identity-mapped PD2 BAR0 (`0xC0000000..0xFF000000`) | Bochs VBE Display Interface; PCI BAR0 Spec |
| UNSAFE-0021 | `kernel/src/crypto/tpm.rs` | `TpmPcrBank::probe_hardware` | Volatile MMIO read of TPM 2.0 `TPM_DID_VID` (`0xFED4_0F00`) inside Stage 2 identity-mapped PD2 (`0xC0000000..0xFFFFFFFF`) | TCG PC Client PTP 2.0 MMIO Specification |
| UNSAFE-0022 | `kernel/src/crypto/dudect.rs` | `read_rdtsc_serialized` / `read_volatile` | Serialized `lfence; rdtsc` measurement and volatile accumulator anti-dead-code read for constant-time timing check | Intel SDM Vol. 2B `RDTSC`, `LFENCE` |
| UNSAFE-0023 | `kernel/src/drivers/net/virtio_net.rs` | `parse_rx_header` | Zero-copy alignment-verified cast of RX packet slice header after explicit length check (`len >= size_of::<VirtioNetHeader>()`) | OASIS VirtIO Spec v1.1 |
| UNSAFE-0024 | `kernel/src/drivers/ps2.rs` | `inb` / `outb` / `try_read_ps2_byte` | Legacy Intel 8042 PS/2 controller ports `0x60`/`0x64` bounded I/O polling | Intel 8042 Keyboard Controller Spec |
| UNSAFE-0025 | `kernel/src/drivers/rtc.rs` | `inb` / `outb` | Motorola MC146818A CMOS RTC ports `0x70`/`0x71` bounded reads | PC/AT CMOS RTC Spec |
| UNSAFE-0026 | `kernel/src/drivers/serial.rs` | `inb` / `outb` | 16550 UART serial I/O port reads/writes | National Semiconductor PC16550D |
| UNSAFE-0027 | `kernel/src/drivers/storage/ahci.rs` | `read_cap` | Bounds-checked volatile MMIO read of AHCI HBA CAP register inside mapped PCI BAR | Serial ATA AHCI Spec 1.3.1 |
| UNSAFE-0028 | `kernel/src/drivers/storage/nvme.rs` | `poll_ready` | Bounded volatile MMIO read of NVMe CSTS register (`0x1C`) | NVM Express Base Spec 1.4c |
| UNSAFE-0029 | `kernel/src/drivers/usb/xhci.rs` | `read_op_u32` / `write_op_u32` | Bounded volatile MMIO operational register reads/writes for USB 3.0 xHCI host controller reset | xHCI Specification Rev 1.2 |
| UNSAFE-0030 | `kernel/src/lib.rs` | `outb` / `inb` | Multiboot legacy stub COM1 UART I/O ports `0x3F8`/`0x3FD` | OSDev 16550 UART |
| UNSAFE-0031 | `kernel/src/uefi_main.rs` | `outb` / `inb` | UEFI OVMF boot verification COM1 serial + QEMU `isa-debug-exit` port `0xF4` | UEFI 2.10; QEMU debug exit |
| UNSAFE-0032 | `kernel/src/stress.rs` | `stress_scheduler_and_context_torture` `int3` | 250x intentional `#BP` trap stress torture verifying balanced IDT interrupt stack frame & `iretq` recovery | Intel SDM Vol. 2A `INT 3`; Vol. 3A §6.14 |
| UNSAFE-0033 | `kernel/src/interrupts.rs` | `rust_interrupt_dispatcher` Ring 3 fault unwind | Calls `hunt_syscall_stack_top()` to safely return trapped CPL=3 fault frames back to kernel watchdog | Intel SDM Vol. 3A §6.14.2 |
