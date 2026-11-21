// ============================================================================
// Hunt OS - Interrupt Descriptor Table (IDT)
// References:
// - Intel SDM Vol. 3A §6.14.1: 64-Bit Mode IDT
// - Intel SDM Vol. 3A §6.14.5: Interrupt Stack Table (IST)
// ============================================================================

use core::arch::asm;
use crate::gdt::KERNEL_CODE_SELECTOR;

/// 64-Bit IDT Gate Descriptor (16 bytes per Intel SDM Vol. 3A §6.14.1 Figure 6-8)
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IdtEntry {
    offset_low: u16,  // Target offset bits 15:0
    selector: u16,    // Code segment selector (0x08)
    ist: u8,          // Bits 2:0 = IST index (1..7) or 0 (no stack switch)
    type_attr: u8,    // Type and attributes (Present, DPL, Gate Type)
    offset_mid: u16,  // Target offset bits 31:16
    offset_high: u32, // Target offset bits 63:32
    reserved: u32,    // Reserved, must be 0
}

impl IdtEntry {
    pub const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    pub fn set_handler(&mut self, handler_addr: u64, ist: u8, dpl: u8) {
        self.offset_low = (handler_addr & 0xFFFF) as u16;
        self.selector = KERNEL_CODE_SELECTOR;
        self.ist = ist & 0x07;
        // 0x8E = Present (1) | DPL (0) | 64-bit Interrupt Gate (0xE)
        self.type_attr = 0x8E | ((dpl & 0x03) << 5);
        self.offset_mid = ((handler_addr >> 16) & 0xFFFF) as u16;
        self.offset_high = (handler_addr >> 32) as u32;
        self.reserved = 0;
    }
}

/// IDTR descriptor loaded by lidt (Intel SDM Vol. 3A §6.10)
#[repr(C, packed)]
pub struct Idtr {
    limit: u16,
    base: u64,
}

/// 256-entry architectural IDT
#[repr(align(16))]
pub struct Idt([IdtEntry; 256]);

static mut IDT: Idt = Idt([IdtEntry::empty(); 256]);

// External dispatch table defined in boot/interrupts.asm
extern "C" {
    static isr_stub_table: [u64; 49]; // Stubs 0..47, and stub 48 is vector 255
}

/// Initialize the IDT, register exception/interrupt stubs, and load IDTR via `lidt`
pub fn init_idt() -> Result<(), &'static str> {
    // SAFETY: Populating architectural IDT entries during single-threaded boot.
    // Stubs are verified NASM ISR entry points.
    // Logged in docs/UNSAFE.md.
    unsafe {
        // 1. Register vectors 0..47 (exceptions 0..31, IRQs 32..47)
        for vector in 0..48 {
            let handler = isr_stub_table[vector];
            let ist = if vector == 8 {
                // Double Fault (#DF) MUST use dedicated IST1 stack (Intel SDM Vol 3A §6.14.5)
                1
            } else {
                0
            };

            // Vector 3 (#BP Breakpoint) can be invoked from userland (DPL 3)
            let dpl = if vector == 3 { 3 } else { 0 };

            IDT.0[vector].set_handler(handler, ist, dpl);
        }

        // 2. Register Vector 255 (Spurious APIC Interrupt)
        let spurious_handler = isr_stub_table[48];
        IDT.0[255].set_handler(spurious_handler, 0, 0);

        // 3. Load IDTR via lidt instruction
        let idtr = Idtr {
            limit: (core::mem::size_of::<Idt>() - 1) as u16,
            base: core::ptr::addr_of!(IDT.0).cast::<IdtEntry>() as u64,
        };

        asm!("lidt [{}]", in(reg) &raw const idtr, options(readonly, nostack, preserves_flags));
    }

    Ok(())
}
