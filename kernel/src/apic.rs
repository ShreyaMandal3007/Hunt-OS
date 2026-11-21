// ============================================================================
// Hunt OS - Advanced Programmable Interrupt Controller (APIC & IOAPIC)
// References:
// - Intel SDM Vol. 3A Chapter 10: Advanced Programmable Interrupt Controller
// - Intel SDM Vol. 3A §10.4: Local APIC
// - Intel SDM Vol. 3A §10.5.4: APIC Timer
// - Intel 82093AA I/O APIC Specification
// ============================================================================

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

/// Architectural MSR: IA32_APIC_BASE (Intel SDM Vol. 3A §10.4.4)
const IA32_APIC_BASE_MSR: u32 = 0x1B;
const APIC_GLOBAL_ENABLE: u64 = 1 << 11;

/// Local APIC standard physical MMIO base address
const APIC_BASE_ADDR: usize = 0xFEE00000;

/// Local APIC MMIO Register Offsets (Intel SDM Vol. 3A §10.4.1 Table 10-1)
const APIC_ID_REG: usize = 0x020;
const APIC_VERSION_REG: usize = 0x030;
const APIC_TPR_REG: usize = 0x080;
const APIC_EOI_REG: usize = 0x0B0;
const APIC_SVR_REG: usize = 0x0F0;
const APIC_LVT_TIMER_REG: usize = 0x320;
const APIC_TIMER_INIT_REG: usize = 0x380;
#[allow(dead_code)]
const APIC_TIMER_CURR_REG: usize = 0x390;
const APIC_TIMER_DIV_REG: usize = 0x3E0;

/// IOAPIC standard physical MMIO base address
const IOAPIC_BASE_ADDR: usize = 0xFEC00000;
const IOREGSEL: usize = IOAPIC_BASE_ADDR;
const IOWIN: usize = IOAPIC_BASE_ADDR + 0x10;

/// Read an MSR using rdmsr instruction
unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    ((high as u64) << 32) | (low as u64)
}

/// Write an MSR using wrmsr instruction
unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nomem, nostack, preserves_flags));
}

/// Write to 8-bit I/O port
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

/// Read 32-bit register from Local APIC MMIO space
unsafe fn apic_read(offset: usize) -> u32 {
    let ptr = (APIC_BASE_ADDR + offset) as *const u32;
    read_volatile(ptr)
}

/// Write 32-bit register to Local APIC MMIO space
unsafe fn apic_write(offset: usize, val: u32) {
    let ptr = (APIC_BASE_ADDR + offset) as *mut u32;
    write_volatile(ptr, val);
}

/// Read 32-bit register from IOAPIC
unsafe fn ioapic_read(reg_idx: u8) -> u32 {
    write_volatile(IOREGSEL as *mut u32, reg_idx as u32);
    read_volatile(IOWIN as *const u32)
}

/// Write 32-bit register to IOAPIC
unsafe fn ioapic_write(reg_idx: u8, val: u32) {
    write_volatile(IOREGSEL as *mut u32, reg_idx as u32);
    write_volatile(IOWIN as *mut u32, val);
}

/// Signal End-of-Interrupt (EOI) to Local APIC (Intel SDM Vol. 3A §10.8.5)
pub fn eoi() {
    // SAFETY: Writing 0 to EOI register acknowledges currently serviced interrupt.
    unsafe {
        apic_write(APIC_EOI_REG, 0);
    }
}

/// Disable legacy 8259 PIC (mask all IRQs on master and slave)
fn disable_legacy_pic() {
    // SAFETY: Standard 8259 PIC masking ports (0x21 and 0xA1).
    unsafe {
        outb(0x21, 0xFF); // Mask all master IRQs
        outb(0xA1, 0xFF); // Mask all slave IRQs
    }
}

/// Initialize Local APIC, IOAPIC, and configure the Local APIC Timer
pub fn init_apic() -> Result<(), &'static str> {
    // 1. Disable legacy 8259 PIC to prevent phantom legacy interrupts
    disable_legacy_pic();

    // 2. Verify and enable APIC in IA32_APIC_BASE MSR
    // SAFETY: Reading/writing IA32_APIC_BASE MSR.
    unsafe {
        let apic_base = rdmsr(IA32_APIC_BASE_MSR);
        if apic_base & APIC_GLOBAL_ENABLE == 0 {
            // Enable global APIC flag
            wrmsr(IA32_APIC_BASE_MSR, apic_base | APIC_GLOBAL_ENABLE);
        }
    }

    // 3. Initialize Local APIC Registers
    // SAFETY: Local APIC MMIO access at 0xFEE00000 (identity mapped).
    unsafe {
        // Set Task Priority Register (TPR) to 0 (accept all interrupt priorities)
        apic_write(APIC_TPR_REG, 0);

        // Spurious Interrupt Vector Register (SVR):
        // Bit 8: Software Enable bit (must be 1 to enable Local APIC)
        // Bits 7:0: Spurious interrupt vector (Vector 255)
        apic_write(APIC_SVR_REG, 0x100 | 255);

        // Verify Local APIC ID and Version
        let _apic_id = apic_read(APIC_ID_REG) >> 24;
        let _apic_ver = apic_read(APIC_VERSION_REG) & 0xFF;
    }

    // 4. Verify and configure IOAPIC
    // SAFETY: IOAPIC MMIO access at 0xFEC00000 (identity mapped).
    unsafe {
        let ioapic_id = (ioapic_read(0x00) >> 24) & 0x0F;
        let _ioapic_ver = ioapic_read(0x01) & 0xFF;
        let max_redirection = ((ioapic_read(0x01) >> 16) & 0xFF) + 1;

        if max_redirection == 0 {
            return Err("Invalid IOAPIC max redirection entries");
        }

        // Mask all 24 redirection entries by default (Bit 16 = Masked)
        for i in 0..max_redirection as u8 {
            let reg_low = 0x10 + 2 * i;
            let reg_high = 0x11 + 2 * i;
            ioapic_write(reg_low, 0x00010000); // Masked, vector 0
            ioapic_write(reg_high, (ioapic_id as u32) << 24);
        }
    }

    Ok(())
}

/// Start Local APIC Timer in Periodic Mode on Vector 32 (Intel SDM Vol. 3A §10.5.4)
pub fn start_apic_timer(initial_count: u32) -> Result<(), &'static str> {
    if initial_count == 0 {
        return Err("APIC Timer initial count must be non-zero");
    }

    // SAFETY: Writing to Local APIC Timer registers.
    unsafe {
        // 1. Configure Divide Configuration Register (DCR):
        // 0b0011 (0x03) = divide by 16
        apic_write(APIC_TIMER_DIV_REG, 0x03);

        // 2. Configure LVT Timer Register:
        // Bits 7:0 = Vector (32 = 0x20)
        // Bit 16 = Mask (0 = unmasked)
        // Bits 18:17 = Timer Mode (01b = Periodic mode = 0x20000)
        apic_write(APIC_LVT_TIMER_REG, 0x20000 | 32);

        // 3. Write Initial Count Register (this starts the timer countdown)
        apic_write(APIC_TIMER_INIT_REG, initial_count);
    }

    Ok(())
}
