#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

/// COM1 16550 UART I/O Ports
const COM1_DATA: u16 = 0x3F8;
const COM1_LSR: u16 = 0x3FD;

/// E820 Memory Map entry passed by Stage 2
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct E820Entry {
    pub base: u64,
    pub length: u64,
    pub entry_type: u32,
    pub acpi_extended: u32,
}

/// BootInfo structure passed by the Stage 2 bootloader at physical 0x5000
#[repr(C)]
#[derive(Debug)]
pub struct BootInfo {
    pub magic: u32,          // 0x48554E54 ('HUNT')
    pub version: u32,        // 1
    pub e820_count: u32,     // Number of valid E820 entries
    pub _pad: u32,
    pub e820_ptr: u64,       // Physical pointer to E820 entries (0x0600)
    pub framebuffer: u64,    // Linear framebuffer base (0 for now)
    pub acpi_rsdp: u64,      // ACPI RSDP physical address (0 for now)
    pub kernel_phys: u64,    // Physical base where kernel was loaded
    pub kernel_size: u64,    // Size in bytes
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Outputting byte to verified COM1 port address per Intel SDM Vol 2B (OUT).
    // Logged as UNSAFE-0001 in docs/UNSAFE.md.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading byte from verified COM1 LSR port address per Intel SDM Vol 2B (IN).
    // Logged as UNSAFE-0001 in docs/UNSAFE.md.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Writes string to COM1 serial port with timeout
pub fn serial_print(s: &str) -> Result<(), &'static str> {
    for &byte in s.as_bytes() {
        let mut timeout = 100_000usize;
        loop {
            let status = unsafe { inb(COM1_LSR) };
            if status & 0x20 != 0 {
                break;
            }
            timeout = match timeout.checked_sub(1) {
                Some(t) => t,
                None => return Err("Serial transmission timed out"),
            };
        }

        unsafe {
            outb(COM1_DATA, byte);
        }
    }
    Ok(())
}

fn kernel_main(boot_info: &BootInfo) -> Result<(), &'static str> {
    serial_print("[K] 64-bit kernel started execution at 0x100000\n")?;

    // Validate BootInfo magic ('HUNT' = 0x48554E54)
    if boot_info.magic != 0x48554E54 {
        return Err("BootInfo magic mismatch: expected 'HUNT'");
    }

    if boot_info.version != 1 {
        return Err("Unsupported BootInfo version");
    }

    if boot_info.e820_count == 0 {
        return Err("E820 memory map count is zero");
    }

    serial_print("[K] BootInfo verified: magic='HUNT', version=1\n")?;
    serial_print("[K] E820 memory map entries present\n")?;
    serial_print("[K] 64-bit Rust kernel milestone reached successfully\n")?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn kmain(boot_info: &BootInfo) -> i32 {
    match kernel_main(boot_info) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // Audit M3 fix: Disable interrupts on panic so exceptions/NMIs do not nest into spin loop
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    let _ = serial_print("[K] Kernel Panic encountered!\n");
    loop {
        core::hint::spin_loop();
    }
}
