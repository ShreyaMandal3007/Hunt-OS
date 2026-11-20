#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

/// Serial port COM1 base address (OSDev Wiki: "Serial Ports")
const COM1_DATA: u16 = 0x3F8;
const COM1_LSR: u16 = 0x3FD;

/// Write a single byte to an x86 I/O port.
///
/// # Safety
/// Port 0x3F8 is mapped to the 16550 UART data register on x86 hardware (Intel SDM Vol 2B, OUT).
/// Writing to serial data register does not violate memory safety.
#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Outputting byte to verified I/O port address per Intel SDM Vol 2B (OUT instruction).
    // Entry logged as UNSAFE-0001 in docs/UNSAFE.md.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

/// Read a single byte from an x86 I/O port.
///
/// # Safety
/// Reading from serial status register does not violate memory safety (Intel SDM Vol 2B, IN).
#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading byte from verified I/O port address per Intel SDM Vol 2B (IN instruction).
    // Entry logged as UNSAFE-0001 in docs/UNSAFE.md.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Writes a string to COM1 serial port.
pub fn serial_print(s: &str) -> Result<(), &'static str> {
    for &byte in s.as_bytes() {
        // Wait until Transmitter Holding Register Empty (bit 5 of LSR, 0x20)
        // Citation: OSDev Serial Ports; 16550 UART specification.
        let mut timeout = 100_000usize;
        loop {
            // SAFETY: Reading line status register (0x3FD) to check TX readiness.
            // Entry logged as UNSAFE-0001 in docs/UNSAFE.md.
            let status = unsafe { inb(COM1_LSR) };
            if status & 0x20 != 0 {
                break;
            }
            timeout = match timeout.checked_sub(1) {
                Some(t) => t,
                None => return Err("Serial transmission timed out"),
            };
        }

        // SAFETY: Writing byte to COM1 data register (0x3F8).
        // Entry logged as UNSAFE-0001 in docs/UNSAFE.md.
        unsafe {
            outb(COM1_DATA, byte);
        }
    }
    Ok(())
}

/// Core kernel entry routine returning a Result per Rule 8.
fn kernel_main(multiboot_info: u64) -> Result<(), &'static str> {
    serial_print("[HUNT-OS] Step 1: Rust kernel reached kmain successfully\n")?;

    if multiboot_info == 0 {
        return Err("Multiboot info pointer is null");
    }

    serial_print("[HUNT-OS] Step 1: Multiboot pointer verified\n")?;
    Ok(())
}

/// C ABI entry point invoked from the NASM 64-bit stub.
/// Returns 0 on success, non-zero on failure.
#[no_mangle]
pub extern "C" fn kmain(multiboot_info: u64) -> i32 {
    match kernel_main(multiboot_info) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = serial_print("[HUNT-OS] Kernel Panic encountered!\n");
    loop {
        core::hint::spin_loop();
    }
}
