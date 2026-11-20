#![no_std]
#![no_main]

use core::arch::asm;
use uefi::prelude::*;

#[entry]
fn main() -> Status {
    // Output message directly to COM1 serial port (0x3F8)
    for &byte in b"[UEFI] Hunt OS UEFI Second Boot Path Initialized successfully\n" {
        // SAFETY: Outputting byte to verified COM1 serial data port (Intel SDM Vol 2B, OUT).
        // Logged as UNSAFE-0004 in docs/UNSAFE.md.
        unsafe {
            asm!("out dx, al", in("dx") 0x3F8u16, in("al") byte, options(nomem, nostack, preserves_flags));
        }
    }

    // Trigger QEMU isa-debug-exit device on port 0xF4 with 0x10 (exit code 33)
    // SAFETY: Outputting exit code to QEMU debug exit device port (port 0xF4).
    unsafe {
        asm!("out dx, al", in("dx") 0xF4u16, in("al") 0x10u8, options(nomem, nostack, preserves_flags));
    }

    Status::SUCCESS
}
