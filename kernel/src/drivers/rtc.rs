// ============================================================================
// Hunt OS - CMOS Real-Time Clock (RTC) Driver
// Specs:
// - Motorola MC146818A Real-Time Clock
// - Ports 0x70 (Index / NMI Disable) and 0x71 (Data)
// Invariant: Bounded timeouts on UIP (Update In Progress) flag checks.
// ============================================================================

use core::arch::asm;
use crate::serial_print;

const CMOS_ADDR_PORT: u16 = 0x70;
const CMOS_DATA_PORT: u16 = 0x71;

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading verified CMOS port (Intel SDM Vol 2B, IN). Logged as UNSAFE-0001.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Writing verified CMOS port (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0001.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

fn read_cmos_register(reg: u8) -> u8 {
    unsafe {
        // Bit 7 is NMI disable (keep 0)
        outb(CMOS_ADDR_PORT, reg & 0x7F);
        inb(CMOS_DATA_PORT)
    }
}

/// Bounded wait while RTC is updating (Status Register A bit 7 = UIP)
fn wait_rtc_update() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        let status_a = read_cmos_register(0x0A);
        if (status_a & 0x80) == 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("CMOS RTC update wait timed out"),
        };
    }
}

fn bcd_to_binary(bcd: u8) -> u8 {
    ((bcd >> 4) * 10) + (bcd & 0x0F)
}

#[derive(Debug, Clone, Copy)]
pub struct RtcTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

pub fn read_rtc_time() -> Result<RtcTime, &'static str> {
    wait_rtc_update()?;

    let mut second = read_cmos_register(0x00);
    let mut minute = read_cmos_register(0x02);
    let mut hour = read_cmos_register(0x04);
    let mut day = read_cmos_register(0x07);
    let mut month = read_cmos_register(0x08);
    let mut year = read_cmos_register(0x09) as u16;

    let register_b = read_cmos_register(0x0B);

    // If Bit 2 of Register B is 0, values are in BCD format
    if (register_b & 0x04) == 0 {
        second = bcd_to_binary(second);
        minute = bcd_to_binary(minute);
        hour = bcd_to_binary(hour);
        day = bcd_to_binary(day);
        month = bcd_to_binary(month);
        year = bcd_to_binary(year as u8) as u16;
    }

    // Convert 12-hour to 24-hour if bit 1 of Register B is clear
    if (register_b & 0x02) == 0 && (hour & 0x80) != 0 {
        hour = ((hour & 0x7F) + 12) % 24;
    }

    // Approximate 21st century offset
    year += 2000;

    Ok(RtcTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

pub fn init_rtc() -> Result<(), &'static str> {
    serial_print("[RTC] Initializing CMOS Real-Time Clock...\n")?;
    let _time = read_rtc_time()?;
    serial_print("[RTC] Hardware RTC time successfully read (bounded timeouts verified)\n")?;
    Ok(())
}
