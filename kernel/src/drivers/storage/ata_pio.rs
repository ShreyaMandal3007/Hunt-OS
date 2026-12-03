// ============================================================================
// Hunt OS - ATA PIO Block Storage Driver (28-bit LBA, Primary Slave 0xB0)
// Specs:
// - ATA/ATAPI-6 Specification (Ports 0x1F0..0x1F7, Alt Status / DevCtl 0x3F6)
// Invariant: Strict bounded timeouts on BSY and DRQ waits. Zero unbounded loops.
// ============================================================================

use core::arch::asm;

const ATA_DATA: u16 = 0x1F0;
const ATA_SECTOR_COUNT: u16 = 0x1F2;
const ATA_LBA_LOW: u16 = 0x1F3;
const ATA_LBA_MID: u16 = 0x1F4;
const ATA_LBA_HIGH: u16 = 0x1F5;
const ATA_DRIVE_HEAD: u16 = 0x1F6;
const ATA_STATUS: u16 = 0x1F7;
const ATA_COMMAND: u16 = 0x1F7;
const ATA_ALT_STATUS: u16 = 0x3F6;

const ATA_SR_BSY: u8 = 0x80;
const ATA_SR_DRQ: u8 = 0x08;
const ATA_SR_ERR: u8 = 0x01;

const ATA_CMD_READ_PIO: u8 = 0x20;
const ATA_CMD_WRITE_PIO: u8 = 0x30;
const ATA_CMD_CACHE_FLUSH: u8 = 0xE7;
const ATA_CMD_IDENTIFY: u8 = 0xEC;

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Verified ATA PIO port (Intel SDM Vol 2B, IN). Logged as UNSAFE-0011 in docs/UNSAFE.md.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Verified ATA PIO port (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0011 in docs/UNSAFE.md.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let val: u16;
    // SAFETY: Verified ATA data port 16-bit word read. Logged as UNSAFE-0011 in docs/UNSAFE.md.
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    // SAFETY: Verified ATA data port 16-bit word write. Logged as UNSAFE-0011 in docs/UNSAFE.md.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

fn io_wait() {
    for _ in 0..4 {
        let _ = unsafe { inb(ATA_ALT_STATUS) };
    }
}

fn wait_not_bsy() -> Result<(), &'static str> {
    let mut timeout = 200_000usize;
    loop {
        let st = unsafe { inb(ATA_STATUS) };
        if st == 0xFF {
            return Err("ATA bus floating (no controller)");
        }
        if (st & ATA_SR_BSY) == 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("ATA wait_not_bsy timed out"),
        };
    }
}

fn wait_drq() -> Result<(), &'static str> {
    let mut timeout = 200_000usize;
    loop {
        let st = unsafe { inb(ATA_STATUS) };
        if (st & ATA_SR_ERR) != 0 {
            return Err("ATA status error bit set");
        }
        if (st & ATA_SR_BSY) == 0 && (st & ATA_SR_DRQ) != 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("ATA wait_drq timed out"),
        };
    }
}

/// Primary IDE Slave (QEMU `-drive index=1,if=ide,...`)
pub struct AtaSlaveDisk {
    pub present: bool,
}

impl AtaSlaveDisk {
    /// Probe Primary Slave (drive select 0xB0) via ATA IDENTIFY
    pub fn probe() -> Self {
        unsafe {
            outb(ATA_DRIVE_HEAD, 0xB0);
            io_wait();
            outb(ATA_SECTOR_COUNT, 0);
            outb(ATA_LBA_LOW, 0);
            outb(ATA_LBA_MID, 0);
            outb(ATA_LBA_HIGH, 0);
            outb(ATA_COMMAND, ATA_CMD_IDENTIFY);
            io_wait();

            let status = inb(ATA_STATUS);
            if status == 0 || status == 0xFF {
                return Self { present: false };
            }
        }

        if wait_not_bsy().is_err() {
            return Self { present: false };
        }
        // Check LBA mid/high for non-ATA ATAPI signatures
        let mid = unsafe { inb(ATA_LBA_MID) };
        let high = unsafe { inb(ATA_LBA_HIGH) };
        if mid != 0 || high != 0 {
            return Self { present: false };
        }
        if wait_drq().is_err() {
            return Self { present: false };
        }
        // Drain 256 IDENTIFY words
        for _ in 0..256 {
            let _ = unsafe { inw(ATA_DATA) };
        }
        Self { present: true }
    }

    pub fn read_sector(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str> {
        if !self.present {
            return Err("ATA slave disk not present");
        }
        wait_not_bsy()?;
        unsafe {
            outb(ATA_DRIVE_HEAD, 0xF0 | (((lba >> 24) & 0x0F) as u8));
            outb(ATA_SECTOR_COUNT, 1);
            outb(ATA_LBA_LOW, (lba & 0xFF) as u8);
            outb(ATA_LBA_MID, ((lba >> 8) & 0xFF) as u8);
            outb(ATA_LBA_HIGH, ((lba >> 16) & 0xFF) as u8);
            outb(ATA_COMMAND, ATA_CMD_READ_PIO);
        }
        wait_drq()?;
        for i in 0..256 {
            let w = unsafe { inw(ATA_DATA) };
            buf[i * 2] = (w & 0xFF) as u8;
            buf[i * 2 + 1] = (w >> 8) as u8;
        }
        Ok(())
    }

    pub fn write_sector(&self, lba: u32, buf: &[u8; 512]) -> Result<(), &'static str> {
        if !self.present {
            return Err("ATA slave disk not present");
        }
        wait_not_bsy()?;
        unsafe {
            outb(ATA_DRIVE_HEAD, 0xF0 | (((lba >> 24) & 0x0F) as u8));
            outb(ATA_SECTOR_COUNT, 1);
            outb(ATA_LBA_LOW, (lba & 0xFF) as u8);
            outb(ATA_LBA_MID, ((lba >> 8) & 0xFF) as u8);
            outb(ATA_LBA_HIGH, ((lba >> 16) & 0xFF) as u8);
            outb(ATA_COMMAND, ATA_CMD_WRITE_PIO);
        }
        wait_drq()?;
        for i in 0..256 {
            let w = (buf[i * 2] as u16) | ((buf[i * 2 + 1] as u16) << 8);
            unsafe {
                outw(ATA_DATA, w);
            }
        }
        unsafe {
            outb(ATA_COMMAND, ATA_CMD_CACHE_FLUSH);
        }
        wait_not_bsy()?;
        Ok(())
    }
}
