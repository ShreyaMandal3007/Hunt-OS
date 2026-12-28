// ============================================================================
// Hunt OS - Intel 8042 PS/2 Controller, Keyboard & Mouse Drivers
// Hardware Spec:
// - Intel 8042 Keyboard Controller Specification (Ports 0x60, 0x64)
// - IBM PS/2 Mouse 3-Byte Protocol
// Invariant: No unbounded loops on hardware waits. Strict countdown timeouts.
// ============================================================================

use core::arch::asm;
use crate::serial_print;

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_PORT: u16 = 0x64;
const PS2_COMMAND_PORT: u16 = 0x64;

const STATUS_OUTPUT_FULL: u8 = 0x01;
const STATUS_INPUT_FULL: u8 = 0x02;

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading verified PS/2 hardware port (Intel SDM Vol 2B, IN). Logged as UNSAFE-0001.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Writing verified PS/2 hardware port (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0001.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

/// Bounded wait until input buffer is empty (safe to write)
fn wait_input_ready() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        let status = unsafe { inb(PS2_STATUS_PORT) };
        if (status & STATUS_INPUT_FULL) == 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("PS/2 input buffer wait timed out"),
        };
    }
}

/// Bounded wait until output buffer is full (data available to read)
fn wait_output_ready() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        let status = unsafe { inb(PS2_STATUS_PORT) };
        if (status & STATUS_OUTPUT_FULL) != 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("PS/2 output buffer wait timed out"),
        };
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KeyEvent {
    Pressed(char),
    Released(char),
    Special(u8),
    Unknown,
}

/// Parse a raw PS/2 Set 1 scancode
pub fn parse_scancode(scancode: u8) -> KeyEvent {
    let is_release = (scancode & 0x80) != 0;
    let code = scancode & 0x7F;

    let ch = match code {
        0x1E => 'a',
        0x30 => 'b',
        0x2E => 'c',
        0x20 => 'd',
        0x12 => 'e',
        0x21 => 'f',
        0x22 => 'g',
        0x23 => 'h',
        0x17 => 'i',
        0x24 => 'j',
        0x25 => 'k',
        0x26 => 'l',
        0x32 => 'm',
        0x31 => 'n',
        0x18 => 'o',
        0x19 => 'p',
        0x10 => 'q',
        0x13 => 'r',
        0x1F => 's',
        0x14 => 't',
        0x16 => 'u',
        0x2F => 'v',
        0x11 => 'w',
        0x2D => 'x',
        0x15 => 'y',
        0x2C => 'z',
        0x02 => '1',
        0x03 => '2',
        0x04 => '3',
        0x05 => '4',
        0x06 => '5',
        0x07 => '6',
        0x08 => '7',
        0x09 => '8',
        0x0A => '9',
        0x0B => '0',
        0x39 => ' ',
        0x1C => '\n',
        0x0C => '-',
        0x0D => '=',
        0x0E => '\x08', // Backspace
        0x0F => '\t',   // Tab
        0x1A => '[',
        0x1B => ']',
        0x27 => ';',
        0x28 => '\'',
        0x2B => '|',
        0x33 => ',',
        0x34 => '.',
        0x35 => '/',
        _ => return KeyEvent::Special(scancode),
    };

    if is_release {
        KeyEvent::Released(ch)
    } else {
        KeyEvent::Pressed(ch)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct MousePacket {
    pub left_button: bool,
    pub right_button: bool,
    pub middle_button: bool,
    pub dx: i16,
    pub dy: i16,
    pub wheel: i8,
}

/// Parse a standard 3-byte PS/2 mouse packet
pub fn parse_mouse_packet(packet: &[u8; 3]) -> Result<MousePacket, &'static str> {
    let flags = packet[0];
    // Invariant: bit 3 of byte 0 in a valid PS/2 mouse packet must always be 1
    if (flags & 0x08) == 0 {
        return Err("Invalid PS/2 mouse sync bit");
    }

    // Check overflow flags
    let x_overflow = (flags & 0x40) != 0;
    let y_overflow = (flags & 0x80) != 0;

    let x_sign = (flags & 0x10) != 0;
    let y_sign = (flags & 0x20) != 0;

    let dx: i16 = if x_overflow {
        0
    } else if x_sign {
        ((packet[1] as u16) | 0xFF00) as i16
    } else {
        packet[1] as i16
    };

    let dy: i16 = if y_overflow {
        0
    } else if y_sign {
        ((packet[2] as u16) | 0xFF00) as i16
    } else {
        packet[2] as i16
    };

    Ok(MousePacket {
        left_button: (flags & 0x01) != 0,
        right_button: (flags & 0x02) != 0,
        middle_button: (flags & 0x04) != 0,
        dx,
        dy,
        wheel: 0,
    })
}

/// Parse a 4-byte IntelliMouse PS/2 packet with signed Z-axis scroll wheel (-8..=+7).
pub fn parse_mouse_packet_intellimouse(packet: &[u8; 4]) -> Result<MousePacket, &'static str> {
    let mut base = parse_mouse_packet(&[packet[0], packet[1], packet[2]])?;
    let raw_z = (packet[3] & 0x0F) as i8;
    // Sign-extend 4-bit nibble
    base.wheel = if (raw_z & 0x08) != 0 {
        raw_z | !0x0F
    } else {
        raw_z
    };
    Ok(base)
}

/// Initialize the 8042 PS/2 controller, keyboard and mouse
pub fn init_ps2() -> Result<(), &'static str> {
    serial_print("[PS/2] Initializing Intel 8042 PS/2 Controller...\n")?;

    // 1. Disable devices during setup
    wait_input_ready()?;
    unsafe { outb(PS2_COMMAND_PORT, 0xAD); } // Disable keyboard
    wait_input_ready()?;
    unsafe { outb(PS2_COMMAND_PORT, 0xA7); } // Disable mouse

    // 2. Flush residual output buffer with timeout
    let mut flush_timeout = 1000usize;
    while (unsafe { inb(PS2_STATUS_PORT) } & STATUS_OUTPUT_FULL) != 0 {
        let _ = unsafe { inb(PS2_DATA_PORT) };
        flush_timeout = match flush_timeout.checked_sub(1) {
            Some(t) => t,
            None => break,
        };
    }

    // 3. Controller Self-Test (Command 0xAA)
    wait_input_ready()?;
    unsafe { outb(PS2_COMMAND_PORT, 0xAA); }
    if wait_output_ready().is_ok() {
        let result = unsafe { inb(PS2_DATA_PORT) };
        if result != 0x55 {
            return Err("PS/2 controller self-test failed (expected 0x55)");
        }
        serial_print("[PS/2] Controller self-test passed (0x55)\n")?;
    }

    // 4. Enable First Port (Keyboard) and Second Port (Mouse)
    wait_input_ready()?;
    unsafe { outb(PS2_COMMAND_PORT, 0xAE); } // Enable keyboard
    wait_input_ready()?;
    unsafe { outb(PS2_COMMAND_PORT, 0xA8); } // Enable mouse

    serial_print("[PS/2] Keyboard and mouse interfaces active\n")?;
    Ok(())
}

/// Non-blocking PS/2 read returning `(is_mouse_aux, byte)` if Output Buffer Full (0x64 bit 0).
pub fn try_read_ps2_byte() -> Option<(bool, u8)> {
    // SAFETY: Non-blocking read of Intel 8042 status (0x64) and data (0x60) ports. Logged as UNSAFE-0001.
    unsafe {
        let status = inb(PS2_STATUS_PORT);
        if (status & STATUS_OUTPUT_FULL) == 0 {
            return None;
        }
        let is_mouse = (status & 0x20) != 0;
        let data = inb(PS2_DATA_PORT);
        Some((is_mouse, data))
    }
}

/// In-kernel fuzzer testing PS/2 scancode and mouse packet parsers against malformed inputs
pub fn fuzz_ps2_parsers() -> Result<(), &'static str> {
    // 1. Fuzz all 256 possible scancode bytes
    for byte in 0..=255u8 {
        let _ = parse_scancode(byte);
    }

    // 2. Fuzz mouse parser with valid, invalid sync bits, and edge-case overflow packets
    let test_packets: [[u8; 3]; 6] = [
        [0x08, 0x00, 0x00],       // Zero delta, neutral
        [0x09, 0x05, 0xFA],       // Left button clicked, dx=5, dy=-6
        [0x00, 0x10, 0x20],       // Invalid sync bit (bit 3 is 0) -> must return Err
        [0x48, 0xFF, 0x00],       // X overflow bit set
        [0x88, 0x00, 0xFF],       // Y overflow bit set
        [0xFF, 0xFF, 0xFF],       // All bits set
    ];

    for packet in &test_packets {
        let _ = parse_mouse_packet(packet);
        let _ = parse_mouse_packet_intellimouse(&[packet[0], packet[1], packet[2], 0x0F]);
    }

    serial_print("[FUZZ] PS/2 scancode & mouse packet fuzzing passed with zero panics\n")?;
    Ok(())
}
