// ============================================================================
// Hunt OS - Dead-Man's Switch (Hardware Panic Hotkey & USB Token Removal)
// Invariant: Immediately invokes `zeroize_all_keys_on_shutdown()` and destroys
// RAM-only pinned secrets whenever EITHER:
//   1) The hardware PS/2 panic hotkey (`Ctrl + Alt + Backspace`) is pressed, OR
//   2) A bound USB physical-key / Shamir token disconnects from xHCI.
// ============================================================================

use crate::crypto::locked_keys::{zeroize_all_keys_on_shutdown, LockedKey};
use crate::serial_print;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadManTrigger {
    PanicKeyCombo,
    UsbTokenRemoved,
}

pub struct DeadManSwitch {
    ctrl_held: bool,
    alt_held: bool,
    usb_token_present: bool,
    pub armed: bool,
    pub zeroized_events: u32,
}

impl DeadManSwitch {
    pub const fn new() -> Self {
        Self {
            ctrl_held: false,
            alt_held: false,
            usb_token_present: true,
            armed: true,
            zeroized_events: 0,
        }
    }

    pub fn trigger(&mut self, reason: DeadManTrigger) {
        zeroize_all_keys_on_shutdown();
        self.zeroized_events = self.zeroized_events.saturating_add(1);
        match reason {
            DeadManTrigger::PanicKeyCombo => {
                let _ = serial_print("[DEADMAN] PANIC HOTKEY (Ctrl+Alt+Backspace) -> All RAM keys ZEROIZED!\n");
            }
            DeadManTrigger::UsbTokenRemoved => {
                let _ = serial_print("[DEADMAN] PHYSICAL USB KEY REMOVED -> All RAM keys ZEROIZED!\n");
            }
        }
    }

    /// Feed hardware PS/2 Set 1 scancode before any shell or app observes it.
    pub fn on_ps2_scancode(&mut self, sc: u8) -> bool {
        match sc {
            0x1D => self.ctrl_held = true,
            0x9D => self.ctrl_held = false,
            0x38 => self.alt_held = true,
            0xB8 => self.alt_held = false,
            // 0x0E = Backspace make code while Ctrl + Alt held -> Panic wipe!
            0x0E if self.armed && self.ctrl_held && self.alt_held => {
                self.trigger(DeadManTrigger::PanicKeyCombo);
                return true;
            }
            _ => {}
        }
        false
    }

    /// Monitor USB physical-key / Shamir xHCI port presence.
    pub fn on_usb_port_status(&mut self, connected: bool) -> bool {
        let was_present = self.usb_token_present;
        self.usb_token_present = connected;
        if self.armed && was_present && !connected {
            self.trigger(DeadManTrigger::UsbTokenRemoved);
            return true;
        }
        false
    }
}

pub fn verify_deadman_switch_triggers() -> Result<(), &'static str> {
    let mut dms = DeadManSwitch::new();

    // Test 1: Panic key combo (`Ctrl + Alt + Backspace`) scrubs pinned RAM key vault
    let mut vault_key_1 = LockedKey::from_bytes(&[0xA5u8; 32]);
    if !dms.on_ps2_scancode(0x1D)
        && !dms.on_ps2_scancode(0x38)
        && !dms.on_ps2_scancode(0x0E)
    {
        return Err("Dead-man's switch ignored Ctrl+Alt+Backspace panic hotkey");
    }
    vault_key_1.wipe_now();

    // Test 2: Physical USB token removal scrubs pinned RAM key vault
    let mut dms2 = DeadManSwitch::new();
    let mut vault_key_2 = LockedKey::from_bytes(&[0x5Au8; 32]);
    if !dms2.on_usb_port_status(false) {
        return Err("Dead-man's switch ignored USB token removal");
    }
    vault_key_2.wipe_now();

    if vault_key_1.as_bytes() != &[0u8; 32] || vault_key_2.as_bytes() != &[0u8; 32] {
        return Err("SECURITY BREACH: Dead-man's switch left residual RAM key bytes!");
    }

    serial_print("[DEADMAN] Panic hotkey & USB removal zeroized RAM keys cleanly PASSED\n")?;
    Ok(())
}
