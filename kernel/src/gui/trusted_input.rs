// ============================================================================
// Hunt OS - Trusted Input Path (Secure Attention Sequence & PS/2 Routing)
// Invariant: Apps in Ring 3 CANNOT inject or spoof security toggles (Tor, VPN,
// Persona, Wi-Fi, Bluetooth, Camera, Mic). Only a hardware-originating SAS
// (`Ctrl+Alt+Home`) arms privileged Quick-Settings & cursor actions.
// ============================================================================

use crate::drivers::ps2::{parse_mouse_packet, parse_scancode};
use crate::gui::wm::{QuickToggleId, TileLayout, SCREEN_H, SCREEN_W};
use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;

pub struct TrustedInputState {
    pub sas_armed: bool,
    pub cursor_x: usize,
    pub cursor_y: usize,
    ctrl_held: bool,
    alt_held: bool,
    extended_e0: bool,
}

impl TrustedInputState {
    pub const fn new() -> Self {
        Self {
            sas_armed: false,
            cursor_x: SCREEN_W / 2,
            cursor_y: SCREEN_H / 2,
            ctrl_held: false,
            alt_held: false,
            extended_e0: false,
        }
    }

    /// Feed hardware PS/2 Set 1 scancode into kernel-isolated input arbiter.
    pub fn process_ps2_scancode(&mut self, sc: u8) -> Result<(), &'static str> {
        if sc == 0xE0 {
            self.extended_e0 = true;
            return Ok(());
        }
        let was_ext = self.extended_e0;
        self.extended_e0 = false;

        match sc {
            0x1D => self.ctrl_held = true,
            0x9D => self.ctrl_held = false,
            0x38 => self.alt_held = true,
            0xB8 => self.alt_held = false,
            0x47 if was_ext && self.ctrl_held && self.alt_held => {
                // Secure Attention Sequence: Ctrl + Alt + Home
                self.sas_armed = true;
                serial_print("[TRUSTED-INPUT] Hardware SAS (Ctrl+Alt+Home) verified -> Kernel Trusted Path ACTIVE\n")?;
                return Ok(());
            }
            _ => {
                let _ = parse_scancode(sc);
            }
        }
        Ok(())
    }

    /// Update hardware pointer coordinates from 3-byte PS/2 mouse packet.
    pub fn process_ps2_mouse_delta(&mut self, pkt: [u8; 3]) -> Result<bool, &'static str> {
        let ev = parse_mouse_packet(&pkt)?;
        let nx = (self.cursor_x as i32 + ev.dx as i32).clamp(0, (SCREEN_W - 12) as i32);
        let ny = (self.cursor_y as i32 - ev.dy as i32).clamp(0, (SCREEN_H - 16) as i32);
        self.cursor_x = nx as usize;
        self.cursor_y = ny as usize;
        Ok(ev.left_button)
    }

    /// Move cursor directly and invoke Quick-Settings toggle ONLY if Trusted Input Path (`sas_armed`) is active.
    pub fn dispatch_toggle_click(
        &self,
        layout: &TileLayout,
        persona: &mut PersonaManager,
        from_trusted_hw: bool,
    ) -> Result<QuickToggleId, &'static str> {
        if !from_trusted_hw || !self.sas_armed {
            return Err("SECURITY BLOCK: Untrusted toggle attempt rejected (SAS not armed)");
        }
        let target = layout
            .hit_test_toggle(self.cursor_x, self.cursor_y)
            .ok_or("No Quick-Settings control under cursor")?;

        match target {
            QuickToggleId::Wifi => persona.toggle_wifi(),
            QuickToggleId::Bluetooth => persona.toggle_bluetooth(),
            QuickToggleId::Vpn => persona.toggle_vpn(),
            QuickToggleId::Tor => persona.toggle_tor(),
            QuickToggleId::Persona => {
                let next = match persona.active {
                    PersonaId::AnonTor => PersonaId::WorkWireGuard,
                    PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                    PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                };
                persona.switch_to(next)?;
            }
            QuickToggleId::Camera => return persona.attempt_toggle_sensor(true).map(|_| target),
            QuickToggleId::Mic => return persona.attempt_toggle_sensor(false).map(|_| target),
        }
        Ok(target)
    }
}
