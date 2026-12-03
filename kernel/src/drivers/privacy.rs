// ============================================================================
// Hunt OS - Hardware Privacy Subsystem (Camera & Microphone Policy)
// Invariants:
// - Camera (USB Video Class 0x0E) and Microphone (USB Audio Class 0x01) are
//   STRICTLY DENIED BY DEFAULT.
// - Kernel renders an un-spoofable, non-overlayable hardware indicator on screen.
// ============================================================================

use crate::serial_print;
use super::framebuffer::Framebuffer;

pub struct PrivacyController {
    pub camera_permitted: bool,
    pub microphone_permitted: bool,
}

impl PrivacyController {
    pub const fn new() -> Self {
        Self {
            camera_permitted: false,     // Denied by default
            microphone_permitted: false, // Denied by default
        }
    }

    /// Check if hardware camera access is authorized
    pub fn check_camera_access(&self) -> Result<(), &'static str> {
        if !self.camera_permitted {
            serial_print("[PRIVACY] ACCESS DENIED: Hardware Camera is blocked by default security policy\n")?;
            return Err("Camera access blocked by default");
        }
        Ok(())
    }

    /// Check if hardware microphone access is authorized
    pub fn check_microphone_access(&self) -> Result<(), &'static str> {
        if !self.microphone_permitted {
            serial_print("[PRIVACY] ACCESS DENIED: Hardware Microphone is blocked by default security policy\n")?;
            return Err("Microphone access blocked by default");
        }
        Ok(())
    }

    /// Update screen with the tamper-evident kernel-drawn indicator
    pub fn update_indicator(&self, fb: &Framebuffer) {
        fb.draw_privacy_indicator(self.camera_permitted, self.microphone_permitted);
    }
}
