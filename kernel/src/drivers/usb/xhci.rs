// ============================================================================
// Hunt OS - Extensible Host Controller Interface (xHCI) Driver
// Specs:
// - eXtensible Host Controller Interface for Universal Serial Bus (xHCI) Rev 1.2
// Invariant: Bounded hardware timeouts on all register polls (no infinite loops).
// ============================================================================

use core::ptr::{read_volatile, write_volatile};
use crate::serial_print;
use super::firewall::{UsbFirewall, UsbFirewallVerdict};

pub const XHCI_USBCMD_OFFSET: usize = 0x00;
pub const XHCI_USBSTS_OFFSET: usize = 0x04;

pub const USBCMD_RUN_STOP: u32 = 0x01;
pub const USBCMD_RESET: u32 = 0x02;
pub const USBSTS_CNR: u32 = 0x800; // Controller Not Ready

pub struct XhciController {
    pub mmio_base: u64,
    pub is_initialized: bool,
}

impl XhciController {
    pub const fn new(mmio_base: u64) -> Self {
        Self {
            mmio_base,
            is_initialized: false,
        }
    }

    /// Read an operational 32-bit MMIO register with volatile semantics
    #[inline]
    unsafe fn read_op_u32(&self, offset: usize) -> u32 {
        unsafe { read_volatile((self.mmio_base as *const u32).add(offset / 4)) }
    }

    /// Write an operational 32-bit MMIO register with volatile semantics
    #[inline]
    unsafe fn write_op_u32(&self, offset: usize, val: u32) {
        unsafe { write_volatile((self.mmio_base as *mut u32).add(offset / 4), val) }
    }

    /// Reset and initialize the xHCI host controller with bounded timeouts
    pub fn init_controller(&mut self) -> Result<(), &'static str> {
        serial_print("[xHCI] Initializing USB 3.0 xHCI Host Controller...\n")?;

        if self.mmio_base == 0 {
            serial_print("[xHCI] Emulated / stub host controller ready\n")?;
            self.is_initialized = true;
            return Ok(());
        }

        // 1. Wait until Controller Not Ready (CNR) clears with timeout
        let mut timeout = 100_000usize;
        loop {
            let status = unsafe { self.read_op_u32(XHCI_USBSTS_OFFSET) };
            if (status & USBSTS_CNR) == 0 {
                break;
            }
            timeout = match timeout.checked_sub(1) {
                Some(t) => t,
                None => return Err("xHCI Controller Not Ready (CNR) wait timed out"),
            };
        }

        // 2. Halt controller (Clear Run/Stop)
        let cmd = unsafe { self.read_op_u32(XHCI_USBCMD_OFFSET) };
        unsafe { self.write_op_u32(XHCI_USBCMD_OFFSET, cmd & !USBCMD_RUN_STOP); }

        // 3. Reset controller (Set HCRST) with bounded timeout
        unsafe { self.write_op_u32(XHCI_USBCMD_OFFSET, USBCMD_RESET); }
        let mut rst_timeout = 100_000usize;
        loop {
            let cmd_status = unsafe { self.read_op_u32(XHCI_USBCMD_OFFSET) };
            if (cmd_status & USBCMD_RESET) == 0 {
                break;
            }
            rst_timeout = match rst_timeout.checked_sub(1) {
                Some(t) => t,
                None => return Err("xHCI Controller Reset (HCRST) wait timed out"),
            };
        }

        self.is_initialized = true;
        serial_print("[xHCI] Host controller reset and initialized successfully\n")?;
        Ok(())
    }

    /// Handle newly connected USB device: inspect descriptors through the USB Firewall
    pub fn on_device_connected(&self, raw_device_desc: &[u8]) -> UsbFirewallVerdict {
        let verdict = UsbFirewall::inspect_device(raw_device_desc);
        match verdict {
            UsbFirewallVerdict::AllowedKeyboard => {
                let _ = serial_print("[xHCI-FIREWALL] USB HID Keyboard ALLOWED and bound to driver\n");
            }
            UsbFirewallVerdict::AllowedMouse => {
                let _ = serial_print("[xHCI-FIREWALL] USB HID Mouse ALLOWED and bound to driver\n");
            }
            UsbFirewallVerdict::AllowedStorage => {
                let _ = serial_print("[xHCI-FIREWALL] USB Mass Storage ALLOWED\n");
            }
            UsbFirewallVerdict::BlockedVendorSpecific(_cls) => {
                let _ = serial_print("[xHCI-FIREWALL] SECURITY ALERT: Rogue Vendor-Specific USB device BLOCKED!\n");
            }
            UsbFirewallVerdict::BlockedUnknownClass(_cls) => {
                let _ = serial_print("[xHCI-FIREWALL] SECURITY ALERT: Unknown USB Class BLOCKED!\n");
            }
            UsbFirewallVerdict::BlockedPrivacyDenied(_) => {
                let _ = serial_print("[xHCI-FIREWALL] PRIVACY POLICY: Camera/Microphone device BLOCKED by default!\n");
            }
            _ => {
                let _ = serial_print("[xHCI-FIREWALL] Malformed USB descriptor dropped\n");
            }
        }
        verdict
    }
}
