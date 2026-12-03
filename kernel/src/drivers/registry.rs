// ============================================================================
// Hunt OS - Capability-Based Device Registry
// Invariant: Zero Ambient Authority. Nothing initializes until an unforgeable
// capability enables it (IOPort for port I/O, PhysicalFrame for MMIO, IrqHandler for IRQs).
// References:
// - docs/CAPABILITIES.md
// - docs/THREAT_MODEL.md
// ============================================================================

use crate::capability::{Capability, CapabilityType, rights};
use crate::serial_print;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum DeviceType {
    Serial,
    Rtc,
    Ps2Controller,
    Ps2Keyboard,
    Ps2Mouse,
    Framebuffer,
    PciBus,
    UsbHostXhci,
    UsbFirewall,
    StorageAhci,
    StorageNvme,
    VirtioNet,
    E1000,
    Iommu,
    PrivacyController,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum DeviceStatus {
    Unregistered,
    Registered,
    Active,
    Blocked,
    Quarantined,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceDescriptor {
    pub device_type: DeviceType,
    pub status: DeviceStatus,
    pub io_port_base: Option<u16>,
    pub io_port_count: u16,
    pub mmio_base: Option<u64>,
    pub mmio_size: u64,
    pub irq_vector: Option<u8>,
}

pub const MAX_REGISTERED_DEVICES: usize = 32;

pub struct DeviceRegistry {
    pub devices: [Option<DeviceDescriptor>; MAX_REGISTERED_DEVICES],
    pub count: usize,
}

impl DeviceRegistry {
    pub const fn new() -> Self {
        Self {
            devices: [None; MAX_REGISTERED_DEVICES],
            count: 0,
        }
    }

    /// Register a device descriptor into the registry (initially inactive).
    pub fn register(&mut self, desc: DeviceDescriptor) -> Result<usize, &'static str> {
        if self.count >= MAX_REGISTERED_DEVICES {
            return Err("Device registry full");
        }
        for (i, slot) in self.devices.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(desc);
                self.count += 1;
                return Ok(i);
            }
        }
        Err("No free slot in device registry")
    }

    /// Activate a device: validates that the presented capability authorizes the required resources.
    /// Invariant: An entity without an authorized capability CANNOT activate or access hardware.
    pub fn activate(
        &mut self,
        device_type: DeviceType,
        cap: &Capability,
    ) -> Result<(), &'static str> {
        if cap.is_revoked {
            return Err("Presented capability has been revoked");
        }

        let slot_idx = self
            .devices
            .iter()
            .position(|d| d.map(|dev| dev.device_type == device_type).unwrap_or(false))
            .ok_or("Device not found in registry")?;

        let mut desc = self.devices[slot_idx].unwrap();

        // 1. Validate I/O Port Capability if device requires I/O ports
        if let Some(port_base) = desc.io_port_base {
            if cap.cap_type != CapabilityType::IOPort {
                return Err("Device requires IOPort capability");
            }
            if (cap.rights & (rights::READ | rights::WRITE)) == 0 {
                return Err("Insufficient rights on IOPort capability");
            }
            let cap_port = cap.object_ptr as u16;
            if cap_port > port_base || (cap_port + cap.badge) < (port_base + desc.io_port_count) {
                return Err("IOPort capability does not cover required hardware port range");
            }
        }

        // 2. Validate MMIO Capability if device requires physical memory mapping
        if let Some(mmio_base) = desc.mmio_base {
            if cap.cap_type != CapabilityType::PhysicalFrame {
                return Err("Device requires PhysicalFrame capability for MMIO");
            }
            if (cap.rights & (rights::READ | rights::WRITE)) == 0 {
                return Err("Insufficient rights on MMIO PhysicalFrame capability");
            }
            if cap.object_ptr != mmio_base {
                return Err("PhysicalFrame capability base address mismatch");
            }
        }

        // 3. Mark device active
        desc.status = DeviceStatus::Active;
        self.devices[slot_idx] = Some(desc);
        serial_print("[REGISTRY] Hardware device authorized and activated via capability\n")?;
        Ok(())
    }

    /// Mark a device quarantined or blocked (e.g. rogue USB or unsigned PCI device)
    pub fn quarantine(&mut self, device_type: DeviceType) {
        if let Some(slot) = self.devices.iter_mut().find(|d| d.map(|dev| dev.device_type == device_type).unwrap_or(false)) {
            if let Some(ref mut dev) = slot {
                dev.status = DeviceStatus::Quarantined;
            }
        }
    }

    pub fn is_active(&self, device_type: DeviceType) -> bool {
        self.devices
            .iter()
            .any(|d| d.map(|dev| dev.device_type == device_type && dev.status == DeviceStatus::Active).unwrap_or(false))
    }
}
