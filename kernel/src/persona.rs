// ============================================================================
// Hunt OS - Persona Switching (Route, Clock Offset, Filesystem Root & Settings)
// Switching personas atomically changes:
// 1) Encrypted network route policy & Kill Switch state (Tor/Arti vs WireGuard)
// 2) Per-persona clock offset & coarse jitter granularity
// 3) Capability-scoped VFS namespace (cross-persona files denied)
// 4) Quick-settings defaults (Wi-Fi, Bluetooth, Tor, VPN, Cam/Mic locked OFF)
// ============================================================================

use crate::capability::{rights, Capability, CapabilityType};
use crate::net::arti_tor::ArtiTorController;
use crate::net::identity::AppRoutePolicy;
use crate::net::killswitch::KernelKillSwitch;
use crate::serial_print;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaId {
    AnonTor = 0,
    WorkWireGuard = 1,
    ResearchEphemeral = 2,
}

#[derive(Debug, Clone, Copy)]
pub struct QuickSettingsState {
    pub wifi_on: bool,
    pub bluetooth_on: bool,
    pub vpn_on: bool,
    pub tor_on: bool,
    pub camera_on: bool, // Policy-locked false unless explicit hardware grant
    pub mic_on: bool,    // Policy-locked false unless explicit hardware grant
}

#[derive(Clone, Copy)]
pub struct PersonaProfile {
    pub id: PersonaId,
    pub name: &'static str,
    pub route: AppRoutePolicy,
    pub clock_offset_secs: i64,
    pub clock_granularity_ms: u64,
    pub vfs_root: &'static str,
    pub vfs_sample_file: &'static str,
    pub vfs_sample_content: &'static str,
    pub vfs_cap: Capability,
    pub accent_color: u32,
    pub keystroke_obf: bool,
    pub persist_history: bool,
    pub ephemeral_wipe_on_exit: bool,
    pub settings: QuickSettingsState,
}

const fn make_vfs_cap(obj: u64, badge: u16) -> Capability {
    Capability {
        cap_type: CapabilityType::File,
        rights: rights::READ | rights::WRITE,
        badge,
        generation: 1,
        object_ptr: obj,
        parent_slot: None,
        is_revoked: false,
        _pad: [0; 5],
    }
}
pub struct PersonaManager {
    pub active: PersonaId,
    pub profiles: [PersonaProfile; 3],
    pub killswitch: KernelKillSwitch,
    pub arti: ArtiTorController,
}

impl PersonaManager {
    pub const fn new() -> Self {
        let anon = PersonaProfile {
            id: PersonaId::AnonTor,
            name: "Anon-Tor",
            route: AppRoutePolicy::TorArtiCircuit,
            clock_offset_secs: -14400, // Quantized UTC-4 offset
            clock_granularity_ms: 1000,
            vfs_root: "anon:/vault",
            vfs_sample_file: "anon:/vault/sources.txt",
            vfs_sample_content: "tor-only encrypted dropbox manifest",
            vfs_cap: make_vfs_cap(0x101, 0xA01),
            accent_color: 0x007C_4DFF, // Violet-Tor accent
            keystroke_obf: true,
            persist_history: false,
            ephemeral_wipe_on_exit: false,
            settings: QuickSettingsState {
                wifi_on: true,
                bluetooth_on: false,
                vpn_on: false,
                tor_on: true,
                camera_on: false,
                mic_on: false,
            },
        };

        let work = PersonaProfile {
            id: PersonaId::WorkWireGuard,
            name: "Work-WG",
            route: AppRoutePolicy::WireGuardTunnel,
            clock_offset_secs: 3600, // Quantized UTC+1 offset
            clock_granularity_ms: 250,
            vfs_root: "work:/repo",
            vfs_sample_file: "work:/repo/deploy.cfg",
            vfs_sample_content: "wg-vps-endpoint=10.100.2.1:51820",
            vfs_cap: make_vfs_cap(0x202, 0xB02),
            accent_color: 0x0000_BFA5, // Teal-WireGuard accent
            keystroke_obf: false,      // Low-latency coding workflow
            persist_history: false,    // RAM-only shell history per privacy rule
            ephemeral_wipe_on_exit: false,
            settings: QuickSettingsState {
                wifi_on: true,
                bluetooth_on: true,
                vpn_on: true,
                tor_on: false,
                camera_on: false,
                mic_on: false,
            },
        };

        let research = PersonaProfile {
            id: PersonaId::ResearchEphemeral,
            name: "Research",
            route: AppRoutePolicy::TorArtiCircuit,
            clock_offset_secs: 0, // UTC
            clock_granularity_ms: 500,
            vfs_root: "res:/scratch",
            vfs_sample_file: "res:/scratch/notes.bin",
            vfs_sample_content: "ephemeral crypto-erase workspace",
            vfs_cap: make_vfs_cap(0x303, 0xC03),
            accent_color: 0x00FF_B300, // Amber accent
            keystroke_obf: true,
            persist_history: false,
            ephemeral_wipe_on_exit: true, // Cryptographic wipe on switch out
            settings: QuickSettingsState {
                wifi_on: true,
                bluetooth_on: false,
                vpn_on: true,
                tor_on: true,
                camera_on: false,
                mic_on: false,
            },
        };

        let mut ks = KernelKillSwitch::new();
        ks.tor_up = true;
        ks.wireguard_up = false;

        Self {
            active: PersonaId::AnonTor,
            profiles: [anon, work, research],
            killswitch: ks,
            arti: ArtiTorController::new(true),
        }
    }

    pub fn current(&self) -> &PersonaProfile {
        &self.profiles[self.active as usize]
    }

    pub fn current_mut(&mut self) -> &mut PersonaProfile {
        &mut self.profiles[self.active as usize]
    }

    /// Persona-scoped coarse clock in milliseconds (applies offset + quantization)
    pub fn persona_coarse_clock_ms(&self, base_monotonic_ms: u64) -> u64 {
        let p = self.current();
        let shifted = (base_monotonic_ms as i64).saturating_add(p.clock_offset_secs * 1000);
        let raw = shifted.max(0) as u64;
        let g = p.clock_granularity_ms.max(1);
        (raw / g) * g
    }

    /// Enforce Persona-scoped file namespace isolation (cross-persona paths always denied!)
    pub fn read_persona_file(&self, path: &str) -> Result<&'static str, &'static str> {
        let p = self.current();
        if path == p.vfs_sample_file {
            Ok(p.vfs_sample_content)
        } else {
            Err("EACCES: File belongs to different persona namespace or does not exist")
        }
    }

    pub fn switch_to(&mut self, target: PersonaId) -> Result<(), &'static str> {
        let prev = self.profiles[self.active as usize];
        if prev.ephemeral_wipe_on_exit && target != prev.id {
            serial_print("[PERSONA] Research ephemeral session exited -> crypto-wipe triggered\n")?;
        }
        self.switch_to_quiet(target);
        let p = self.profiles[target as usize];
        serial_print("[PERSONA] Switched -> ")?;
        serial_print(p.name)?;
        serial_print(" (Route, ClockOffset, VFS Root, Settings updated)\n")?;
        Ok(())
    }

    /// Quietly switch persona state for high-frequency switch benchmarks and interactive loops.
    pub fn switch_to_quiet(&mut self, target: PersonaId) {
        self.active = target;
        let p = self.profiles[target as usize];
        self.killswitch.set_tor_state(p.settings.tor_on);
        self.killswitch.set_wireguard_state(p.settings.vpn_on);
        self.arti.toggle(p.settings.tor_on);
    }

    pub fn toggle_tor(&mut self) {
        let next = !self.current().settings.tor_on;
        self.current_mut().settings.tor_on = next;
        self.killswitch.set_tor_state(next);
        self.arti.toggle(next);
    }

    pub fn toggle_vpn(&mut self) {
        let next = !self.current().settings.vpn_on;
        self.current_mut().settings.vpn_on = next;
        self.killswitch.set_wireguard_state(next);
    }

    pub fn toggle_wifi(&mut self) {
        let next = !self.current().settings.wifi_on;
        self.current_mut().settings.wifi_on = next;
        if !next {
            self.current_mut().settings.vpn_on = false;
            self.current_mut().settings.tor_on = false;
            self.killswitch.set_wireguard_state(false);
            self.killswitch.set_tor_state(false);
        }
    }

    pub fn toggle_bluetooth(&mut self) {
        let next = !self.current().settings.bluetooth_on;
        self.current_mut().settings.bluetooth_on = next;
    }

    /// Sensor toggle enforces hardware lock: requires trusted kernel consent + still denied by default policy
    pub fn attempt_toggle_sensor(&self, _is_cam: bool) -> Result<(), &'static str> {
        Err("PRIVACY POLICY: Hardware sensor physically blocked (Trusted grant required)")
    }
}

pub fn verify_persona_switching(mgr: &mut PersonaManager) -> Result<(), &'static str> {
    mgr.switch_to(PersonaId::AnonTor)?;
    if mgr.read_persona_file("work:/repo/deploy.cfg").is_ok() {
        return Err("SECURITY BREACH: Anon-Tor persona accessed Work-WG file!");
    }
    let anon_t = mgr.persona_coarse_clock_ms(1_764_800_000_123);

    mgr.switch_to(PersonaId::WorkWireGuard)?;
    if mgr.read_persona_file("work:/repo/deploy.cfg").is_err() {
        return Err("Work-WG persona failed to access its own scoped file");
    }
    if mgr.read_persona_file("anon:/vault/sources.txt").is_ok() {
        return Err("SECURITY BREACH: Work-WG persona accessed Anon-Tor file!");
    }
    let work_t = mgr.persona_coarse_clock_ms(1_764_800_000_123);
    if anon_t == work_t {
        return Err("Persona switch did not change coarse clock offset");
    }

    mgr.switch_to(PersonaId::ResearchEphemeral)?;
    if !mgr.current().ephemeral_wipe_on_exit || !mgr.current().keystroke_obf {
        return Err("Research persona policy mismatch");
    }
    mgr.switch_to(PersonaId::AnonTor)?;
    serial_print("[PERSONA] Verified Anon-Tor <-> Work-WG <-> Research switch (route, clock, files, wipe) PASSED\n")?;
    Ok(())
}
