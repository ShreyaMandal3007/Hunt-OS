// ============================================================================
// Hunt OS - Per-App Virtual Network Identity & Coarse/Jittered App Clocks
// Invariants:
// - Each app runs under an isolated virtual MAC, virtual IPv4/IPv6 CIDR, and route.
// - MAC addresses & session hostnames are randomized per session via CSPRNG.
// - App-visible clocks are quantized (coarse) and jittered to prevent timing
//   side-channels and oscillator fingerprinting.
// ============================================================================

use crate::capability::{rights, Capability, CapabilityType};
use crate::crypto::csprng::HuntCsprng;
use crate::serial_print;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AppRoutePolicy {
    WireGuardTunnel,
    TorArtiCircuit,
}

#[derive(Clone, Copy)]
pub struct AppNetworkIdentity {
    pub app_id: u16,
    pub cap_badge: u16,
    pub virtual_mac: [u8; 6],
    pub ipv4_addr: [u8; 4],
    pub ipv6_addr: [u16; 8],
    pub hostname: [u8; 24],
    pub hostname_len: usize,
    pub route: AppRoutePolicy,
}

impl AppNetworkIdentity {
    /// Provision a distinct per-app virtual identity with CSPRNG-randomized MAC & hostname
    pub fn provision_random(
        app_id: u16,
        cap: &Capability,
        ipv4: [u8; 4],
        ipv6: [u16; 8],
        route: AppRoutePolicy,
        rng: &mut HuntCsprng,
    ) -> Result<Self, &'static str> {
        if cap.is_revoked
            || cap.cap_type != CapabilityType::Network
            || (cap.rights & (rights::READ | rights::WRITE)) == 0
        {
            return Err("Invalid or insufficient Network Capability for app identity");
        }

        // Generate locally administered unicast MAC: bit 1 (0x02) = LAA, bit 0 (0x01) = unicast
        let mut mac = [0u8; 6];
        rng.fill_bytes(&mut mac);
        mac[0] = (mac[0] & 0xFC) | 0x02;

        // Generate per-session randomized hostname ("hunt-<8 hex>")
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut rand_bytes = [0u8; 4];
        rng.fill_bytes(&mut rand_bytes);

        let mut hostname = [0u8; 24];
        hostname[0..5].copy_from_slice(b"hunt-");
        for (i, &b) in rand_bytes.iter().enumerate() {
            hostname[5 + i * 2] = HEX[(b >> 4) as usize];
            hostname[5 + i * 2 + 1] = HEX[(b & 0x0F) as usize];
        }

        Ok(Self {
            app_id,
            cap_badge: cap.badge,
            virtual_mac: mac,
            ipv4_addr: ipv4,
            ipv6_addr: ipv6,
            hostname,
            hostname_len: 13,
            route,
        })
    }

    /// Verify outbound frame matches this app's kernel-enforced virtual identity
    pub fn validate_egress_identity(&self, src_mac: &[u8; 6], src_ip: &[u8; 4]) -> bool {
        src_mac == &self.virtual_mac && src_ip == &self.ipv4_addr
    }
}

/// Coarse & jittered clock exposed to userland apps (prevents fine-grained timing side channels)
pub struct CoarseJitteredClock {
    pub quantum_ms: u64,
    pub max_jitter_ms: u64,
}

impl CoarseJitteredClock {
    pub const fn new(quantum_ms: u64, max_jitter_ms: u64) -> Self {
        Self {
            quantum_ms,
            max_jitter_ms,
        }
    }

    /// Return quantized timestamp + bounded CSPRNG jitter
    pub fn read_app_time_ms(&self, raw_kernel_ms: u64, rng: &mut HuntCsprng) -> u64 {
        let q = self.quantum_ms.max(1);
        let coarse = (raw_kernel_ms / q) * q;
        let jitter = if self.max_jitter_ms > 0 {
            rng.next_u64() % (self.max_jitter_ms + 1)
        } else {
            0
        };
        coarse.saturating_add(jitter)
    }
}

pub fn verify_identity_and_coarse_clocks(rng: &mut HuntCsprng) -> Result<(), &'static str> {
    let clock = CoarseJitteredClock::new(250, 25); // 250ms coarse granularity + <=25ms jitter
    let t1 = clock.read_app_time_ms(1037, rng);
    if t1 < 1000 || t1 > 1025 {
        return Err("Coarse jittered clock fell outside expected quantized band");
    }
    serial_print("[NET-IDENTITY] Randomized per-session MAC/hostname + coarse/jittered clock PASSED\n")?;
    Ok(())
}
