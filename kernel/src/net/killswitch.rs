// ============================================================================
// Hunt OS - Kernel Network Kill Switch (Fail-Closed Egress Gate)
// Invariant: Zero clearnet packet leakage. If the assigned encrypted tunnel
// (WireGuard or Tor/Arti) is down, ALL outbound packets are dropped in kernel.
// ============================================================================

use crate::serial_print;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TunnelStatus {
    Down,
    Up,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EgressVerdict {
    AllowTunnel,
    DropKillSwitchEngaged,
    DropUnauthorizedApp,
}

pub struct KernelKillSwitch {
    pub wireguard_up: bool,
    pub tor_up: bool,
    pub strict_fail_closed: bool,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
}

impl KernelKillSwitch {
    pub const fn new() -> Self {
        Self {
            wireguard_up: false,
            tor_up: false,
            strict_fail_closed: true, // Always fail-closed by default
            packets_forwarded: 0,
            packets_dropped: 0,
        }
    }

    pub fn set_wireguard_state(&mut self, up: bool) {
        self.wireguard_up = up;
        if !up {
            let _ = serial_print("[KILLSWITCH] WireGuard tunnel DOWN -> All WireGuard egress BLOCKED (fail-closed)\n");
        }
    }

    pub fn set_tor_state(&mut self, up: bool) {
        self.tor_up = up;
        if !up {
            let _ = serial_print("[KILLSWITCH] Tor circuit DOWN -> All Tor egress BLOCKED (fail-closed)\n");
        }
    }

    /// Evaluate packet egress atomically in kernel prior to NIC/PHY enqueue
    pub fn check_egress(&mut self, uses_tor: bool, app_authorized: bool) -> EgressVerdict {
        if !app_authorized {
            self.packets_dropped += 1;
            return EgressVerdict::DropUnauthorizedApp;
        }

        let tunnel_active = if uses_tor {
            self.tor_up
        } else {
            self.wireguard_up
        };

        if self.strict_fail_closed && !tunnel_active {
            self.packets_dropped += 1;
            return EgressVerdict::DropKillSwitchEngaged;
        }

        self.packets_forwarded += 1;
        EgressVerdict::AllowTunnel
    }
}
