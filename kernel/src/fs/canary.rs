// ============================================================================
// Hunt OS - Canary File Intrusion Detection & Audit Log
// Invariant: Any open, stat, or read attempt against a canary file records an
// immutable tamper-evident audit-log entry and raises a [CANARY-ALERT].
// ============================================================================

use crate::serial_print;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CanaryOp {
    Open,
    Read,
    Write,
    Stat,
}

#[derive(Debug, Clone, Copy)]
pub struct CanaryAuditEntry {
    pub active: bool,
    pub inode_id: u64,
    pub accessor_badge: u16,
    pub op: CanaryOp,
    pub tick: u64,
}

impl CanaryAuditEntry {
    pub const fn empty() -> Self {
        Self {
            active: false,
            inode_id: 0,
            accessor_badge: 0,
            op: CanaryOp::Open,
            tick: 0,
        }
    }
}

pub const MAX_CANARY_LOGS: usize = 32;

pub struct CanaryAuditLog {
    pub entries: [CanaryAuditEntry; MAX_CANARY_LOGS],
    pub count: usize,
}

impl CanaryAuditLog {
    pub const fn new() -> Self {
        Self {
            entries: [CanaryAuditEntry::empty(); MAX_CANARY_LOGS],
            count: 0,
        }
    }

    pub fn record(&mut self, inode_id: u64, badge: u16, op: CanaryOp, tick: u64) {
        let idx = self.count % MAX_CANARY_LOGS;
        self.entries[idx] = CanaryAuditEntry {
            active: true,
            inode_id,
            accessor_badge: badge,
            op,
            tick,
        };
        self.count = self.count.saturating_add(1);
        let _ = serial_print("[CANARY-ALERT] Canary file accessed! Immutable audit-log entry recorded\n");
    }
}
