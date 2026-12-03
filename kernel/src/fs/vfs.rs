// ============================================================================
// Hunt OS - Capability-Scoped Virtual File System (VFS)
// Invariant: Zero Ambient Paths. Files can only be opened, read, written, or
// exported by presenting a non-revoked `Capability` (`CapabilityType::File`)
// matching the target inode and holding required rights (`READ` / `WRITE`).
// ============================================================================

use crate::capability::{rights, Capability, CapabilityType};
use crate::interrupts::TIMER_TICKS;
use crate::serial_print;

use super::canary::{CanaryAuditLog, CanaryOp};
use super::scrub::{scrub_metadata_on_export, ExportedFilePackage, FileMetadata};

pub const MAX_VFS_FILES: usize = 16;

#[derive(Clone, Copy)]
pub struct VfsNode {
    pub used: bool,
    pub inode_id: u64,
    pub name: [u8; 32],
    pub name_len: usize,
    pub data: [u8; 256],
    pub data_len: usize,
    pub metadata: FileMetadata,
    pub is_canary: bool,
}

impl VfsNode {
    pub const fn empty() -> Self {
        Self {
            used: false,
            inode_id: 0,
            name: [0u8; 32],
            name_len: 0,
            data: [0u8; 256],
            data_len: 0,
            metadata: FileMetadata {
                inode_id: 0,
                owner_domain_id: 0,
                created_ts: 0,
                modified_ts: 0,
                accessed_ts: 0,
                mode: 0o600,
            },
            is_canary: false,
        }
    }
}

/// Capability-scoped file handle (does NOT grant ambient access on its own;
/// still requires capability validation on every I/O operation).
#[derive(Debug, Clone, Copy)]
pub struct CapabilityFileHandle {
    pub node_idx: usize,
    pub inode_id: u64,
    pub scoped_rights: u8,
}

pub struct Vfs {
    pub nodes: [VfsNode; MAX_VFS_FILES],
    pub canary_log: CanaryAuditLog,
}

impl Vfs {
    pub const fn new() -> Self {
        Self {
            nodes: [VfsNode::empty(); MAX_VFS_FILES],
            canary_log: CanaryAuditLog::new(),
        }
    }

    pub fn create_file(
        &mut self,
        inode_id: u64,
        name: &[u8],
        content: &[u8],
        owner_domain: u16,
        is_canary: bool,
    ) -> Result<usize, &'static str> {
        if name.len() > 32 || content.len() > 256 {
            return Err("VFS name or file data exceeds slot bounds");
        }
        let idx = self
            .nodes
            .iter()
            .position(|n| !n.used)
            .ok_or("VFS node table full")?;

        let mut node = VfsNode::empty();
        node.used = true;
        node.inode_id = inode_id;
        node.name[..name.len()].copy_from_slice(name);
        node.name_len = name.len();
        node.data[..content.len()].copy_from_slice(content);
        node.data_len = content.len();
        node.metadata = FileMetadata {
            inode_id,
            owner_domain_id: owner_domain,
            created_ts: 1764720000,
            modified_ts: 1764720000,
            accessed_ts: 1764720000,
            mode: 0o600,
        };
        node.is_canary = is_canary;
        self.nodes[idx] = node;
        Ok(idx)
    }

    /// Open a file ONLY if the caller holds a valid, non-revoked File capability
    pub fn open_scoped(
        &mut self,
        cap: &Capability,
        inode_id: u64,
        requested_rights: u8,
    ) -> Result<CapabilityFileHandle, &'static str> {
        if cap.is_revoked || cap.cap_type != CapabilityType::File {
            return Err("Invalid or revoked File capability");
        }
        if cap.object_ptr != inode_id {
            return Err("Capability inode scope mismatch");
        }
        if (requested_rights & !cap.rights) != 0 {
            return Err("Requested file rights exceed capability authority");
        }

        let idx = self
            .nodes
            .iter()
            .position(|n| n.used && n.inode_id == inode_id)
            .ok_or("File inode not found in VFS")?;

        if self.nodes[idx].is_canary {
            let tick = TIMER_TICKS.load(core::sync::atomic::Ordering::SeqCst);
            self.canary_log
                .record(inode_id, cap.badge, CanaryOp::Open, tick);
        }

        Ok(CapabilityFileHandle {
            node_idx: idx,
            inode_id,
            scoped_rights: requested_rights,
        })
    }

    pub fn read(
        &mut self,
        cap: &Capability,
        handle: &CapabilityFileHandle,
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        if cap.is_revoked
            || cap.cap_type != CapabilityType::File
            || cap.object_ptr != handle.inode_id
            || (cap.rights & rights::READ) == 0
            || (handle.scoped_rights & rights::READ) == 0
        {
            return Err("File read denied: missing or revoked READ capability");
        }

        let node = &self.nodes[handle.node_idx];
        if !node.used || node.inode_id != handle.inode_id {
            return Err("Stale file handle");
        }

        if node.is_canary {
            let tick = TIMER_TICKS.load(core::sync::atomic::Ordering::SeqCst);
            self.canary_log
                .record(handle.inode_id, cap.badge, CanaryOp::Read, tick);
        }

        let len = node.data_len.min(out.len());
        out[..len].copy_from_slice(&node.data[..len]);
        Ok(len)
    }

    pub fn export_scrubbed(
        &mut self,
        cap: &Capability,
        handle: &CapabilityFileHandle,
    ) -> Result<ExportedFilePackage, &'static str> {
        if cap.is_revoked
            || cap.cap_type != CapabilityType::File
            || cap.object_ptr != handle.inode_id
            || (cap.rights & rights::READ) == 0
        {
            return Err("Export denied: missing READ capability");
        }
        let node = &self.nodes[handle.node_idx];
        if node.is_canary {
            let tick = TIMER_TICKS.load(core::sync::atomic::Ordering::SeqCst);
            self.canary_log
                .record(handle.inode_id, cap.badge, CanaryOp::Read, tick);
        }
        scrub_metadata_on_export(&node.metadata, &node.data[..node.data_len])
    }
}

pub fn verify_vfs_and_canaries() -> Result<(), &'static str> {
    let mut vfs = Vfs::new();
    let _normal_idx = vfs.create_file(101, b"mission.txt", b"Author:Op1\nsecret_notes", 0x11, false)?;
    let _canary_idx = vfs.create_file(999, b"wallet.kdbx.canary", b"TRAP_KEY_BAIT", 0x11, true)?;

    let normal_cap = Capability::new(CapabilityType::File, rights::READ, 101, 0x0A);
    let wrong_scope_cap = Capability::new(CapabilityType::File, rights::READ, 102, 0x0B);

    // Scope isolation check: wrong inode capability must be rejected
    if vfs.open_scoped(&wrong_scope_cap, 101, rights::READ).is_ok() {
        return Err("VFS allowed opening inode 101 with inode 102 capability!");
    }

    // Read-only capability cannot open with WRITE right
    if vfs
        .open_scoped(&normal_cap, 101, rights::READ | rights::WRITE)
        .is_ok()
    {
        return Err("VFS allowed WRITE handle from READ-only capability!");
    }

    let handle = vfs.open_scoped(&normal_cap, 101, rights::READ)?;
    let mut buf = [0u8; 64];
    let n = vfs.read(&normal_cap, &handle, &mut buf)?;
    if &buf[..n] != b"Author:Op1\nsecret_notes" {
        return Err("VFS readback mismatch");
    }

    // Revoking capability blocks further reads on an existing handle!
    let mut revoked_cap = normal_cap;
    revoked_cap.zeroize();
    if vfs.read(&revoked_cap, &handle, &mut buf).is_ok() {
        return Err("VFS allowed read after capability revocation!");
    }

    // Canary access check
    let canary_cap = Capability::new(CapabilityType::File, rights::READ, 999, 0xDEAD);
    let c_handle = vfs.open_scoped(&canary_cap, 999, rights::READ)?;
    let _ = vfs.read(&canary_cap, &c_handle, &mut buf)?;
    if vfs.canary_log.count < 2 || vfs.canary_log.entries[0].accessor_badge != 0xDEAD {
        return Err("Canary file access was not recorded in audit log!");
    }

    serial_print("[FS-VFS] Capability-scoped VFS & Canary Audit Log verification PASSED\n")?;
    Ok(())
}
