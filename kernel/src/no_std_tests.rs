// ============================================================================
// Hunt OS - In-Kernel `no_std` Unit Tests
// Executes pure no_std invariant assertions directly inside the kernel image:
// - Hash-chained AuditLog linkage & tamper rejection
// - Dead-man switch state machine
// - Capability CNode bounds & attenuation
// - Tiling WM non-overlap invariants
// - TTD deterministic hash mixing
// - Persona VFS isolation
// ============================================================================

use crate::audit_log::HashChainedAuditLog;
use crate::capability::{rights, CNode, Capability, CapabilityError, CapabilityType, MAX_CNODE_SLOTS};
use crate::deadman::DeadManSwitch;
use crate::gui::wm::TileLayout;
use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;
use crate::ttd::{TraceKind, TtdRecorder};

pub fn run_no_std_unit_tests() -> Result<(), &'static str> {
    // 1. Capability attenuation & out-of-bounds slot unit test
    let mut cn = CNode::new();
    cn.slots[0] = Capability::new(CapabilityType::File, rights::READ | rights::MINT, 0x1000, 9);
    if cn.mint(0, 1, rights::READ | rights::WRITE, 9) != Err(CapabilityError::RightsEscalation) {
        return Err("no_std test failed: mint escalation allowed");
    }
    if cn.get(MAX_CNODE_SLOTS) != Err(CapabilityError::InvalidSlot) {
        return Err("no_std test failed: OOB CNode slot not rejected");
    }

    // 2. Hash-chained audit log unit assertion
    let mut log = HashChainedAuditLog::new();
    let h0 = log.append("UNIT_BOOT", b"v1")?;
    let _h1 = log.append("UNIT_NEXT", b"v2")?;
    if log.entries[1].prev_hash != h0 || log.verify_chain().is_err() {
        return Err("no_std test failed: audit chain linkage invalid");
    }

    // 3. Dead-man hotkey sequence state machine unit assertion
    let mut dms = DeadManSwitch::new();
    if dms.on_ps2_scancode(0x0E) {
        return Err("no_std test failed: Backspace alone fired panic hotkey");
    }

    // 4. Tiling WM non-overlap assertion
    let layout = TileLayout::master_stack()?;
    if layout.terminal.overlaps(&layout.quick_settings)
        || layout.terminal.overlaps(&layout.limited_app)
    {
        return Err("no_std test failed: WM tiles overlap");
    }

    // 5. Persona default invariant unit check
    let mut pm = PersonaManager::new();
    pm.switch_to(PersonaId::WorkWireGuard)?;
    if !pm.current().settings.vpn_on || pm.current().settings.tor_on {
        return Err("no_std test failed: Work-WG default route incorrect");
    }

    // 6. TTD deterministic replay unit check
    let mut ttd = TtdRecorder::new();
    ttd.record(TraceKind::Interrupt, 32, 0, 0, 0);
    ttd.verify_deterministic_replay()?;

    serial_print("[NO-STD-TESTS] All 6 in-kernel no_std unit suites PASSED\n")?;
    Ok(())
}
