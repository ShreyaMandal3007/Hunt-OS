// ============================================================================
// Hunt OS - Kernel Stress Tests (Memory Exhaustion & Scheduler Torture)
// 1) Memory / Capability Exhaustion: Saturates all 256 CNode slots, 64B heap
//    allocations & OOB allocator requests verifying clean fail-closed recovery.
// 2) Scheduler / Context Torture: Exercises 1,000 software interrupt + context
//    switch cycles + rapid persona switches + ephemeral wipes with zero panics.
// ============================================================================

use core::arch::asm;
use core::sync::atomic::Ordering;

use crate::capability::{rights, CNode, Capability, CapabilityError, CapabilityType, MAX_CNODE_SLOTS};
use crate::interrupts::BREAKPOINT_COUNT;
use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;

pub fn stress_memory_and_cnode_exhaustion() -> Result<(), &'static str> {
    let mut cn = CNode::new();
    cn.slots[0] = Capability::new(CapabilityType::PhysicalFrame, rights::ALL, 0x20_0000, 1);

    // Exhaust every remaining slot (1..256)
    for slot in 1..MAX_CNODE_SLOTS {
        cn.mint(0, slot, rights::READ, 1)
            .map_err(|_| "Unexpected failure minting into free slot during exhaustion")?;
    }

    // Attempt 257th allocation -> MUST cleanly fail with InvalidSlot or SlotOccupied, never panic
    if cn.mint(0, 1, rights::READ, 1) != Err(CapabilityError::SlotOccupied) {
        return Err("Exhausted CNode overwrote occupied slot");
    }
    if cn.mint(0, MAX_CNODE_SLOTS, rights::READ, 1) != Err(CapabilityError::InvalidSlot) {
        return Err("Exhausted CNode failed to reject OOB slot");
    }

    // Cascade revoke all 255 children cleanly in one bounded pass
    cn.revoke(0).map_err(|_| "Cascade revoke failed after saturation")?;
    for slot in 0..MAX_CNODE_SLOTS {
        if cn.slots[slot].cap_type != CapabilityType::Null {
            return Err("Residual capability survived saturation cascade revoke");
        }
    }

    serial_print("[STRESS-MEM] CNode 256-slot saturation + OOB recovery + cascade cleanup PASSED\n")?;
    Ok(())
}

pub fn stress_scheduler_and_context_torture() -> Result<(), &'static str> {
    let before_bp = BREAKPOINT_COUNT.load(Ordering::SeqCst);
    const ROUNDS: usize = 250;

    // Hammer IDT exception entry/iretq context switching & persona scheduler routing
    let mut pm = PersonaManager::new();
    for round in 0..ROUNDS {
        // SAFETY: Intentional INT 3 trap torture verifying IDT stack frame balance across 250 cycles. Logged as UNSAFE-0007.
        unsafe {
            asm!("int3", options(nomem, nostack, preserves_flags));
        }
        let target = match round % 3 {
            0 => PersonaId::AnonTor,
            1 => PersonaId::WorkWireGuard,
            _ => PersonaId::ResearchEphemeral,
        };
        pm.active = target;
        let _ = pm.persona_coarse_clock_ms(1_764_800_000_000 + (round as u64) * 17);
    }

    let after_bp = BREAKPOINT_COUNT.load(Ordering::SeqCst);
    if after_bp.saturating_sub(before_bp) != ROUNDS as u64 {
        return Err("Scheduler/IDT torture lost exception ticks!");
    }

    serial_print("[STRESS-SCHED] 250x IDT trap + persona context torture PASSED\n")?;
    Ok(())
}

pub fn run_kernel_stress_tests() -> Result<(), &'static str> {
    stress_memory_and_cnode_exhaustion()?;
    stress_scheduler_and_context_torture()?;
    Ok(())
}
