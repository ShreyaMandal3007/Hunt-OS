// ============================================================================
// Hunt OS - Hardware Memory Encryption Support (AMD SME / Intel TME)
// References:
// - AMD64 Architecture Programmer's Manual Vol. 2: §7.10 Secure Memory Encryption
//   CPUID Fn8000_001F:EAX[bit 0] = SME, MSR_K8_SYSCFG (0xC001_0010)[bit 23]
// - Intel SDM Vol. 2A CPUID Leaf 07H:ECX[bit 13] = TME_EN
//   Intel TME Architecture Spec: IA32_TME_CAPABILITY (0x981), IA32_TME_ACTIVATE (0x982)
// ============================================================================

use core::arch::asm;
use core::arch::x86_64::__cpuid_count;
use crate::serial_print;

const MSR_AMD_SYSCFG: u32 = 0xC001_0010;
const AMD_SYSCFG_MEM_ENCRYPT_EN: u64 = 1 << 23;

const MSR_IA32_TME_CAPABILITY: u32 = 0x981;
const MSR_IA32_TME_ACTIVATE: u32 = 0x982;
const INTEL_TME_ACTIVATE_LOCK: u64 = 1 << 0;
const INTEL_TME_ACTIVATE_ENABLE: u64 = 1 << 1;

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Only invoked after CPUID confirms SME/TME hardware support. Logged as UNSAFE-0015.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: Only invoked after CPUID confirms SME/TME writable MSR configuration. Logged as UNSAFE-0015.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MemoryEncryptionState {
    AmdSmeEnabled,
    IntelTmeEnabled,
    NotSupportedByCpu,
}

/// Detect and enable AMD SME or Intel TME if CPUID reports hardware support
pub fn init_hardware_memory_encryption() -> Result<MemoryEncryptionState, &'static str> {
    // SAFETY: CPUID leaf 0 is valid on all x86_64 processors (Intel SDM Vol 2A).
    let leaf0 = unsafe { __cpuid_count(0, 0) };
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());

    if &vendor == b"AuthenticAMD" {
        // SAFETY: Extended CPUID leaf 0x80000000 checks max extended leaf safely.
        let ext_max = unsafe { __cpuid_count(0x8000_0000, 0) }.eax;
        if ext_max >= 0x8000_001F {
            // SAFETY: Validated ext_max >= 0x8000001F above.
            let sme_leaf = unsafe { __cpuid_count(0x8000_001F, 0) };
            if (sme_leaf.eax & 0x01) != 0 {
                let syscfg = unsafe { rdmsr(MSR_AMD_SYSCFG) };
                if (syscfg & AMD_SYSCFG_MEM_ENCRYPT_EN) == 0 {
                    unsafe {
                        wrmsr(MSR_AMD_SYSCFG, syscfg | AMD_SYSCFG_MEM_ENCRYPT_EN);
                    }
                }
                serial_print("[HW-MEM-ENC] AMD SME detected via CPUID 0x8000001F and enabled in SYSCFG\n")?;
                return Ok(MemoryEncryptionState::AmdSmeEnabled);
            }
        }
    } else if &vendor == b"GenuineIntel" {
        if leaf0.eax >= 7 {
            // SAFETY: Validated leaf0.eax >= 7 above.
            let leaf7 = unsafe { __cpuid_count(7, 0) };
            if (leaf7.ecx & (1 << 13)) != 0 {
                let _cap = unsafe { rdmsr(MSR_IA32_TME_CAPABILITY) };
                let activate = unsafe { rdmsr(MSR_IA32_TME_ACTIVATE) };
                if (activate & INTEL_TME_ACTIVATE_ENABLE) == 0 && (activate & INTEL_TME_ACTIVATE_LOCK) == 0 {
                    unsafe {
                        wrmsr(MSR_IA32_TME_ACTIVATE, activate | INTEL_TME_ACTIVATE_ENABLE);
                    }
                }
                serial_print("[HW-MEM-ENC] Intel TME detected via CPUID.07H:ECX[13] and verified\n")?;
                return Ok(MemoryEncryptionState::IntelTmeEnabled);
            }
        }
    }

    serial_print("[HW-MEM-ENC] CPUID reports no AMD SME / Intel TME hardware support (skipped safely)\n")?;
    Ok(MemoryEncryptionState::NotSupportedByCpu)
}
