// ============================================================================
// Hunt OS - Native x86_64 SYSCALL/SYSRET Engine & Ring 3 ELF64 Runner
// Specs:
// - Intel SDM Vol. 2B SYSCALL / SYSRET; Vol. 3B MSRs IA32_STAR/LSTAR/FMASK
// - Stage 2 4-Level Paging Isolation:
//     * 0x000000..0x7FFFFF (Kernel at 0x100000): Supervisor-Only (U=0)
//     * 0x800000..0x9FFFFF (PD1[4] Ring 3 Arena): User-Accessible (U=1)
// ============================================================================

use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_bytes, write_volatile};

use crate::capability::{rights, CNode, Capability, CapabilityType};
use crate::serial_print;

pub const USER_ARENA_BASE: u64 = 0x0080_0000;
pub const USER_ARENA_END: u64 = 0x00A0_0000;
pub const USER_STACK_TOP: u64 = 0x009F_0000;

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_FMASK: u32 = 0xC000_0084;

pub const SYS_CAP_IDENTIFY: u64 = 0x06;
pub const SYS_TIME: u64 = 0x51;
pub const SYS_WRITE: u64 = 0x5F;
pub const SYS_GETPID: u64 = 0x60;
pub const SYS_EXIT: u64 = 0x61;
pub const SYS_READ: u64 = 0x62;
pub const SYS_SENSOR_OPEN: u64 = 0x63;

pub const APP_STDOUT_CAP: usize = 2048;

extern "C" {
    fn syscall_entry_asm();
    fn hunt_enter_usermode_trampoline(entry_rip: u64, user_rsp: u64) -> i32;
}

struct UserContext {
    pid: u64,
    coarse_clock_ms: u64,
    cnode: CNode,
    stdout_buf: [u8; APP_STDOUT_CAP],
    stdout_len: usize,
    sensor_denied_count: u32,
    trace_tokens: [u8; 32],
    trace_len: usize,
}

static mut ACTIVE_USER: UserContext = UserContext {
    pid: 0,
    coarse_clock_ms: 1_764_800_000_000,
    cnode: CNode::new(),
    stdout_buf: [0u8; APP_STDOUT_CAP],
    stdout_len: 0,
    sensor_denied_count: 0,
    trace_tokens: [0u8; 32],
    trace_len: 0,
};

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: MSR index verified against Intel SDM Vol. 3B (EFER/STAR/LSTAR/FMASK). Logged as UNSAFE-0018.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: MSR index verified against Intel SDM Vol. 3B (EFER/STAR/LSTAR/FMASK). Logged as UNSAFE-0018.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nomem, nostack, preserves_flags));
    }
}

/// Configure IA32_EFER.SCE, STAR, LSTAR, and FMASK for Ring 3 <-> Ring 0 transitions.
pub fn init_syscalls() -> Result<(), &'static str> {
    // SAFETY: Single-threaded boot initialization of x86_64 SYSCALL/SYSRET MSRs. Logged as UNSAFE-0018.
    unsafe {
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | 0x01); // EFER.SCE = 1

        // STAR[47:32] = 0x0008 (SYSCALL CS=0x08, SS=0x10)
        // STAR[63:48] = 0x0010 (SYSRET 64-bit CS=(0x10+16)|3 = 0x23, SS=(0x10+8)|3 = 0x1B)
        let star: u64 = (0x0010u64 << 48) | (0x0008u64 << 32);
        wrmsr(IA32_STAR, star);
        wrmsr(IA32_LSTAR, syscall_entry_asm as *const () as u64);
        wrmsr(IA32_FMASK, 0x0200); // Mask IF upon kernel entry
    }
    Ok(())
}

/// Grant or revoke Ring 3 user bit strictly on PD1[4] (0x800000..0x9FFFFF), leaving kernel PD1[0] supervisor-only.
fn set_user_arena_mapping(allow_user: bool) {
    const PML4_0: *mut u64 = 0x2000 as *mut u64;
    const PDPT_0: *mut u64 = 0x3000 as *mut u64;
    const PD1_4: *mut u64 = 0x4020 as *mut u64;

    // SAFETY: Modifying Stage 2 identity-mapped paging tables at 0x2000/0x3000/0x4020 with TLB reload. Logged as UNSAFE-0018.
    unsafe {
        let pml4 = read_volatile(PML4_0);
        let pdpt = read_volatile(PDPT_0);
        let pd4 = read_volatile(PD1_4);
        if allow_user {
            write_volatile(PML4_0, pml4 | 0x04);
            write_volatile(PDPT_0, pdpt | 0x04);
            write_volatile(PD1_4, pd4 | 0x04);
        } else {
            write_volatile(PD1_4, pd4 & !0x04);
            write_volatile(PDPT_0, pdpt & !0x04);
            write_volatile(PML4_0, pml4 & !0x04);
        }
        asm!("mov rax, cr3; mov cr3, rax", out("rax") _, options(nostack));
    }
}

fn is_valid_user_slice(ptr: u64, len: u64) -> bool {
    if len == 0 || len > 4096 {
        return false;
    }
    match ptr.checked_add(len) {
        Some(end) => ptr >= USER_ARENA_BASE && end <= USER_ARENA_END,
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn rust_syscall_dispatcher(id: u64, arg0: u64, arg1: u64, arg2: u64) -> isize {
    // SAFETY: Serialized kernel execution inside synchronous syscall gate; user pointers bounds-checked. Logged as UNSAFE-0018.
    unsafe {
        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        let tok: u8 = match id {
            SYS_WRITE => 0,
            SYS_GETPID => 1,
            SYS_TIME => 2,
            SYS_CAP_IDENTIFY => 3,
            SYS_READ => 4,
            SYS_EXIT => 5,
            SYS_SENSOR_OPEN => 6,
            _ => 7,
        };
        if ctx.trace_len < ctx.trace_tokens.len() {
            ctx.trace_tokens[ctx.trace_len] = tok;
            ctx.trace_len += 1;
        }
        match id {
            SYS_WRITE => {
                if arg0 != 1 && arg0 != 2 {
                    return -9; // EBADF
                }
                if !is_valid_user_slice(arg1, arg2) {
                    return -14; // EFAULT: Kernel/OOB pointer rejected!
                }
                let slice = core::slice::from_raw_parts(arg1 as *const u8, arg2 as usize);
                if let Ok(s) = core::str::from_utf8(slice) {
                    let _ = serial_print(s);
                }
                let avail = APP_STDOUT_CAP.saturating_sub(ctx.stdout_len);
                let copy_len = slice.len().min(avail);
                if copy_len > 0 {
                    ctx.stdout_buf[ctx.stdout_len..ctx.stdout_len + copy_len]
                        .copy_from_slice(&slice[..copy_len]);
                    ctx.stdout_len += copy_len;
                }
                slice.len() as isize
            }
            SYS_GETPID => ctx.pid as isize,
            SYS_TIME => ctx.coarse_clock_ms as isize,
            SYS_CAP_IDENTIFY => {
                let slot = arg0 as usize;
                match ctx.cnode.get(slot) {
                    Ok(cap) => cap.rights as isize,
                    Err(_) => -1, // EINVAL / empty slot
                }
            }
            SYS_SENSOR_OPEN => {
                // Require explicit IOPort sensor capability in slot 3 (Camera=1, Mic=2)
                if let Ok(cap) = ctx.cnode.get(3) {
                    if cap.cap_type == CapabilityType::IOPort && (cap.rights & rights::READ) != 0 {
                        return 0;
                    }
                }
                ctx.sensor_denied_count = ctx.sensor_denied_count.saturating_add(1);
                -13 // EACCES: Sensor denied by capability manifest
            }
            SYS_READ => {
                if !is_valid_user_slice(arg1, arg2) {
                    return -14;
                }
                0
            }
            _ => -38, // ENOSYS
        }
    }
}

pub struct Ring3ExecutionReport {
    pub exit_code: i32,
    pub sensor_denied_count: u32,
    pub stdout_snapshot: [u8; 512],
    pub stdout_len: usize,
}

/// Load a validated ELF64 binary into Ring 3 arena (0x0080_0000..0x009F_FFFF), configure CNode,
/// execute in CPL=3 until `SYS_EXIT`, wipe arena, and return captured output/status.
pub fn execute_ring3_elf(
    elf_bytes: &[u8],
    pid: u64,
    coarse_clock_ms: u64,
    granted_caps: &[Capability],
) -> Result<Ring3ExecutionReport, &'static str> {
    if elf_bytes.len() < 64 || &elf_bytes[0..4] != b"\x7FELF" {
        return Err("Invalid Ring 3 ELF64 magic");
    }
    if elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        return Err("User ELF must be 64-bit little-endian");
    }

    let e_entry = u64::from_le_bytes(elf_bytes[24..32].try_into().map_err(|_| "ELF header error")?);
    let e_phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().map_err(|_| "ELF phoff error")?) as usize;
    let e_phentsize = u16::from_le_bytes(elf_bytes[54..56].try_into().map_err(|_| "ELF phentsize")?) as usize;
    let e_phnum = u16::from_le_bytes(elf_bytes[56..58].try_into().map_err(|_| "ELF phnum")?) as usize;

    if e_entry < USER_ARENA_BASE || e_entry >= USER_ARENA_END || e_phentsize < 56 {
        return Err("Ring 3 entry point outside isolated user arena");
    }

    init_syscalls()?;

    // Verify Stage 2 Supervisor isolation invariant: kernel PD1[0] MUST remain U=0
    // SAFETY: Reading Stage 2 page table directory at 0x4000. Logged as UNSAFE-0018.
    let kernel_pde = unsafe { read_volatile(0x4000 as *const u64) };
    if (kernel_pde & 0x04) != 0 {
        return Err("SECURITY BREACH: Kernel PDE accidentally has User bit set!");
    }

    // Clear user arena and load ELF PT_LOAD segments strictly within [0x0080_0000 .. 0x00A0_0000)
    // SAFETY: Zeroing and populating isolated 2 MiB user arena at physical 0x00800000. Logged as UNSAFE-0018.
    unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);

        for i in 0..e_phnum {
            let ph_delta = i.checked_mul(e_phentsize).ok_or("ELF phentsize multiply overflow")?;
            let ph_off = e_phoff.checked_add(ph_delta).ok_or("ELF phoff overflow")?;
            let ph_end = ph_off.checked_add(56).ok_or("ELF phdr end overflow")?;
            if ph_end > elf_bytes.len() {
                return Err("Truncated Ring 3 ELF program header");
            }
            let p_type = u32::from_le_bytes(elf_bytes[ph_off..ph_off + 4].try_into().map_err(|_| "p_type")?);
            if p_type != 1 {
                continue; // PT_LOAD only
            }
            let p_offset = u64::from_le_bytes(elf_bytes[ph_off + 8..ph_off + 16].try_into().map_err(|_| "p_offset")?) as usize;
            let p_vaddr = u64::from_le_bytes(elf_bytes[ph_off + 16..ph_off + 24].try_into().map_err(|_| "p_vaddr")?);
            let p_filesz = u64::from_le_bytes(elf_bytes[ph_off + 32..ph_off + 40].try_into().map_err(|_| "p_filesz")?) as usize;
            let p_memsz = u64::from_le_bytes(elf_bytes[ph_off + 40..ph_off + 48].try_into().map_err(|_| "p_memsz")?) as usize;

            let seg_end = p_vaddr.checked_add(p_memsz as u64).ok_or("ELF segment overflow")?;
            if p_vaddr < USER_ARENA_BASE || seg_end > USER_STACK_TOP {
                return Err("SECURITY REJECT: Ring 3 ELF PT_LOAD escapes isolated user arena!");
            }
            if p_offset.saturating_add(p_filesz) > elf_bytes.len() || p_filesz > p_memsz {
                return Err("Invalid Ring 3 ELF segment bounds");
            }
            core::ptr::copy_nonoverlapping(
                elf_bytes[p_offset..p_offset + p_filesz].as_ptr(),
                p_vaddr as *mut u8,
                p_filesz,
            );
        }

        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        ctx.pid = pid;
        ctx.coarse_clock_ms = coarse_clock_ms;
        ctx.cnode = CNode::new();
        for (slot, cap) in granted_caps.iter().enumerate() {
            if slot < 16 {
                ctx.cnode.slots[slot] = *cap;
            }
        }
        ctx.stdout_len = 0;
        ctx.sensor_denied_count = 0;
        ctx.trace_len = 0;
    }

    set_user_arena_mapping(true);
    // SAFETY: Entering isolated Ring 3 ELF payload mapped inside PD1[4]. Logged as UNSAFE-0018.
    let exit_code = unsafe { hunt_enter_usermode_trampoline(e_entry, USER_STACK_TOP) };
    set_user_arena_mapping(false);

    // Cryptographic / volatile zeroize of Ring 3 arena after execution
    // SAFETY: Clearing ephemeral user arena memory post-exit. Logged as UNSAFE-0018.
    unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
    }

    // Export real collected Ring 3 syscall trace tokens for ML training/verification
    // SAFETY: Single-threaded read of finished Ring 3 trace buffer after exiting CPL=3. Logged as UNSAFE-0018.
    let (sensor_denied_count, copy_len, snap, trace_len, trace_arr) = unsafe {
        let ctx = &*addr_of_mut!(ACTIVE_USER);
        let copy_len = ctx.stdout_len.min(512);
        let mut s = [0u8; 512];
        s[..copy_len].copy_from_slice(&ctx.stdout_buf[..copy_len]);
        (ctx.sensor_denied_count, copy_len, s, ctx.trace_len, ctx.trace_tokens)
    };

    let _ = serial_print("[TRACE-COLLECT] seq=");
    for i in 0..trace_len {
        if i > 0 {
            let _ = serial_print(",");
        }
        let d = [b'0' + (trace_arr[i] % 10)];
        if let Ok(s) = core::str::from_utf8(&d) {
            let _ = serial_print(s);
        }
    }
    let _ = serial_print(",5\n"); // Append SYS_EXIT (5) which returned directly via trampoline

    Ok(Ring3ExecutionReport {
        exit_code,
        sensor_denied_count,
        stdout_snapshot: snap,
        stdout_len: copy_len,
    })
}
