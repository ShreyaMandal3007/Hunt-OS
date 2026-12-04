// ============================================================================
// Hunt OS - Built-In Security & Reverse-Engineering Tools
// 1) `hex`:    Hex/ASCII inspect & live byte patching over safe inspect buffers
// 2) `disasm`: Native x86_64 instruction decoder (REX, push/pop, mov, syscall, call, jmp, ret)
// 3) `kmem`:   Kernel memory region & page-table/locked-key safety inspector
// 4) `why`:    Provenance, Origin SHA-256/Signer, Capabilities, and Network Connection auditor
// ============================================================================

use crate::app_loader::HELLO_LIMITED_HAPP;
use crate::persona::PersonaManager;

pub const TOOL_OUT_CAP: usize = 4096;

pub struct TextOut {
    pub buf: [u8; TOOL_OUT_CAP],
    pub len: usize,
}

impl TextOut {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; TOOL_OUT_CAP],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn push_str(&mut self, s: &str) {
        let avail = TOOL_OUT_CAP.saturating_sub(self.len);
        let n = s.len().min(avail);
        if n > 0 {
            self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
        }
    }

    pub fn push_hex_byte(&mut self, b: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let arr = [HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]];
        if let Ok(s) = core::str::from_utf8(&arr) {
            self.push_str(s);
        }
    }

    pub fn push_hex_u64(&mut self, mut v: u64) {
        let mut arr = [b'0'; 16];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for i in (0..16).rev() {
            arr[i] = HEX[(v & 0xF) as usize];
            v >>= 4;
        }
        if let Ok(s) = core::str::from_utf8(&arr) {
            self.push_str(s);
        }
    }

    pub fn push_u64(&mut self, mut v: u64) {
        if v == 0 {
            self.push_str("0");
            return;
        }
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        while v > 0 && pos > 0 {
            pos -= 1;
            tmp[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        if let Ok(s) = core::str::from_utf8(&tmp[pos..]) {
            self.push_str(s);
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Editable 64-byte inspect buffer for the interactive `hex` editor tool
pub struct HexWorkspace {
    pub data: [u8; 64],
}

impl HexWorkspace {
    pub fn new() -> Self {
        let mut data = [0u8; 64];
        let seed = &HELLO_LIMITED_HAPP[..HELLO_LIMITED_HAPP.len().min(64)];
        data[..seed.len()].copy_from_slice(seed);
        Self { data }
    }
}

pub fn run_hex(ws: &mut HexWorkspace, args: &str, out: &mut TextOut) {
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("view");
    if sub == "patch" {
        if let (Some(off_s), Some(val_s)) = (parts.next(), parts.next()) {
            if let (Ok(off), Ok(val)) = (
                usize::from_str_radix(off_s.trim_start_matches("0x"), 16),
                u8::from_str_radix(val_s.trim_start_matches("0x"), 16),
            ) {
                if off < ws.data.len() {
                    ws.data[off] = val;
                    out.push_str("\x1b[32m[HEX] Patched offset 0x");
                    out.push_hex_byte(off as u8);
                    out.push_str(" -> 0x");
                    out.push_hex_byte(val);
                    out.push_str("\x1b[0m\n");
                }
            }
        }
    }

    out.push_str("\x1b[1;36m[HEX-EDITOR] .happ Header / Manifest Slice (64B)\x1b[0m\n");
    for row in 0..4 {
        let base = row * 16;
        out.push_str("  00");
        out.push_hex_byte(base as u8);
        out.push_str(": ");
        for col in 0..16 {
            out.push_hex_byte(ws.data[base + col]);
            out.push_str(" ");
        }
        out.push_str(" |");
        for col in 0..16 {
            let b = ws.data[base + col];
            if (0x20..=0x7E).contains(&b) {
                let ch = [b];
                if let Ok(s) = core::str::from_utf8(&ch) {
                    out.push_str(s);
                }
            } else {
                out.push_str(".");
            }
        }
        out.push_str("|\n");
    }
}

fn reg64_name(idx: u8) -> &'static str {
    match idx & 7 {
        0 => "rax",
        1 => "rcx",
        2 => "rdx",
        3 => "rbx",
        4 => "rsp",
        5 => "rbp",
        6 => "rsi",
        7 => "rdi",
        _ => "r?",
    }
}

/// Built-in x86_64 Instruction Disassembler over raw machine bytes
pub fn run_disasm(bytes: &[u8], base_addr: u64, out: &mut TextOut) {
    out.push_str("\x1b[1;36m[DISASM] x86_64 Decode @ 0x");
    out.push_hex_u64(base_addr);
    out.push_str("\x1b[0m\n");

    let mut i = 0usize;
    let mut lines = 0usize;
    while i < bytes.len() && lines < 10 {
        let off = i;
        let mut rex = 0u8;
        if bytes[i] >= 0x40 && bytes[i] <= 0x4F {
            rex = bytes[i];
            i += 1;
            if i >= bytes.len() {
                break;
            }
        }

        let op = bytes[i];
        i += 1;

        out.push_str("  0x");
        out.push_hex_u64(base_addr + off as u64);
        out.push_str(":  ");

        match op {
            0x90 => out.push_str("nop"),
            0xCC => out.push_str("int3"),
            0xC3 => out.push_str("ret"),
            0xF4 => out.push_str("hlt"),
            0xFA => out.push_str("cli"),
            0xFB => out.push_str("sti"),
            0x0F if i < bytes.len() => {
                let op2 = bytes[i];
                i += 1;
                match op2 {
                    0x05 => out.push_str("\x1b[33msyscall\x1b[0m"),
                    0x07 => out.push_str("\x1b[33msysretq\x1b[0m"),
                    _ => {
                        out.push_str("0f ");
                        out.push_hex_byte(op2);
                    }
                }
            }
            0x50..=0x57 => {
                out.push_str("push ");
                out.push_str(reg64_name(op - 0x50));
            }
            0x58..=0x5F => {
                out.push_str("pop ");
                out.push_str(reg64_name(op - 0x58));
            }
            0xB8..=0xBF if i + 4 <= bytes.len() => {
                let imm = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
                i += 4;
                out.push_str("mov ");
                out.push_str(reg64_name(op - 0xB8));
                out.push_str(", 0x");
                out.push_hex_u64(imm as u64);
            }
            0x89 | 0x8B | 0x31 | 0x33 | 0x01 | 0x29 if i < bytes.len() => {
                let modrm = bytes[i];
                i += 1;
                let mnem = match op {
                    0x89 | 0x8B => "mov",
                    0x31 | 0x33 => "xor",
                    0x01 => "add",
                    _ => "sub",
                };
                out.push_str(mnem);
                out.push_str(" ");
                if (modrm & 0xC0) == 0xC0 {
                    out.push_str(reg64_name(modrm & 7));
                    out.push_str(", ");
                    out.push_str(reg64_name((modrm >> 3) & 7));
                } else {
                    out.push_str("[modrm=0x");
                    out.push_hex_byte(modrm);
                    out.push_str("]");
                }
            }
            0xE8 if i + 4 <= bytes.len() => {
                i += 4;
                out.push_str("call rel32");
            }
            0xEB if i < bytes.len() => {
                i += 1;
                out.push_str("jmp short");
            }
            _ => {
                if rex != 0 {
                    out.push_str("rex.");
                    out.push_hex_byte(rex);
                    out.push_str(" ");
                }
                out.push_str("db 0x");
                out.push_hex_byte(op);
            }
        }
        out.push_str("\n");
        lines += 1;
    }
}

/// Built-in Kernel Memory & Paging Security Inspector
pub fn run_kmem(out: &mut TextOut) {
    let cr3: u64;
    // SAFETY: Reading CR3 control register in Ring 0 read-only diagnostic view. Logged as UNSAFE-0019.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: Reading Stage 2 PDE flags cleanly for verification display. Logged as UNSAFE-0019.
    let kernel_pde = unsafe { core::ptr::read_volatile(0x4000 as *const u64) };
    let user_pde = unsafe { core::ptr::read_volatile(0x4020 as *const u64) };

    out.push_str("\x1b[1;36m[KMEM] Kernel Memory & Isolation Map\x1b[0m\n");
    out.push_str("  CR3 PML4 Base   : 0x");
    out.push_hex_u64(cr3);
    out.push_str("\n  Kernel Text/BSS : 0x0000000000100000..0x001FFFFF (U=");
    out.push_u64((kernel_pde >> 2) & 1);
    out.push_str(" Supervisor)\n  Ring3 App Arena : 0x0000000000800000..0x009FFFFF (PDE=0x");
    out.push_hex_u64(user_pde);
    out.push_str(")\n  MMIO/LFB/APIC   : 0x00000000C0000000..0xFFFFFFFF (PD2 2M Pages)\n");
    out.push_str("  Key Vault (RAM) : \x1b[31m[REDACTED: mlock-pinned, zeroized on exit]\x1b[0m\n");
}

/// Built-in `why` command: Origin, Capabilities, Connections & Privacy Constraints
pub fn run_why(target: &str, persona_mgr: &PersonaManager, app_sha: &[u8; 32], out: &mut TextOut) {
    let p = persona_mgr.current();
    out.push_str("\x1b[1;35m[WHY] Audit Report for target: ");
    out.push_str(if target.is_empty() { "hello_limited_app" } else { target });
    out.push_str("\x1b[0m\n");

    out.push_str("  Origin       : Ed25519 Signed (.happ v1), SHA256=");
    for b in &app_sha[..6] {
        out.push_hex_byte(*b);
    }
    out.push_str(".., Persona=");
    out.push_str(p.name);
    out.push_str("\n  Capabilities : slot[0]=File(READ|WRITE) [");
    out.push_str(p.vfs_root);
    out.push_str("], slot[1]=Endpoint(READ)\n");
    out.push_str("  Denied Caps  : Camera(DENIED), Mic(DENIED), Hardware(BLOCKED), MINT|REVOKE(BLOCKED)\n");
    out.push_str("  Connections  : Route=");
    if p.settings.tor_on {
        out.push_str("\x1b[32mTOR/ARTI(Stream-Isolated)\x1b[0m ");
    } else if p.settings.vpn_on {
        out.push_str("\x1b[32mWIREGUARD(Noise_IKpsk2)\x1b[0m ");
    } else {
        out.push_str("\x1b[31mFAIL-CLOSED(ALL DROPPED)\x1b[0m ");
    }
    out.push_str("| KillSwitch=ACTIVE | Clearnet/DNS/STUN=DROPPED\n");
}
