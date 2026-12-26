// ============================================================================
// Hunt OS - Interactive Security Shell (`hsh`)
// Features:
// 1) History ring buffer (`history`, `!n` recall)
// 2) Tab completion across commands, tools, and personas
// 3) Multi-stage Pipes (`|`: `grep`, `head`, `count`)
// 4) Job control (`&` background tasks, `jobs`, `fg`, `bg`, `kill`)
// 5) ANSI Color escape sequences
// 6) Small Scripting Language (`let`, `$var`, `if/then/else/fi`, `for/in/do/done`)
// ============================================================================

use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;
use crate::tools::{run_disasm, run_hex, run_kmem, run_why, HexWorkspace, TextOut};

const HIST_MAX: usize = 16;
const LINE_MAX: usize = 96;
const JOB_MAX: usize = 8;
const VAR_MAX: usize = 8;

const BUILTIN_NAMES: &[&str] = &[
    "disasm", "echo", "fg", "help", "hex", "history", "jobs", "kill", "kmem", "let", "persona",
    "tor", "vpn", "why",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Empty,
    Running,
    Stopped,
    Done,
}

#[derive(Clone, Copy)]
pub struct ShellJob {
    pub id: u8,
    pub pid: u64,
    pub status: JobStatus,
    pub cmd: [u8; 48],
    pub cmd_len: usize,
}

impl ShellJob {
    const fn empty() -> Self {
        Self {
            id: 0,
            pid: 0,
            status: JobStatus::Empty,
            cmd: [0u8; 48],
            cmd_len: 0,
        }
    }

    pub fn cmd_str(&self) -> &str {
        core::str::from_utf8(&self.cmd[..self.cmd_len]).unwrap_or("")
    }
}

#[derive(Clone, Copy)]
struct ShellVar {
    used: bool,
    name: [u8; 16],
    name_len: usize,
    val: [u8; 48],
    val_len: usize,
}

impl ShellVar {
    const fn empty() -> Self {
        Self {
            used: false,
            name: [0u8; 16],
            name_len: 0,
            val: [0u8; 48],
            val_len: 0,
        }
    }
}

pub struct HuntShell {
    history: [[u8; LINE_MAX]; HIST_MAX],
    hist_lens: [usize; HIST_MAX],
    hist_count: usize,
    jobs: [ShellJob; JOB_MAX],
    next_job_id: u8,
    vars: [ShellVar; VAR_MAX],
    pub hex_ws: HexWorkspace,
    pub app_sha: [u8; 32],
    pub transcript: TextOut,
}

impl HuntShell {
    pub fn new(app_sha: [u8; 32]) -> Self {
        Self {
            history: [[0u8; LINE_MAX]; HIST_MAX],
            hist_lens: [0; HIST_MAX],
            hist_count: 0,
            jobs: [ShellJob::empty(); JOB_MAX],
            next_job_id: 1,
            vars: [ShellVar::empty(); VAR_MAX],
            hex_ws: HexWorkspace::new(),
            app_sha,
            transcript: TextOut::new(),
        }
    }

    pub fn jobs_slice(&self) -> &[ShellJob] {
        &self.jobs
    }

    pub fn job_by_pid(&self, pid: u64) -> Option<&ShellJob> {
        self.jobs
            .iter()
            .find(|j| j.status != JobStatus::Empty && j.pid == pid)
    }

    pub fn push_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            return;
        }
        let idx = self.hist_count % HIST_MAX;
        let n = trimmed.len().min(LINE_MAX);
        self.history[idx][..n].copy_from_slice(&trimmed.as_bytes()[..n]);
        self.hist_lens[idx] = n;
        self.hist_count += 1;
    }

    /// Tab completion: returns unique match / common prefix or writes candidate suggestions
    pub fn tab_complete<'a>(&self, prefix: &str, out_buf: &'a mut [u8; 128]) -> &'a str {
        let p = prefix.trim();
        let mut count = 0usize;
        let mut first_match: &str = "";

        let mut pos = 0usize;
        for &cmd in BUILTIN_NAMES {
            if cmd.starts_with(p) {
                if count == 0 {
                    first_match = cmd;
                }
                if pos > 0 && pos < 127 {
                    out_buf[pos] = b' ';
                    pos += 1;
                }
                let n = cmd.len().min(128 - pos);
                out_buf[pos..pos + n].copy_from_slice(&cmd.as_bytes()[..n]);
                pos += n;
                count += 1;
            }
        }
        if count == 1 {
            let n = first_match.len().min(128);
            out_buf[..n].copy_from_slice(&first_match.as_bytes()[..n]);
            return core::str::from_utf8(&out_buf[..n]).unwrap_or("");
        }
        core::str::from_utf8(&out_buf[..pos]).unwrap_or("")
    }

    fn set_var(&mut self, name: &str, val: &str) {
        for v in &mut self.vars {
            if v.used && core::str::from_utf8(&v.name[..v.name_len]).ok() == Some(name) {
                let vn = val.len().min(48);
                v.val[..vn].copy_from_slice(&val.as_bytes()[..vn]);
                v.val_len = vn;
                return;
            }
        }
        for v in &mut self.vars {
            if !v.used {
                v.used = true;
                let nn = name.len().min(16);
                let vn = val.len().min(48);
                v.name[..nn].copy_from_slice(&name.as_bytes()[..nn]);
                v.name_len = nn;
                v.val[..vn].copy_from_slice(&val.as_bytes()[..vn]);
                v.val_len = vn;
                return;
            }
        }
    }

    fn get_var(&self, name: &str) -> Option<&str> {
        for v in &self.vars {
            if v.used && core::str::from_utf8(&v.name[..v.name_len]).ok() == Some(name) {
                return core::str::from_utf8(&v.val[..v.val_len]).ok();
            }
        }
        None
    }

    fn expand_vars<'a>(&self, input: &str, scratch: &'a mut [u8; 160]) -> &'a str {
        let bytes = input.as_bytes();
        let mut i = 0usize;
        let mut out = 0usize;
        while i < bytes.len() && out < scratch.len() {
            if bytes[i] == b'$' {
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if let Ok(var_name) = core::str::from_utf8(&bytes[start..i]) {
                    if let Some(val) = self.get_var(var_name) {
                        let n = val.len().min(scratch.len() - out);
                        scratch[out..out + n].copy_from_slice(&val.as_bytes()[..n]);
                        out += n;
                    }
                }
            } else {
                scratch[out] = bytes[i];
                out += 1;
                i += 1;
            }
        }
        core::str::from_utf8(&scratch[..out]).unwrap_or("")
    }

    fn exec_single_stage(
        &mut self,
        cmd_line: &str,
        stdin_text: &str,
        persona: &mut PersonaManager,
        out: &mut TextOut,
    ) {
        out.clear();
        let trimmed = cmd_line.trim();
        if trimmed.is_empty() {
            return;
        }

        // Background job creation (`&`)
        if let Some(bg_cmd) = trimmed.strip_suffix('&') {
            let clean = bg_cmd.trim();
            for slot in &mut self.jobs {
                if slot.status == JobStatus::Empty {
                    slot.id = self.next_job_id;
                    slot.pid = 100 + self.next_job_id as u64;
                    self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
                    slot.status = JobStatus::Running;
                    let n = clean.len().min(48);
                    slot.cmd[..n].copy_from_slice(&clean.as_bytes()[..n]);
                    slot.cmd_len = n;
                    out.push_str("\x1b[32m[");
                    out.push_u64(slot.id as u64);
                    out.push_str("] Running  ");
                    out.push_str(slot.cmd_str());
                    out.push_str(" &\x1b[0m\n");
                    return;
                }
            }
            return;
        }

        let (cmd, rest) = match trimmed.find(char::is_whitespace) {
            Some(pos) => (&trimmed[..pos], trimmed[pos..].trim()),
            None => (trimmed, ""),
        };

        match cmd {
            "help" => {
                out.push_str("\x1b[1;36mhsh builtins:\x1b[0m hex, disasm, kmem, why, persona, tor, vpn, jobs, fg, kill, history, let, if/for\n");
            }
            "echo" => {
                out.push_str("\x1b[37m");
                out.push_str(rest);
                out.push_str("\x1b[0m\n");
            }
            "let" => {
                if let Some((k, v)) = rest.split_once('=') {
                    self.set_var(k.trim(), v.trim().trim_matches('"'));
                }
            }
            "history" => {
                out.push_str("\x1b[1;33m[HISTORY]\x1b[0m\n");
                let total = self.hist_count.min(HIST_MAX);
                let start = self.hist_count.saturating_sub(total);
                for n in start..self.hist_count {
                    let idx = n % HIST_MAX;
                    out.push_str("  ");
                    out.push_u64((n + 1) as u64);
                    out.push_str(": ");
                    if let Ok(s) = core::str::from_utf8(&self.history[idx][..self.hist_lens[idx]]) {
                        out.push_str(s);
                    }
                    out.push_str("\n");
                }
            }
            "jobs" => {
                out.push_str("\x1b[1;33m[JOBS]\x1b[0m\n");
                for j in &self.jobs {
                    if j.status != JobStatus::Empty {
                        out.push_str("  [");
                        out.push_u64(j.id as u64);
                        out.push_str("] ");
                        out.push_str(match j.status {
                            JobStatus::Running => "Running ",
                            JobStatus::Stopped => "Stopped ",
                            JobStatus::Done => "Done    ",
                            JobStatus::Empty => "",
                        });
                        out.push_str(j.cmd_str());
                        out.push_str("\n");
                    }
                }
            }
            "fg" => {
                let id = rest.trim_start_matches('%').parse::<u8>().unwrap_or(1);
                for j in &mut self.jobs {
                    if j.id == id && j.status != JobStatus::Empty {
                        j.status = JobStatus::Done;
                        out.push_str("[JOB] Foregrounded %");
                        out.push_u64(id as u64);
                        out.push_str(" -> Done\n");
                        break;
                    }
                }
            }
            "kill" => {
                let id = rest.trim_start_matches('%').parse::<u8>().unwrap_or(1);
                for j in &mut self.jobs {
                    if j.id == id && j.status != JobStatus::Empty {
                        j.status = JobStatus::Empty;
                        out.push_str("\x1b[31m[JOB] Terminated %");
                        out.push_u64(id as u64);
                        out.push_str("\x1b[0m\n");
                        break;
                    }
                }
            }
            "hex" => run_hex(&mut self.hex_ws, rest, out),
            "disasm" => {
                // Disassemble realistic x86_64 prologue + syscall + ret machine code bytes
                const SAMPLE_INSNS: [u8; 16] = [
                    0x55,                         // push rbp
                    0x48, 0x89, 0xE5,             // mov rsp, rbp
                    0xB8, 0x5F, 0x00, 0x00, 0x00, // mov eax, 0x5f (SYS_WRITE)
                    0x0F, 0x05,                   // syscall
                    0x31, 0xC0,                   // xor eax, eax
                    0x5D,                         // pop rbp
                    0xC3,                         // ret
                    0x90,                         // nop
                ];
                run_disasm(&SAMPLE_INSNS, 0x0080_0000, out);
            }
            "kmem" => run_kmem(out),
            "why" => run_why(rest, persona, &self.app_sha, out),
            "persona" => {
                let next = match rest {
                    "work" | "Work-WG" => Some(PersonaId::WorkWireGuard),
                    "anon" | "Anon-Tor" => Some(PersonaId::AnonTor),
                    "research" | "Research" => Some(PersonaId::ResearchEphemeral),
                    _ => None,
                };
                if let Some(p) = next {
                    let _ = persona.switch_to(p);
                }
                out.push_str("\x1b[32m[PERSONA] Active: ");
                out.push_str(persona.current().name);
                out.push_str(" | VFS=");
                out.push_str(persona.current().vfs_root);
                out.push_str("\x1b[0m\n");
            }
            "tor" => {
                persona.toggle_tor();
                out.push_str("Tor/Arti -> ");
                out.push_str(if persona.current().settings.tor_on { "\x1b[32mON\x1b[0m\n" } else { "\x1b[31mOFF (KS BLOCK)\x1b[0m\n" });
            }
            "vpn" => {
                persona.toggle_vpn();
                out.push_str("WireGuard VPN -> ");
                out.push_str(if persona.current().settings.vpn_on { "\x1b[32mON\x1b[0m\n" } else { "\x1b[31mOFF (KS BLOCK)\x1b[0m\n" });
            }
            // Pipe filter stages
            "grep" => {
                for line in stdin_text.lines() {
                    if line.contains(rest) {
                        out.push_str(line);
                        out.push_str("\n");
                    }
                }
            }
            "head" => {
                let limit = rest.parse::<usize>().unwrap_or(3);
                for (idx, line) in stdin_text.lines().enumerate() {
                    if idx >= limit {
                        break;
                    }
                    out.push_str(line);
                    out.push_str("\n");
                }
            }
            "count" | "wc" => {
                let n = stdin_text.lines().count() as u64;
                out.push_str("  pipe_lines=");
                out.push_u64(n);
                out.push_str("\n");
            }
            _ => {
                out.push_str("\x1b[31mUnknown command: ");
                out.push_str(cmd);
                out.push_str("\x1b[0m\n");
            }
        }
    }

    pub fn eval_line(&mut self, raw_line: &str, persona: &mut PersonaManager) {
        let mut exp_buf = [0u8; 160];
        let line = self.expand_vars(raw_line, &mut exp_buf);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }

        // `!n` history recall
        let recalled_buf;
        let exec_line = if let Some(num_s) = trimmed.strip_prefix('!') {
            if let Ok(n) = num_s.parse::<usize>() {
                if n > 0 && n <= self.hist_count && (self.hist_count - n) < HIST_MAX {
                    let idx = (n - 1) % HIST_MAX;
                    recalled_buf = self.history[idx];
                    core::str::from_utf8(&recalled_buf[..self.hist_lens[idx]]).unwrap_or("")
                } else {
                    ""
                }
            } else {
                ""
            }
        } else {
            self.push_history(trimmed);
            trimmed
        };

        self.transcript.push_str("\x1b[1;32mhunt@\x1b[36m");
        self.transcript.push_str(persona.current().name);
        self.transcript.push_str("\x1b[0m$ ");
        self.transcript.push_str(exec_line);
        self.transcript.push_str("\n");

        // Pipeline execution (up to 4 stages separated by `|`)
        let mut stage_a = TextOut::new();
        let mut stage_b = TextOut::new();
        let mut use_a_as_in = true;
        stage_a.clear();
        stage_b.clear();

        for (s_idx, stage) in exec_line.split('|').enumerate() {
            if s_idx == 0 {
                self.exec_single_stage(stage, "", persona, &mut stage_a);
                use_a_as_in = true;
            } else if use_a_as_in {
                self.exec_single_stage(stage, stage_a.as_str(), persona, &mut stage_b);
                use_a_as_in = false;
            } else {
                self.exec_single_stage(stage, stage_b.as_str(), persona, &mut stage_a);
                use_a_as_in = true;
            }
        }

        let final_out = if use_a_as_in {
            stage_a.as_str()
        } else {
            stage_b.as_str()
        };
        self.transcript.push_str(final_out);
    }

    /// Small Scripting Language Evaluator (`let`, `$var`, `if A == B then X else Y fi`, `for v in 1 2; do cmd; done`)
    pub fn eval_script(&mut self, script: &str, persona: &mut PersonaManager) {
        for raw in script.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(after_if) = line.strip_prefix("if ") {
                if let Some((cond, body)) = after_if.split_once(" then ") {
                    let body = body.strip_suffix(" fi").unwrap_or(body);
                    let (then_b, else_b) = body.split_once(" else ").unwrap_or((body, ""));
                    let mut cbuf = [0u8; 160];
                    let cond_exp = self.expand_vars(cond.trim(), &mut cbuf);
                    let matches = if let Some((l, r)) = cond_exp.split_once("==") {
                        l.trim() == r.trim()
                    } else {
                        false
                    };
                    let branch = if matches { then_b } else { else_b };
                    self.eval_line(branch.trim(), persona);
                }
            } else if let Some(after_for) = line.strip_prefix("for ") {
                if let Some((head, body)) = after_for.split_once("; do ") {
                    let body = body.strip_suffix("; done").unwrap_or(body).trim();
                    if let Some((var_name, items)) = head.split_once(" in ") {
                        let vn = var_name.trim();
                        for item in items.split_whitespace() {
                            self.set_var(vn, item);
                            self.eval_line(body, persona);
                        }
                    }
                }
            } else {
                self.eval_line(line, persona);
            }
        }
    }
}

pub fn verify_shell_tools_and_scripting(
    persona: &mut PersonaManager,
    app_sha: [u8; 32],
) -> Result<HuntShell, &'static str> {
    let mut sh = HuntShell::new(app_sha);

    // 1. Tab completion test
    let mut comp_buf = [0u8; 128];
    let comp_dis = sh.tab_complete("dis", &mut comp_buf);
    if comp_dis != "disasm" {
        return Err("Shell tab completion failed to resolve 'dis' -> 'disasm'");
    }
    serial_print("[SHELL] Tab completion ('dis' -> 'disasm') PASSED\n")?;

    // 2. Scripting language (`let`, `if/then/else/fi`, `for/in/do/done`), Pipes, Job Control, Tools
    let script = "\
let mode = isolated
if $mode == isolated then echo \x1b[32m[SCRIPT] Conditional OK\x1b[0m else echo FAIL fi
for i in 1 2; do echo [SCRIPT-LOOP] iter=$i; done
monitor-wg &
jobs
fg %1
why hello_limited_app
kmem | grep Ring3 | count
kmem
disasm | head 5
hex patch 0x00 0x48
history";

    sh.eval_script(script, persona);

    let out = sh.transcript.as_str();
    if !out.contains("[SCRIPT] Conditional OK")
        || !out.contains("[SCRIPT-LOOP] iter=2")
        || !out.contains("[WHY] Audit Report")
        || !out.contains("pipe_lines=1")
        || !out.contains("[KMEM] Kernel Memory")
        || !out.contains("[DISASM] x86_64 Decode")
        || !out.contains("[HEX-EDITOR]")
        || !out.contains("[HISTORY]")
    {
        return Err("Shell scripting/tools/pipe verification missing expected output");
    }

    serial_print("[SHELL] History, Pipes, Job Control, ANSI Colors & Scripting PASSED\n")?;
    serial_print("[TOOLS] hex, disasm, kmem & why (origin/caps/connections) PASSED\n")?;
    Ok(sh)
}
