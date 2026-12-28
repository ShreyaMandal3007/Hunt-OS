// ============================================================================
// Hunt OS - HuntScript Manifest Parser & Sandbox Policy Engine (`no_std`)
//
// F5 runs HuntScript inside a least-privilege sandbox:
//   - Script MUST declare `#!huntcap: <cap1>, <cap2>, ...` header.
//   - Every declared capability MUST be held (unrevoked) by the sandbox owner.
//   - Every statement in the script MUST stay within the declared manifest.
//   - Any undeclared command or missing owner right is REFUSED before execution.
// Pure safe `#![no_std]` with zero heap allocation and zero `unsafe`.
// ============================================================================

pub mod script_caps {
    pub const SHELL: u16 = 1 << 0;      // Endpoint(EXECUTE): echo, help, let, if/for, jobs
    pub const INSPECT: u16 = 1 << 1;    // Endpoint(READ): why, kmem, grep/head/count
    pub const FILE_READ: u16 = 1 << 2;  // File(READ): hex view, disasm
    pub const FILE_WRITE: u16 = 1 << 3; // File(WRITE): hex patch
    pub const NET_TOR: u16 = 1 << 4;    // Network(R|W): tor
    pub const NET_VPN: u16 = 1 << 5;    // Network(R|W): vpn
    pub const PERSONA: u16 = 1 << 6;    // TCB(WRITE): persona
    pub const SENSOR_CAM: u16 = 1 << 7; // IOPort(R|W): camera
    pub const SENSOR_MIC: u16 = 1 << 8; // IOPort(R|W): mic
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntScriptError {
    EmptyScript,
    TooLarge,
    MissingManifest,
    UnknownCapability,
    ManifestExceedsOwnerCaps,
    UndeclaredCommandCapability,
    UnsupportedCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuntScriptPlan {
    pub declared_caps: u16,
    pub required_caps: u16,
    pub executable_lines: usize,
}

pub fn parse_cap_token(tok: &str) -> Result<u16, HuntScriptError> {
    match tok.trim() {
        "shell" => Ok(script_caps::SHELL),
        "inspect" => Ok(script_caps::INSPECT),
        "file.read" => Ok(script_caps::FILE_READ),
        "file.write" => Ok(script_caps::FILE_WRITE),
        "net.tor" => Ok(script_caps::NET_TOR),
        "net.vpn" => Ok(script_caps::NET_VPN),
        "persona" => Ok(script_caps::PERSONA),
        "sensor.cam" => Ok(script_caps::SENSOR_CAM),
        "sensor.mic" => Ok(script_caps::SENSOR_MIC),
        _ => Err(HuntScriptError::UnknownCapability),
    }
}

pub fn required_caps_for_stage(stage: &str) -> Result<u16, HuntScriptError> {
    let trimmed = stage.trim().trim_end_matches('&').trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.contains(';') || trimmed.contains('`') || trimmed.contains("&&") {
        return Err(HuntScriptError::UnsupportedCommand);
    }
    let (cmd, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };

    match cmd {
        "echo" | "help" | "let" | "history" | "jobs" | "fg" | "kill" => Ok(script_caps::SHELL),
        "why" | "kmem" => Ok(script_caps::SHELL | script_caps::INSPECT),
        "grep" | "head" | "count" | "wc" => Ok(script_caps::SHELL | script_caps::INSPECT),
        "disasm" => Ok(script_caps::SHELL | script_caps::FILE_READ),
        "hex" => {
            if rest.starts_with("patch") {
                Ok(script_caps::SHELL | script_caps::FILE_READ | script_caps::FILE_WRITE)
            } else {
                Ok(script_caps::SHELL | script_caps::FILE_READ)
            }
        }
        "tor" => Ok(script_caps::SHELL | script_caps::NET_TOR),
        "vpn" => Ok(script_caps::SHELL | script_caps::NET_VPN),
        "persona" => Ok(script_caps::SHELL | script_caps::PERSONA),
        "camera" => Ok(script_caps::SHELL | script_caps::SENSOR_CAM),
        "mic" => Ok(script_caps::SHELL | script_caps::SENSOR_MIC),
        _ => Err(HuntScriptError::UnsupportedCommand),
    }
}

fn required_caps_for_pipeline(stmt: &str) -> Result<u16, HuntScriptError> {
    let mut acc = 0u16;
    for stage in stmt.split('|') {
        acc |= required_caps_for_stage(stage)?;
    }
    Ok(acc)
}

fn required_caps_for_line(line: &str) -> Result<u16, HuntScriptError> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return Ok(0);
    }
    if let Some(after_if) = t.strip_prefix("if ") {
        if let Some((_cond, body)) = after_if.split_once(" then ") {
            let body = body.strip_suffix(" fi").unwrap_or(body);
            let (then_b, else_b) = body.split_once(" else ").unwrap_or((body, ""));
            let mut req = script_caps::SHELL;
            req |= required_caps_for_pipeline(then_b)?;
            if !else_b.trim().is_empty() {
                req |= required_caps_for_pipeline(else_b)?;
            }
            return Ok(req);
        }
        return Err(HuntScriptError::UnsupportedCommand);
    }
    if let Some(after_for) = t.strip_prefix("for ") {
        if let Some((_head, body)) = after_for.split_once("; do ") {
            let body = body.strip_suffix("; done").unwrap_or(body);
            return Ok(script_caps::SHELL | required_caps_for_pipeline(body)?);
        }
        return Err(HuntScriptError::UnsupportedCommand);
    }
    required_caps_for_pipeline(t)
}

/// Validate HuntScript header `#!huntcap: ...` against both `owner_cap_mask` AND every line inside the script.
pub fn validate_huntscript(script: &str, owner_cap_mask: u16) -> Result<HuntScriptPlan, HuntScriptError> {
    if script.trim().is_empty() {
        return Err(HuntScriptError::EmptyScript);
    }
    if script.len() > 4096 {
        return Err(HuntScriptError::TooLarge);
    }

    let mut declared_opt: Option<u16> = None;
    let mut required_caps: u16 = 0;
    let mut executable_lines: usize = 0;

    for raw in script.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header_caps) = line.strip_prefix("#!huntcap:") {
            if declared_opt.is_some() {
                return Err(HuntScriptError::UnsupportedCommand);
            }
            let mut mask = 0u16;
            for tok in header_caps.split(|c: char| c == ',' || c.is_whitespace()) {
                if tok.is_empty() {
                    continue;
                }
                mask |= parse_cap_token(tok)?;
            }
            if mask == 0 {
                return Err(HuntScriptError::MissingManifest);
            }
            if (mask & !owner_cap_mask) != 0 {
                return Err(HuntScriptError::ManifestExceedsOwnerCaps);
            }
            declared_opt = Some(mask);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if declared_opt.is_none() {
            return Err(HuntScriptError::MissingManifest);
        }
        let req = required_caps_for_line(line)?;
        required_caps |= req;
        executable_lines += 1;
    }

    let declared_caps = declared_opt.ok_or(HuntScriptError::MissingManifest)?;
    if executable_lines == 0 {
        return Err(HuntScriptError::EmptyScript);
    }
    if (required_caps & !declared_caps) != 0 {
        return Err(HuntScriptError::UndeclaredCommandCapability);
    }
    if (required_caps & !owner_cap_mask) != 0 {
        return Err(HuntScriptError::ManifestExceedsOwnerCaps);
    }

    Ok(HuntScriptPlan {
        declared_caps,
        required_caps,
        executable_lines,
    })
}
