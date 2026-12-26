# HuntDoc Specification (`docs/HUNTDOC_SPEC.md`)

**Status:** Active Specification (`no_std` Parser, Scrolled 16-Color Renderer, Capability-Confined Macros)  
**Policy:** Original Hunt OS plain-text interactive document format — zero heap allocations (`alloc` prohibited), zero `unsafe`, bounded execution under arbitrary untrusted input.

---

## 1. Overview & Security Goals

**HuntDoc** is Hunt OS's plain-text structured document format with interactive inline widgets (`[link]`, `[button]`, `[toggle]`, `[tree]`, `[sprite]`), Hunt 16-color/blink text attributes, and `[run: cmd]` shell macros.

Security invariants:
1. **Bounded Resource Usage (DoS Resistance):** Hard compile-time limits prevent stack overflow, O(n²) parsing blowups, or memory exhaustion on untrusted/malformed documents.
2. **Least-Privilege Macro Execution (`CNode` Owner Authority):** Opening or rendering a HuntDoc document never automatically runs `[run: cmd]` macros, and triggering a macro executes **only** if the document owner's kernel `CNode` holds the required unrevoked capability rights for that command class.
3. **Zero-Heap Deterministic Rendering:** Renders directly into fixed `80 × 60` 16-color `TextCellSurface` viewports with bounded vertical scrolling and deterministic blink phase.
4. **Canonical Round-Trip:** Parsing valid HuntDoc into an AST and formatting back via `format_huntdoc` produces canonical HuntDoc whose re-parse yields an equivalent AST and identical rendered cell grid.

---

## 2. Hard Parser Limits

| Limit Constant | Value | Meaning | Error on Violation |
| :--- | :--- | :--- | :--- |
| `MAX_DOC_BYTES` | `4096` bytes | Maximum raw input byte length (`4 KiB`) | `HuntDocError::TooLarge` |
| `MAX_NESTING` | `8` levels | Maximum nested `[color:]`, `[blink:]`, or `[tree:]` depth | `HuntDocError::MaxNestingExceeded` |
| `MAX_LINKS` | `32` items | Maximum `[link:]` elements per document | `HuntDocError::MaxLinksExceeded` |
| `MAX_NODES` | `128` nodes | Maximum total AST nodes (text + commands) | `HuntDocError::MaxNodesExceeded` |
| `MAX_TEXT_STORAGE` | `4096` bytes | Fixed inline arena for decoded strings | `HuntDocError::StorageExhausted` |
| `MAX_RENDER_LINES` | `256` lines | Maximum wrapped output lines for viewport scrolling | Clamped cleanly at render limit |

Input rules:
- Input must be valid UTF-8 (`HuntDocError::InvalidUtf8`).
- ASCII control bytes `< 0x20` (other than `\n`, `\r`, `\t`) and `0x7F` are rejected (`HuntDocError::InvalidControlChar`).

---

## 3. Grammar & Inline Commands

Text outside `[...]` is plain text. Escapes work both in plain text and inside command fields:
- `\\` → literal `\`
- `\[` → literal `[`
- `\]` → literal `]`
- `\|` → literal `|`

### Inline Command Forms

1. **`[link: <target> | <label>]`** *(shorthand `[link: <target>]` sets `<label> = <target>`)*
   - Navigable hypertext reference (`MAX_LINKS = 32`).
   - Renders bracketed in `SkyCyan (14)`.

2. **`[button: <id> | <label>]`** *(shorthand `[button: <label>]` sets `<id> = <label>`)*
   - Interactive UI action trigger identified by `<id>`.
   - Renders as a `SlateSurface (2)` / `PureSnow (6)` button pill `[■ <label>]`.

3. **`[toggle: <id> | <on|off> | <label>]`** *(shorthand `[toggle: <id> | <on|off>]` sets `<label> = <id>`)*
   - Boolean switch widget (`on`/`1`/`true` → `on`; `off`/`0`/`false` → `off`).
   - Renders `[● ON <label>]` (`MintGreen 10`) or `[○ OFF <label>]` (`MutedAsh 4`).

4. **`[tree: <open|closed> | <title> | <nested-body...>]`**
   - Collapsible tree section whose `<nested-body>` may contain any nested HuntDoc commands (up to `MAX_NESTING = 8`).
   - Renders `▼ <title>` plus indented children when `open`, or `▶ <title>` summary row when `closed`.

5. **`[sprite: <name> | <alt>]`** *(shorthand `[sprite: <name>]`)*
   - Renders an original Hunt `8 × 8` icon glyph from `HUNT_BOX_8X8` / sprite map:
     `shield`, `lock`, `onion`, `cam-off`, `mic-off`, `dot`, `arrow`, `block`.

6. **`[color: <fg>[/<bg>] | <nested-body...>]`**
   - Sets Hunt Palette foreground (`0..15` or name: `obsidian`, `midnight`, `slate`, `steel`, `ash`, `cloud`, `snow`, `crimson`, `red`, `green`, `mint`, `amber`, `gold`, `indigo`, `cyan`, `violet`) and optional background color over `<nested-body>`.

7. **`[blink: <nested-body...>]`**
   - Enables cell blink attribute over `<nested-body>`. During `blink_phase = false`, foreground hides cleanly into background.

8. **`[run: <cmd> | <label>]`** *(shorthand `[run: <cmd>]`)*
   - Clickable / `[F5]`-runnable command macro rendered in `BrightAmber (12)` / `VioletGlow (15)` badge style (`[▶ <label>]`).

---

## 4. Capability-Confined Macro Execution (`[run: cmd]`)

Every `[run: cmd]` activation is mediated by `HuntDocMacroPolicy::authorize(owner_caps, cmd)` strictly against the **document owner's unrevoked `CNode` capabilities**:

| Command Prefix | Required Owner Capabilities | Denied Example Result |
| :--- | :--- | :--- |
| `help`, `echo ...` | `Endpoint(EXECUTE)` | `MissingEndpointExecute` (`EACCES`) |
| `why ...`, `kmem ...` | `Endpoint(READ \| EXECUTE)` | `MissingInspectRight` (`EACCES`) |
| `hex ...`, `disasm ...` | `Endpoint(EXECUTE)` + `File(READ)` | `MissingFileReadRight` (`EACCES`) |
| `tor ...`, `vpn ...` | `Endpoint(EXECUTE)` + `Network(READ \| WRITE)` | `MissingNetworkRight` (`EACCES`) |
| `persona ...` | `Endpoint(WRITE \| EXECUTE)` | `MissingPersonaRight` (`EACCES`) |
| `camera ...`, `mic ...`, `ioport ...` | `IOPort(READ \| WRITE)` + `Endpoint(EXECUTE)` | `MissingHardwareIoRight` (`EACCES`) |
| Empty or unknown command | Always denied | `UnsupportedCommand` (`EINVAL`) |

Revoked capabilities (`is_revoked == true`) or empty/null slots never grant rights.

---

## 5. Verification Targets

- **`just test-huntdoc` / `host_audit`**: Unit tests covering parser hard limits (`size`, `nesting`, `links`), round-trip `parse -> format -> parse` + `render`, malformed-input corpus (`tests/huntdoc_malformed/`), viewport scrolling, and capability-confined `[run: cmd]` authorization.
- **In-Kernel `no_std` & QEMU GUI (`kernel/src/no_std_tests.rs`)**: Verifies HuntDoc in bare-metal `#![no_std]` against kernel `CNode` owner capability revocation & isolation.
- **`cargo-fuzz` (`fuzz/fuzz_targets/fuzz_huntdoc.rs`)**: Coverage-guided libFuzzer + ASan target (`just fuzz-huntdoc`, defaulting to `FUZZ_SECONDS=3600` for 1-hour continuous fuzzing).
