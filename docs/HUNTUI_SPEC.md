# HuntUI Specification (`docs/HUNTUI_SPEC.md`)

**Status:** Draft Architecture & UI Specification (Target: G10 Gate)  
**Scope:** Logical resolution, 16-color accessible Hunt palette, box-drawing glyph set, integer GOP scaling with letterboxing, F-key bindings, Ring 3 compositor trust boundary, and open decisions.  
**Policy:** Original Hunt OS design and glyphs only — zero TempleOS code or font files copied.

---

## 1. Logical Resolution & Cell Grid

HuntUI renders every interactive surface to a fixed, resolution-independent **logical framebuffer**:

- **Logical Pixel Resolution:** `640 × 480` (`32-bpp` XRGB in composited pixel form, or indexed 4-bit `16-color` cell backing store).
- **Character Grid:** **`80` columns × `60` rows** of fixed **`8 × 8` pixel cells** (`80 × 8 = 640`, `60 × 8 = 480`).
- **Original Typography:** Hunt Sans Mono `8 × 8` bitmap glyphs covering printable ASCII (`0x20..=0x7E`) plus dedicated Hunt OS box-drawing and status glyphs (`0x80..=0xBF`).

### Vertical Screen Partition (60 Rows Total)

```text
Rows  0 ..  K-1   Kernel-Owned Top "Trusted Bar" (Supervisor-Only U=0; Ring 3 cannot write)
Rows  K .. 58     Userland Ring 3 Compositor Tile Area (Master Terminal + Stack Panes / Overlays)
Row  59           Compositor F-Key Function Strip ([F1]..[F6], hint bar)
```

> **`[DECISION NEEDED - UI-1]` Kernel Trusted Bar Height (`K` logical rows):**
> - **Option A (`K = 3` rows = `24` logical pixels):** Compact status bar + padding separator line, leaving `56` content rows for tiles (`448 px`). Fits dense terminal output cleanly.
> - **Option B (`K = 2` rows = `16` logical pixels):** Tight single-row bar (`1` content + `1` accent divider), maximizing vertical shell space (`57` content rows).
> - **Option C (`K = 4` rows = `32` logical pixels):** Aligns `1:1` with `32` scanlines when scale `= 1`, or matches page multiples cleanly when scaled up, at the cost of `32` logical pixels (`~6.7%` height).

---

## 2. 16-Color Hunt Palette (Accessible Contrast Verified)

All foreground/background pairs are designed to pass **WCAG 2.1 Level AA (>= 4.5:1)** and reach **Level AAA (>= 7.0:1)** for all primary text rendered on `8 × 8` monospace cells.

### Palette Table (`0..15`)

| Index | Name | Hex RGB | Semantic Role | Contrast vs `#0E141F` (Midnight) | Contrast vs `#F8FAFC` (PureSnow) | Accessibility Note |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | **Obsidian** | `#070A10` | Letterbox border, Trusted Bar BG, shadow | `1.07:1` | **`18.94:1`** | Base canvas / Trusted Bar surface |
| `1` | **Midnight** | `#0E141F` | Primary tile / terminal / desktop BG | `1.00:1` | **`17.63:1`** | Main workspace background |
| `2` | **SlateSurface** | `#182234` | Titlebar BG, Quick-Settings button BG | `1.16:1` | **`15.24:1`** | Pair only with indices `4,5,6,8,10,12,14,15` |
| `3` | **SteelBorder** | `#334155` | Inactive box-drawing borders & rules | `1.78:1` | **`9.90:1`** | Non-text chrome / dividers |
| `4` | **MutedAsh** | `#94A3B8` | Hints, secondary metadata, timestamps | **`7.19:1` (AAA)** | `2.45:1` | Accessible caption text on dark BG |
| `5` | **CloudText** | `#E2E8F0` | Primary shell & app body text | **`14.96:1` (AAA)** | `1.18:1` | Primary readable body text |
| `6` | **PureSnow** | `#F8FAFC` | Window titles, active cursor, badge text | **`17.63:1` (AAA)** | `1.00:1` | High-contrast FG on saturated badge BGs (`7,9,11,13`) |
| `7` | **DeepCrimson** | `#B91C1C` | Blocked / Kill-Switch / Camera-Off badge BG | `2.85:1` | **`6.18:1` (AA+)** | Pair ONLY with `PureSnow (#F8FAFC)` FG |
| `8` | **AlertRed** | `#FF6B6B` | Errors, denied capabilities, `TOR:OFF` FG | **`6.65:1` (AA)** | `2.65:1` | Text foreground on `0,1,2` only |
| `9` | **ForestGreen** | `#15803D` | Verified / Tunnel-UP / OK badge BG | `3.68:1` | **`4.79:1` (AA)** | Pair ONLY with `PureSnow (#F8FAFC)` FG |
| `10` | **MintGreen** | `#4ADE80` | `CAM=OFF MIC=OFF`, prompt OK, `ON` FG | **`10.59:1` (AAA)** | `1.67:1` | Text foreground on `0,1,2` only |
| `11` | **DeepAmber** | `#B45309` | SAS Armed warning pill BG | `3.67:1` | **`4.80:1` (AA)** | Pair ONLY with `PureSnow (#F8FAFC)` FG |
| `12` | **BrightAmber** | `#FBBF24` | Research persona accent, `[SAS ACTIVE]` FG | **`11.05:1` (AAA)** | `1.60:1` | Text foreground on `0,1,2` only |
| `13` | **DeepIndigo** | `#4338CA` | Active Persona badge BG (`Anon-Tor`) | `2.33:1` | **`7.55:1` (AAA)** | Pair ONLY with `PureSnow (#F8FAFC)` FG |
| `14` | **SkyCyan** | `#38BDF8` | Active tile focus border, `Work-WG` accent | **`8.61:1` (AAA)** | `2.05:1` | Focus chrome & interactive highlights |
| `15` | **VioletGlow** | `#C084FC` | Capability tags, Ring 3 badge highlight | **`6.98:1` (AA)** | `2.53:1` | Semantic highlight foreground |

> **`[DECISION NEEDED - UI-2]` Light-Mode High-Contrast Variant:**
> - Confirm whether HuntUI ships exclusively with this dark 16-color palette (for predictable contrast inside the Kernel Trusted Bar) or also adds a `Shift+F2` / Accessibility High-Contrast Daylight palette swap.

---

## 3. Box-Drawing & Original Status Glyphs (`8 × 8`)

All glyphs are freshly designed inside Hunt OS's own `8 × 8` font bank (`no TempleOS glyph data`). Frame drawing aligns strokes cleanly on center pixel columns `3..4` and center pixel rows `3..4` so adjacent horizontal and vertical borders join with zero hairline gaps.

### Supported Box-Drawing & Indicator Glyph Set

| Group | Glyphs | Visual Intent |
| :--- | :--- | :--- |
| **Single-Line Frame** (Inactive tiles, panels, tables) | `─` `│` `┌` `┐` `└` `┘` `├` `┤` `┬` `┴` `┼` | Crisp 1 px centered stroke (`SteelBorder` `#334155` or `MutedAsh` `#94A3B8`) |
| **Double-Line Frame** (Focused active tile, Trusted Modals, `[F1]` Help) | `═` `║` `╔` `╗` `╚` `╝` `╠` `╣` `╦` `╩` `╬` | Distinct 2 px/parallel active border (`SkyCyan` `#38BDF8` or persona accent) so keyboard focus is unmistakable |
| **Mixed Title Dividers** | `╞` `╡` `╟` `╢` `╤` `╧` | Connects double outer borders cleanly to single internal separators |
| **Shade & Status Blocks** | `░` `▒` `▓` `█` `■` `●` `○` `▶` `▲` `▼` | Scrollbar tracks, cursor block, active pane indicator, radio/status pips |
| **Custom Bespoke 8×8 Micro-Icons** | Shield, Lock, Onion-Node, Crossed-Cam, Crossed-Mic | Rendered cleanly inside cell slots next to Quick Settings and `why` reports |

---

## 4. Integer Scaling to GOP Mode with Letterboxing

To avoid blurry bilinear filtering and preserve crisp `8 × 8` typography across arbitrary hardware **UEFI GOP** and **Bochs/VESA** display resolutions, HuntUI performs strictly **nearest-neighbor integer scaling**:

### Exact Scaling & Geometry Equations

Given native GOP/LFB resolution `(gop_w, gop_h)`:

1. **Integer Scale Factor:**
   - `scale = max(1, min(floor(gop_w / 640), floor(gop_h / 480)))`
2. **Scaled Active Viewport:**
   - `view_w = 640 * scale`
   - `view_h = 480 * scale`
3. **Centered Letterbox / Pillarbox Offsets:**
   - `pad_x = floor((gop_w - view_w) / 2)`
   - `pad_y = floor((gop_h - view_h) / 2)`
4. **Coordinate Mapping (`logical (lx, ly)` -> `physical box`):**
   - `phys_x0 = pad_x + lx * scale` (`scale` pixels wide)
   - `phys_y0 = pad_y + ly * scale` (`scale` rows tall)
5. **Letterbox Fill:** All pixels outside `[pad_x .. pad_x + view_w) × [pad_y .. pad_y + view_h)` are cleared to Palette `0` (**Obsidian `#070A10`**).
6. **Hardware Trusted Bar MMU Alignment:**
   - Physical scanlines `[0 .. pad_y + K * 8 * scale)` (entire top letterbox + Kernel Trusted Bar rows) MUST remain mapped **Supervisor-Only (`U=0`)** or written solely by Kernel Ring 0 during present/blit. Ring 3 compositor owns only logical rows `K .. 59` mapped to `y >= pad_y + K * 8 * scale`.

### Scaling Matrix Across Common Displays

| Hardware / VM GOP Mode | Computed `scale` | Scaled Size (`view_w × view_h`) | Letterbox / Pillarbox Padding (`pad_x`, `pad_y`) | Screen Utilization |
| :--- | :--- | :--- | :--- | :--- |
| `640 × 480` (VGA safe) | `1×` | `640 × 480` | `pad_x = 0`, `pad_y = 0` | `100%` exact fit |
| `800 × 600` (SVGA) | `1×` | `640 × 480` | `pad_x = 80`, `pad_y = 60` | Centered windowbox |
| `1024 × 768` (QEMU VBE current) | `1×` | `640 × 480` | `pad_x = 192`, `pad_y = 144` | Centered windowbox |
| `1280 × 720` (720p HD) | `1×` | `640 × 480` | `pad_x = 320`, `pad_y = 120` | Centered (height `< 960`) |
| `1280 × 960` / `1280 × 1024` | `2×` | `1280 × 960` | `pad_x = 0`, `pad_y = 0 / 32` | Full-width `2×` crisp |
| `1366 × 768` (Laptop Panel) | `1×` | `640 × 480` | `pad_x = 363`, `pad_y = 144` | Crisp `1×` box |
| `1920 × 1080` (Full HD) | `2×` | `1280 × 960` | `pad_x = 320`, `pad_y = 60` | Centered `2×` HD |
| `2560 × 1440` (QHD) | `3×` | `1920 × 1440` | `pad_x = 320`, `pad_y = 0` | Full-height `3×` |
| `3840 × 2160` (4K UHD) | `4×` | `2560 × 1920` | `pad_x = 640`, `pad_y = 120` | Centered `4×` |
| `< 640 × 480` (Tiny / None) | N/A | Text Console Fallback | VGA `80×25` + COM1 Serial | Automatic fallback |

> **`[DECISION NEEDED - UI-3]` Target Bochs/QEMU VBE Mode Selection:**
> - **Option A:** Keep QEMU Bochs VBE at `1024 × 768` (`1×` HuntUI centered `640 × 480` with `192 px` side letterbox — keeps MMU `4096 B/scanline` page symmetry intact for direct `U=1` split).
> - **Option B:** Switch Bochs VBE default mode to `1280 × 960` or `1280 × 1024` so HuntUI fills the screen at crisp `2×` integer scale (`1280 × 960`) without large `192 px` horizontal margins.

> **`[DECISION NEEDED - UI-4]` Ring 3 Compositor Submission vs Page Alignment Under Letterboxing:**
> - **Option A (Logical Cell/Pixel Buffer + Kernel Present Gate):** Ring 3 holds a `PhysicalFrame` capability to an isolated shared staging buffer (`640 × 480`), performs zero-heap cell/pixel rendering there, and invokes a capability-checked `SYS_PRESENT` syscall while the kernel performs `scale×` integer blit + `pad_x`/`pad_y` letterboxing + Top Trusted Bar overlay onto physical GOP (making arbitrary `pad_y` non-4KB-aligned GOP scanline boundaries trivial to protect).
> - **Option B (Direct Unprivileged MMIO LFB Write):** Ring 3 writes directly into `U=1` GOP pages strictly for `phys_y >= round_up_to_4k_page(pad_y + K * 8 * scale)`. Faster zero-copy blit, but requires `pad_y` or `K` to align to `4 KB` hardware page boundaries (`e.g.,` at `1024 × 768` pitch `4096 B/row`, every row is `4096 B`; at `1280 × 960` pitch `5120 B/row`, row boundaries drift across 4 KB pages).

---

## 5. F-Key Architecture (`F1`–`F6`)

Function keys map consistently across every Ring 3 screen and the Text Console Fallback via kernel-normalized PS/2 Set 1 scancodes (`0x3B..0x40`):

| Key | Name | Action | Security / Capability Constraint |
| :--- | :--- | :--- | :--- |
| **`F1`** | **Help** | Toggles modal Help overlay (`80×60`-centered double-frame dialog) displaying keybindings, `hsh` builtins, Trusted Path (`Ctrl+Alt+Home`), and recovery commands (`Dead-Man`, Text Fallback). | Read-only UI overlay inside Ring 3 compositor area (`row >= K`). |
| **`F2`** | **Quick Settings** | Focuses/opens the Quick-Settings tile & highlights `Wi-Fi`, `Bluetooth`, `WireGuard VPN`, `Tor/Arti`, `Persona`, `Camera`, `Mic` controls for keyboard (`↑/↓/Space`) or pointer selection. | Viewing is unprivileged; **mutating any radio/tunnel/sensor control requires Kernel SAS (`Ctrl+Alt+Home`) active**. Camera/Mic remain locked OFF unless explicit hardware capability exists. |
| **`F3`** | **Persona** | Opens Persona selector bar/dialog (`[1] Anon-Tor`, `[2] Work-WG`, `[3] Research (Ephemeral)`) or cycles cleanly to next Persona with visual confirmation banner. | Routes through kernel `PersonaManager`; switching out of `Research` immediately triggers ephemeral crypto-wipe + route/clock/VFS rebind. |
| **`F4`** | **Why (`why`)** | Opens live Security Provenance Inspector (`why <focused_target>`) showing binary origin hash, Ed25519 signer status, exact `CNode` granted & denied capabilities, active route, and live Kill-Switch packet counts. | Read-only kernel telemetry snapshot; redacted secrets stay hidden (`[REDACTED]`). |
| **`F5`** | **Run Doc / Script** | Runs the currently focused `hsh` script buffer, inline documentation example, or selected verified `.happ` bundle in a confined shell/Ring 3 tile. | Scripts execute step-by-step in `hsh`; launching binaries still enforces full `.happ` Ed25519 signature + least-privilege manifest verification (`app_loader`). |
| **`F6`** | **Cycle Windows** | Advances active keyboard focus clockwise across tiled panes (`Terminal -> Quick Settings -> App Tile -> Terminal`), updating the double-line active focus border (`SkyCyan #38BDF8`). | Pure compositor/WM focus state; never transfers capabilities or bypasses SAS. |

> **`[DECISION NEEDED - UI-5]` Unarmed SAS Behavior When Pressing `F2` / `F3`:**
> - **Option A (Inline Banner Prompt):** Pressing `F2` focuses Quick Settings immediately in read-only inspect mode and displays `[LOCKED: Press Ctrl+Alt+Home to unlock toggles]`.
> - **Option B (Auto-Prompt Modal):** Pressing `F2` or `F3` opens a dedicated Kernel Trusted Path prompt requiring explicit `Ctrl+Alt+Home` confirmation before switching personas or radios.

> **`[DECISION NEEDED - UI-6]` `F5` ("Run Doc/Script") Execution Confirmation Policy:**
> - **Option A (Run Cleanly Without Extra Prompt):** Execute the currently loaded script/doc snippet immediately inside `hsh` (matching fast developer workflow).
> - **Option B (Preview Diff + Confirm for State-Changing Scripts):** Show a 1-line summary of commands (`tor`/`vpn`/`persona` changes) requiring `[Enter]` confirmation before `F5` executes.

> **`[DECISION NEEDED - UI-7]` `F3` Single-Press Behavior:**
> - Should pressing `F3` **cycle immediately** (`Anon-Tor -> Work-WG -> Research`) like a quick switcher, or **open a selection picker** `[1/2/3]` so switching out of `Research` (which triggers ephemeral wipe!) cannot happen by one accidental keypress? (Opening `[1/2/3]` picker prevents accidental crypto-wipe!)

---

## 6. Full-Screen Logical Mockup (`80 × 60` Cells, `640 × 480`)

All borders render cleanly via HuntUI box-drawing glyphs (`╔═╗║╚╝` for focused/Kernel surfaces, `┌─┐│└┘` for inactive tiles). Rows `0..2` represent a `K = 3` Trusted Bar layout (`Obsidian #070A10` BG, Supervisor-Only `U=0`), rows `3..58` host the Ring 3 Master-Stack desktop, and row `59` shows the F-key bar.

```text
Row |<- - - - - - - - - - - - - - 80 Columns (640 px) - - - - - - - - - - - - - - ->|
00  HUNT OS v0.1 | [SAS: LOCKED] | Persona: Anon-Tor | TOR:ON VPN:OFF | CAM=OFF MIC=
01  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
02  (Kernel U=0 Guard Row / Clock: 2026-12-26 18:45Z [Coarse+Jitter])   [PRIV:GREEN]
03  ╔═ TERMINAL ─ hsh (Active [F6]) ═════════════════╗┌─ [F2] QUICK SETTINGS ──────┐
04  ║ hunt@Anon-Tor$ whoami-why                      ║│ Wi-Fi Radio    [   SIM   ]│
05  ║ [WHY] hello_limited_app (Ed25519 Verified)     ║│ Bluetooth      [   OFF   ]│
06  ║   Origin : sha256:c0d96e.. | Persona=Anon-Tor  ║│ WireGuard VPN  [ DOWN/KS ]│
07  ║   Caps   : File(R|W), Endpoint(R)              ║│ Tor / Arti     [ ON/ISOL ]│
08  ║   Denied : Camera, Mic, IOPort, MINT/REVOKE    ║│ [F3] Persona   [Anon-Tor ]│
09  ║   Route  : TOR/ARTI | KillSwitch=ACTIVE        ║│ Camera Sensor  [LOCKED X ]│
10  ║ hunt@Anon-Tor$ kmem | grep Ring3 | count       ║│ Microphone     [LOCKED X ]│
11  ║   pipe_lines=1                                 ║├────────────────────────────┤
12  ║ hunt@Anon-Tor$ disasm | head 4                 ║│ Press Ctrl+Alt+Home (SAS)  │
13  ║ [DISASM] x86_64 Decode @ 0x0000000000800000  ║│ to arm network/radio state │
14  ║   0x0000000000800000:  push rbp                ║└────────────────────────────┘
15  ║   0x0000000000800001:  rex.48 xor rsp, rbp     ║┌─ APP TILE (Ring 3 / CPL=3) ┐
16  ║   0x0000000000800004:  mov eax, 0x0000005f     ║│ [SHIELD] hello_limited_app │
17  ║   0x0000000000800009:  syscall                 ║│ ────────────────────────── │
18  ║ hunt@Anon-Tor$ cat script.hsh                  ║│ pid=101 coarse=1764785600  │
19  ║ # Quick health check ([F5] Run Doc/Script)     ║│ cap[0]=0x3 (File R|W)      │
20  ║ why hello_limited_app                          ║│ malloc(64) -> OK           │
21  ║ echo [OK] Verified                             ║│ cam_req -> EACCES (-13)    │
..  ║                                                ║│                            │
..  ║  (Rows 22..54: Scrollable terminal buffer)     ║│ (Rows 22..44: App STDOUT & │
..  ║                                                ║│  F4 Live Capability Audit) │
45  ║                                                ║├────────────────────────────┤
46  ║                                                ║│ COMPOSITOR: CPL=3 OK       │
47  ║                                                ║│ CAP: PhysicalFrame(R|W)    │
48  ║                                                ║│ HEAP: 0 allocs | WD: 0     │
..  ║                                                ║│                            │
55  ║                                                ║│                            │
56  ║ hunt@Anon-Tor$ _                               ║│ Status: Confined / Clean   │
57  ╚════════════════════════════════════════════════╝└────────────────────────────┘
58  ────────────────────────────────────────────────────────────────────────────────
59  [F1]Help  [F2]Settings  [F3]Persona  [F4]Why  [F5]Run  [F6]NextPane  [SAS:Ctrl+Alt+Home]
```

---

## 7. Summary of All Open Decisions (`DECISION NEEDED`)

1. **`[DECISION NEEDED - UI-1]`** Trusted Bar vertical height (`K = 2`, `3`, or `4` logical rows = `16 / 24 / 32` logical pixels).
2. **`[DECISION NEEDED - UI-2]`** Dark-mode-only palette vs optional high-contrast daylight theme toggle.
3. **`[DECISION NEEDED - UI-3]`** Bochs/UEFI preferred GOP mode (`1024 × 768` at `1×` centered vs `1280 × 960`/`1280 × 1024` at `2×`).
4. **`[DECISION NEEDED - UI-4]`** Compositor buffer handoff (`SYS_PRESENT` kernel integer-scaler over isolated `640 × 480` `PhysicalFrame` vs direct `U=1` GOP scanline writes).
5. **`[DECISION NEEDED - UI-5]`** Unarmed SAS UX on `F2`/`F3` (read-only notice banner vs interactive SAS prompt dialog).
6. **`[DECISION NEEDED - UI-6]`** `F5` ("Run doc/script") immediate run vs confirmation banner on state-mutating scripts.
7. **`[DECISION NEEDED - UI-7]`** `F3` direct Persona cycle vs `[1/2/3]` picker confirmation to guard `Research` ephemeral wipe.
