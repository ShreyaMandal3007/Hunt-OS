# Hunt OS — GUI, Shell & Quick-Settings Implementation Audit (`GUI_STATE`)

> **Audit Scope & Method:** Complete source inspection (no code modified in this step) of:
> `kernel/src/gui/{mod.rs,compositor.rs,wm.rs,trusted_input.rs,font.rs}`,
> `kernel/src/shell/mod.rs`, `kernel/src/tools.rs`, `kernel/src/persona.rs`,
> `kernel/src/app_loader.rs`, `kernel/src/syscall.rs`, `kernel/src/interrupts.rs`,
> `kernel/src/drivers/{framebuffer.rs,ps2.rs,privacy.rs,rtc.rs}`,
> `kernel/src/net/{mod.rs,killswitch.rs,arti_tor.rs,identity.rs,smol_stack.rs,wire_leak_probe.rs}`,
> `userland/compositor_svc/`, `userland/hello_app/`, `host_audit/src/lib.rs`, and `tests/test_gui_milestone.sh`.
>
> **Status Legend:**
> - **REAL**: Works end-to-end as implemented, with an automated test proving it.
> - **STUB**: Tracks state cleanly or prints synthetic/fixed output without real underlying hardware, daemon, or dynamic target inspection.
> - **BROKEN**: Missing required validation, fails a stated security/functional guarantee, or operates invisibly/incompletely under real conditions.

---

## 1. Feature Classification Matrix

| Subsystem / Feature | Location (`file:line`) | Status | Proving Test / Actual Behavior Observed |
| :--- | :--- | :--- | :--- |
| **Ring 3 Compositor Service (`compositor_svc.happ`)** | `userland/compositor_svc/src/main.rs`, `kernel/src/app_loader.rs:219`, `kernel/src/syscall.rs:495` | **REAL** | Executes in `CPL=3` holding strictly slot `0 = PhysicalFrame(READ \| WRITE)`, zero heap allocation (`tools/unsafe_audit.py`), verified by `just test-gui` (`[COMP-RING3]`). |
| **Kernel-Owned Top Trusted Bar (`0..32` `U=0`)** | `kernel/src/syscall.rs:145`, `kernel/src/gui/compositor.rs:44`, `kernel/src/gui/mod.rs:101` | **REAL** | 4 KB page tables set `y < 32` Supervisor-Only (`U=0`). Attack probe `mode=1` traps CPU `#PF (vec=14)` and verifies Trusted Bar row checksum unchanged (`just test-gui`). |
| **Compositor Watchdog Auto-Restart** | `boot/interrupts.asm:232`, `kernel/src/interrupts.rs:106`, `kernel/src/gui/mod.rs:115` | **REAL** | Simulated Ring 3 `#UD (vec=6)` crash (`mode=2`) unwinds safely via IDT and automatically restarts clean `compositor_svc` (`just test-gui`: `[WATCHDOG]`). |
| **Text Console Fallback** | `kernel/src/gui/compositor.rs:76`, `kernel/src/gui/mod.rs:134` | **BROKEN** *(under active LFB)* | Writes to `0xB8000` VGA text memory and 1 serial line; **does not disable Bochs VBE DISPI LFB (`0x01CE`)** or render a kernel text console to LFB, so VGA output is invisible on monitor once graphics mode was active. Also no full interactive text-mode fallback shell loop exists. |
| **Original 8×8 Font & Assets** | `userland/compositor_svc/src/{font.rs,assets.rs}`, `kernel/src/gui/font.rs` | **REAL** | Original `HUNT_FONT_8X8` + `HUNT_SHIELD_16X16`, `LOCK_ICON_10X10`, `TOR_NODE_10X10`, `CURSOR_ARROW_12X16`; zero TempleOS code/files. Verified visually/hash-checked in `test-gui`. |
| **`ui-classic` Feature Flag** | `Cargo.toml:22`, `kernel/src/gui/compositor.rs:97`, `Makefile` | **REAL** | Legacy in-kernel compositor builds cleanly and boots under `--features ui-classic` (`just test-gui-classic`). |
| **Master-Stack Tiling WM Layout** | `kernel/src/gui/wm.rs:51` | **REAL** | Computes 3 non-overlapping rects strictly below `KERNEL_BAR_H=32`; verified by `no_std_tests` (`just test-unit`) and `just test-gui`. |
| **Trusted Input SAS (`Ctrl+Alt+Home`)** | `kernel/src/gui/trusted_input.rs:48,72` | **REAL** *(needs disarm)* | Rejects untrusted background toggle (`from_trusted_hw=false` or `sas_armed=false`, `just test-gui`). **Risk:** once `sas_armed=true`, never auto-disarms or times out after use. |
| **PS/2 Keyboard Scancode Input (`gui-hold`)** | `kernel/src/drivers/ps2.rs:76-139` | **BROKEN** *(for scripting/caps)* | Handles only unshifted lowercase, digits, and narrow punctuation; **no Shift/CapsLock handling** (`$`, `"`, `&`, `_`, uppercase impossible to type interactively in `gui-hold`). Poll-only (`IRQ1`/`IRQ12` not wired). |
| **Wi-Fi Quick-Settings Toggle** | `kernel/src/persona.rs:212`, `kernel/src/gui/trusted_input.rs:86` | **STUB** | Toggles `settings.wifi_on` boolean and clears local `PersonaManager` Tor/WG booleans; **no 802.11 Wi-Fi driver, no NIC down, and untested in `test_gui_milestone.sh`**. |
| **Bluetooth Quick-Settings Toggle** | `kernel/src/persona.rs:223`, `kernel/src/gui/trusted_input.rs:87` | **STUB** | Flips `settings.bluetooth_on` boolean only; zero Bluetooth stack/HCI driver; untested in GUI tests. |
| **VPN (WireGuard) Toggle (`QuickToggleId::Vpn` / `hsh vpn`)** | `kernel/src/persona.rs:206`, `kernel/src/shell/mod.rs:355` | **STUB** *(from GUI/Shell)* | Toggles `settings.vpn_on` & `PersonaManager.killswitch.wireguard_up`; **not connected** to `drivers/net/e1000.rs`, `smol_stack`, or any live WireGuard tunnel/socket (`WireGuard` Noise TX is only exercised in boot-time `net/mod.rs` tests). |
| **Tor/Arti Routing & Toggle (`QuickToggleId::Tor` / `hsh tor`)** | `kernel/src/net/arti_tor.rs`, `kernel/src/persona.rs:199`, `kernel/src/shell/mod.rs:350` | **STUB** | `ArtiTorController` only rotates an epoch counter and computes SHA-256 `isolation_token` tags; **no Tor onion router, no SOCKS5 proxy, no circuit traffic**, and GUI toggle doesn't gate live network I/O. |
| **Kernel Kill Switch** | `kernel/src/net/killswitch.rs`, `smol_stack.rs`, `wire_leak_probe.rs`, `persona.rs:66` | **REAL (boot probes) / STUB (GUI & Shell)** | Drops frames cleanly in boot-time `smol_stack` (`test_net.sh`) and `e1000` wire probe (`test_leak_audit.sh`); **however, `PersonaManager.killswitch` toggled by GUI/Shell is an isolated local struct disconnected from hardware NICs/sockets and never enforces drops on live TX.** |
| **Persona Switching (Route, Clock Offset, VFS Root, Wipe)** | `kernel/src/persona.rs:183-260` | **STUB / PARTIAL** | `PersonaManager` swaps profile struct (`Anon-Tor`, `Work-WG`, `Research`), passes `read_persona_file` string-match check (`just test-gui`), and logs `[PERSONA] ... crypto-wipe triggered`. **Not wired to real LFS/VFS mounts (`fs/vfs.rs`), never zeroes any buffer on `Research` exit, and doesn't reconfigure active NIC routes.** |
| **Signed `.happ` App Loader & Capability Enforcement** | `kernel/src/app_loader.rs:89-268`, `tools/sign_happ.py` | **PARTIAL / BROKEN (on patched headers)** | Ed25519 signature (`verify_strict` over `manifest \|\| payload`), `UnsignedApp`, `UntrustedSigner`, and `OverPrivilegedManifest` checks work on existing fixtures (`test_gui_milestone.sh`). **BUG 1:** `flags` bits `1..15` (`0xFFFE`) are ignored and unsigned (`(flags & 0x01) == 0` accepts patched `flags=0x03`/`0xFF01`). **BUG 2:** Trailing bytes after `payload_len` are ignored (`total_expected <= bundle.len()`). **TEST GAP:** zero tests patch a signed `.happ` header to prove rejection! |
| **Ring 3 `libc-lite` App Execution (`hello_app.happ`)** | `userland/hello_app/src/main.rs`, `kernel/src/syscall.rs:372`, `userland/libc_lite/src/lib.rs` | **REAL** *(static snapshot)* | Genuine `CPL=3` `syscall`/`sysretq` execution with PDE isolation (`PD1[4] U=1`, kernel `U=0`), pointer bounds check, and exit arena scrub (`just test-gui`, `host_audit`). `SYS_READ` (`syscall.rs:327`) always returns `0` EOF without reading input. |
| **Camera / Microphone Denial** | `kernel/src/drivers/privacy.rs`, `app_loader.rs:145`, `syscall.rs:183`, `persona.rs:229`, `hello_app/src/main.rs:46` | **REAL (policy & Ring 3)** | Signed over-privileged Camera/Mic manifests rejected; Ring 3 `SYS_SENSOR_OPEN(1)` returns `-13 (EACCES)` (`just test-gui`); GUI Camera click blocked (`persona.rs:229`); USB UVC/Audio blocked (`test_drivers.sh`). **Gap:** Mic (`sensor_id=2`) & `QuickToggleId::Mic` aren't explicitly exercised in tests, and `SYS_SENSOR_OPEN` checks slot 3 `IOPort` without checking `sensor_id`. |
| **Coarse & Jittered Clock** | `kernel/src/net/identity.rs:85`, `persona.rs:165`, `gui/mod.rs:31`, `syscall.rs:175` | **REAL (net unit) / STUB (GUI & `SYS_TIME`)** | `identity.rs::CoarseJitteredClock` adds CSPRNG jitter in boot net test (`test_net.sh`). **In GUI & Ring 3 `SYS_TIME`**: `gui/mod.rs:31` passes hardcoded `1_764_800_000_000` (ignoring `drivers/rtc.rs` & `TIMER_TICKS`), adds **zero CSPRNG jitter**, caches a frozen `coarse_clock_ms` across the process lifetime, and leaves `CR4.TSD = 0` so Ring 3 can read exact `RDTSC`. |
| **`hsh` Shell: History, Tab Complete, Pipes, Vars, `if`/`for`, ANSI** | `kernel/src/shell/mod.rs` | **REAL** *(in-memory evaluator)* | Verified via `verify_shell_tools_and_scripting` in `test_gui_milestone.sh`. Tab complete only scans `BUILTIN_NAMES`; `eval_script` supports single-line `if ... fi` / `for ... done` only. |
| **`hsh` Job Control (`&`, `jobs`, `fg`, `kill`)** | `kernel/src/shell/mod.rs:220-316` | **STUB** | Only records metadata entries in a `[ShellJob; 8]` array; nothing actually spawns, runs asynchronously, or receives signals. |
| **`hsh` `hex` Tool** | `kernel/src/tools.rs:83-141` | **STUB** | Inspects/patches only an isolated 64-byte scratch array (`HexWorkspace`) initialized from `HELLO_LIMITED_HAPP`; ignores arbitrary address arguments and does not re-verify patched `.happ` bytes. |
| **`hsh` `disasm` Tool** | `kernel/src/shell/mod.rs:318-331`, `tools.rs:158` | **STUB** *(in shell)* | `shell/mod.rs` ignores `args` and always disassembles a fixed 16-byte constant `SAMPLE_INSNS`. |
| **`hsh` `kmem` Tool** | `kernel/src/tools.rs:263-282` | **REAL** *(with fixed labels)* | Reads live `CR3` and live Stage 2 PDEs (`0x4000`, `0x4020`) via volatile read; surrounding range summary strings are fixed labels. |
| **`hsh` `why` Tool** | `kernel/src/tools.rs:285-310` | **STUB** | Ignores `target` parameter's actual capabilities/connections (always prints `hello_limited_app`'s `slot[0]=File`, `slot[1]=Endpoint` and fixed `"KillSwitch=ACTIVE | Clearnet/DNS/STUN=DROPPED"` string regardless of `persona_mgr.killswitch` state). |

---

## 2. Specific Verification Deep Dives

### A. Wi-Fi Toggle
- **Finding:** **STUB**.
- `QuickToggleId::Wifi` calls `PersonaManager::toggle_wifi()` (`kernel/src/persona.rs:212-221`), toggling `settings.wifi_on`. Turning Wi-Fi off sets `settings.vpn_on = false`, `settings.tor_on = false`, and updates `PersonaManager.killswitch`, but:
  1. There is no Wi-Fi NIC or 802.11 driver anywhere in `kernel/src/drivers/`.
  2. Neither physical `e1000` nor `smol_stack` observes `wifi_on`.
  3. `tests/test_gui_milestone.sh` never tests `QuickToggleId::Wifi` at all.

### B. Tor / Arti Routing
- **Finding:** **STUB**.
- As documented verbatim in `kernel/src/net/arti_tor.rs:4-6`, full `arti-client` awaits a complete Rust `std` port. Currently `ArtiTorController::toggle()` (`arti_tor.rs:38-41`) updates `enabled: bool` and increments `circuit_epoch`, and `allocate_isolated_stream()` computes a SHA-256 token. No Tor directory/relay handshake, SOCKS5 port, DNS-over-Tor resolver, or packet forwarding exists, and GUI/Shell toggles do not drive live `smoltcp`/`e1000` frames.

### C. Kernel Kill Switch
- **Finding:** **REAL in isolated boot tests (`smol_stack.rs`, `wire_leak_probe.rs`), STUB from GUI/Quick-Settings/Shell**.
- `KernelKillSwitch::check_egress()` works cleanly when wired to `KillSwitchEthernetPhy` (`test_net.sh`) and `wire_leak_probe.rs` (`test_leak_audit.sh`).
- However, `PersonaManager` instantiates a separate private `killswitch: KernelKillSwitch` (`persona.rs:66`). Toggling VPN, Tor, or Wi-Fi in Quick Settings or `hsh` mutates only that UI-local struct; no global/kernel netfilter/NIC TX gate reads `PersonaManager.killswitch`, nor does `hsh why` check `persona_mgr.killswitch.packets_dropped` or tunnel flags.

### D. Signed `.happ` Verification (Specifically Patched Header Rejection)
- **Finding:** **PARTIAL / BROKEN ON PATCHED HEADERS**.
- Inspecting `tools/sign_happ.py:167` and `kernel/src/app_loader.rs:89-123` (`verify_and_inspect_happ` and `verify_and_inspect_compositor_happ`):
  1. **Signature coverage boundary:** Ed25519 signs ONLY `bundle[112 .. 112 + manifest_len + payload_len]` (`CapabilityManifest || ELF payload`). The 112-byte header `[0..112]` (`magic`, `version`, `flags`, `manifest_len`, `payload_len`, `pubkey`, `signature`) is **not part of the signed message**.
  2. **Header fields checked vs unchecked:**
     - `magic` (`[0..4]`): checked `== b"HAPP"`.
     - `version` (`[4..6]`): checked `== 1`.
     - **`flags` (`[6..8]`): BROKEN — checked only `(flags & 0x01) == 0` (`app_loader.rs:105` & `:209`).** Any attacker patching bits `1..15` (e.g., setting `flags = 0x0003` or `0xFF01`) **bypasses both header checks and Ed25519 signature verification cleanly**!
     - `manifest_len` (`[8..12]`): checked `== 64`.
     - `payload_len` (`[12..16]`): changing `payload_len` changes the signed slice length -> caught by `InvalidSignature` (if smaller within `bundle.len()`) or `BadHeader` (if larger than `bundle.len()`).
     - `total_expected <= bundle.len()` (`app_loader.rs:102`): uses `<=` instead of `==`, silently ignoring appended unauthenticated bytes at the end of a `.happ` file.
     - `pubkey` (`[16..48]`) & `signature` (`[48..112]`): verified against hardcoded `TRUSTED_APP_SIGNING_PUBKEY` via `verify_strict`.
  3. **Missing Test Proof:** Neither `kernel/src/app_loader.rs`, `tests/test_gui_milestone.sh`, nor `host_audit/src/lib.rs` contains any negative test that takes a validly signed `HELLO_LIMITED_HAPP`, patches bytes in its header (`magic`, `version`, `flags` low/high bits, `manifest_len`, `payload_len`, `pubkey`, appended bytes) or manifest, and asserts rejection!

### E. Camera / Mic Denial
- **Finding:** **REAL (capability & UI enforcement verified)** with minor coverage gaps.
- `app_loader.rs:145`: `.happ` manifests with `allow_camera != 0` or `allow_mic != 0` are rejected (`OverPrivilegedManifest`, proven by `OVERPRIV_TEST_HAPP` in `test_gui_milestone.sh`).
- `syscall.rs:183-192` + `hello_app/src/main.rs:46`: Ring 3 call to `hunt_request_sensor(1)` triggers `SYS_SENSOR_OPEN`, fails missing `IOPort` READ check in slot 3, and receives `-13 (EACCES)` (`[USER-RING3] Camera access properly DENIED (EACCES)`).
- `trusted_input.rs:98-99` + `persona.rs:229`: GUI sensor toggle clicks fail (`gui/mod.rs:92` proves `Camera`).
- **Remaining Gaps:** Neither `hello_app` nor `gui/mod.rs` tests Mic (`sensor_id = 2` / `QuickToggleId::Mic`) specifically, `SYS_SENSOR_OPEN` ignores `arg0` (`sensor_id`), and `privacy.rs` blocks simulated boot probes (`test_drivers.sh`) rather than live UVC/Audio DMA hardware.

### F. Coarse Clock
- **Finding:** **STUB / BROKEN IN GUI & `SYS_TIME`** (REAL unit helper only in `identity.rs`).
- `kernel/src/gui/mod.rs:31` calls `persona.persona_coarse_clock_ms(1_764_800_000_000)` using a hardcoded literal constant (`1_764_800_000_000`), completely ignoring CMOS RTC (`drivers/rtc.rs`) and `interrupts::TIMER_TICKS`.
- `persona_coarse_clock_ms()` (`persona.rs:165-171`) quantizes offsets (`-14400s`, `+3600s`, `0s`) **with zero CSPRNG jitter** (`identity.rs::CoarseJitteredClock` is never called by `PersonaManager` or `syscall.rs`).
- `SYS_TIME` (`syscall.rs:175`) returns that static cached `coarse_clock_ms` frozen at process launch, so repeated `clock_gettime()` calls inside Ring 3 apps never advance and carry zero jitter.
- `CR4.TSD` is `0`, meaning unprivileged Ring 3 code can bypass coarse clocks via raw `RDTSC` / `RDTSCP`.

---

## 3. Identified Risks (Prioritized)

1. **[CRITICAL] Signed `.happ` Header `flags` & Trailing-Byte Forgery + Zero Patched-Header Tests** (`app_loader.rs:102-107, 209`): Patching `flags` bits `1..15` (`flags = 0x0003`) or appending trailing payload bytes passes verification undetected; no runtime/host regression test mutates header bytes of a signed `.happ`.
2. **[HIGH] Disconnected GUI/Shell Kill Switch & No Tor/Wi-Fi Enforcement** (`persona.rs`, `arti_tor.rs`, `net/mod.rs`): Quick-Settings VPN/Tor/Wi-Fi toggles mutate local state structs cleanly while actual packet transmission (`smol_stack` / `e1000`) is decoupled, creating false assurance if real sockets/interfaces are attached later.
3. **[HIGH] Frozen / Unjittered `SYS_TIME` & Unprotected Ring 3 `RDTSC`** (`gui/mod.rs:31`, `persona.rs:165`, `syscall.rs:175`): Apps see frozen constant time (`1764785600s`) ignoring real RTC/APIC ticks, missing jitter, and allowing high-res Ring 3 `RDTSC`.
4. **[HIGH] Invisible Text Console Fallback Under Active Graphics Mode** (`gui/compositor.rs:76`, `framebuffer.rs:112`): When Watchdog exhausts restarts in `gui-hold`, writing to `0xB8000` leaves Bochs VBE DISPI LFB active, hiding the fallback console from the monitor, and lacks an interactive text shell fallback loop.
5. **[MEDIUM] Broken Interactive PS/2 Typing (`Shift`, Uppercase & Symbols Missing)** (`drivers/ps2.rs:76`): Interactive `hsh` users cannot type `$`, `"`, `&`, `|`, `_`, or uppercase characters (`Anon-Tor`, `Work-WG`), preventing live testing of shell scripting and persona commands over keyboard.
6. **[MEDIUM] Unbounded `sas_armed` Latch & Unchecked `SYS_SENSOR_OPEN` `arg0`** (`trusted_input.rs:50`, `syscall.rs:183`): SAS never resets after a toggle or timeout; `SYS_SENSOR_OPEN` does not check `sensor_id` (`1` vs `2`) or verify Mic denial independently.
7. **[LOW] Stub Shell Forensics Tools & Unbacked Job Control (`disasm`, `hex`, `why`, `&`)** (`tools.rs`, `shell/mod.rs`): `why` prints hardcoded capability/route summaries independent of target/`PersonaManager.killswitch`; `disasm`/`hex` ignore target address arguments; `&` jobs never run.
8. **[LOW] Dual GUI Maintenance Divergence (`ui-classic` vs Ring 3 `compositor_svc`)**: Keeping two full rendering paths risks layout/feature drift until the Ring 3 compositor completes all G10 items.

---

## 4. Proposed Fix Order (Incremental & Gate-Verified)

1. **P0 — Fix Signed `.happ` Header Integrity & Add Patched-Header Rejection Tests (`app_loader.rs`, `sign_happ.py`, `host_audit/`, `test_gui_milestone.sh`)**
   - Enforce exact `flags == 0x0001`, exact `total_expected == bundle.len()` (no unauthenticated trailing bytes), and sign `(header[0..16] || manifest || payload)` or validate/hash the full header explicitly.
   - Add automated negative tests flipping bytes across `magic`, `version`, `flags` (low & high bits), `manifest_len`, `payload_len`, `pubkey`, `signature`, `manifest`, and appended tail bytes on real signed `.happ` bundles (`hello_app.happ` & `compositor_svc.happ`), requiring strict rejection.
2. **P0 — Wire Real RTC + Monotonic Ticks + CSPRNG Jitter into `SYS_TIME` & Enforce `CR4.TSD`** (`drivers/rtc.rs`, `persona.rs`, `syscall.rs`, `gui/mod.rs`)
   - Compute real boot base time from CMOS RTC (`read_rtc_time`) + advancing Local APIC tick delta (`TIMER_TICKS`), feed through `CoarseJitteredClock` with CSPRNG jitter per `SYS_TIME` call, and set `CR4.TSD = 1` before `iretq` to Ring 3 so unprivileged `RDTSC` traps safely via `#GP` fault isolation.
   - Test monotonic coarse advancement + per-persona offset + jitter bounds + Ring 3 `RDTSC` denial.
3. **P1 — Wire Global Atomic Kernel Kill Switch & Honesty Labels Across GUI / Shell / NIC TX** (`net/killswitch.rs`, `persona.rs`, `tools.rs`, `smol_stack.rs`, `e1000.rs`)
   - Share a single atomic/synchronized kernel `KernelKillSwitch` + `ArtiTorController` state across `PersonaManager`, `hsh` (`tor`/`vpn`/`why`), and the `e1000`/`smol_stack` egress gate so GUI/Shell toggles actually block/allow live packet TX.
   - Clearly display Wi-Fi/Bluetooth/Tor simulation state until real 802.11/userland `arti` drivers land (no misleading "CONNECTED" UI when unimplemented), and add explicit `QuickToggleId::Wifi`/`Bluetooth` & `Mic` denial tests.
4. **P1 — Make Text Console Fallback Actually Visible & Interactive + Complete PS/2 Shift/Symbols** (`drivers/ps2.rs`, `drivers/framebuffer.rs`, `gui/compositor.rs`, `gui/mod.rs`)
   - On Watchdog exhaustion or `fb.base == 0`, render text console fallback cleanly (disable Bochs VBE DISPI back to VGA 80×25 text mode via `vbe_write(ENABLE, 0)` OR render an in-kernel monospace text console onto `fb.base` and enter a minimal fallback `hsh` read-eval loop).
   - Add Left/Right Shift + CapsLock state tracking in `drivers/ps2.rs` covering full printable ASCII (`$`, `"`, `&`, `_`, uppercase) + auto-disarm SAS after executing a sensitive toggle or timeout.
5. **P2 — Wire `hsh` Tools (`why`, `hex`, `disasm`) to Live Kernel State & Real Target Addresses + Run Performance/G10 Regression Gate**
   - Update `run_why` to inspect actual `app_loader` / `PersonaManager` capabilities, active kill switch counters, and per-target identities; allow bounded safe inspection in `hex`/`disasm`.
   - Re-verify `just test-gui`, `just test-gui-classic`, `just test-perf` (`<1s` boot, `<1MB` kernel, `<50MB` ISO), `just test-repro`, and full `just test-all`.
