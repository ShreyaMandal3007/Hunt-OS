# Hunt OS Persona Behavior Specification

Each Persona isolates **network routing**, **coarse clock timezone/granularity**, **capability-scoped VFS namespace**, **keystroke timing**, and **quick-settings defaults** inside the kernel (`kernel/src/persona.rs`). Cross-persona file reads return `EACCES`.

| Behavior Dimension | `Anon-Tor` (Default) | `Work-WG` | `Research` (Burner) |
|---|---|---|---|
| **Encrypted Route** | `Tor / Arti` (stream-isolated per app) | `WireGuard` (`Noise_IKpsk2`) | `Tor over WireGuard` |
| **Clearnet Fallback** | Never (Kernel Kill Switch fail-closed) | Never (Kernel Kill Switch fail-closed) | Never (Kernel Kill Switch fail-closed) |
| **Coarse Clock Offset** | `UTC-4` (`-14400 s`), `1000 ms` steps | `UTC+1` (`+3600 s`), `250 ms` steps | `UTC` (`0 s`), `500 ms` steps |
| **VFS Capability Root** | `anon:/vault` (badge `0x0A01`) | `work:/repo` (badge `0x0B02`) | `res:/scratch` (badge `0x0C03`) |
| **Keystroke Obfuscation** | `ON` (`50 ms` cadence buckets) | `OFF` (low-latency dev/coding) | `ON` (`50 ms` cadence buckets) |
| **Shell Command History** | RAM-only (zero disk persistence) | RAM-only (zero disk persistence) | RAM-only (zero disk persistence) |
| **On Persona Exit** | Preserve session VFS capability until logout | Preserve session VFS capability until logout | **Cryptographic wipe on switch out** |
| **Bluetooth / Camera / Mic** | `BT=OFF`, `Cam=LOCKED`, `Mic=LOCKED` | `BT=ON`, `Cam=LOCKED`, `Mic=LOCKED` | `BT=OFF`, `Cam=LOCKED`, `Mic=LOCKED` |

> **Open Decision Needed From User**: Confirm whether `Work-WG` should optionally allow Camera/Mic *with* an explicit per-app SAS confirmation dialog (default remains **DENIED** across all personas unless you explicitly approve a per-call grant policy).
