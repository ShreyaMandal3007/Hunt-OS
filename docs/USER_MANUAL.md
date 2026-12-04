# Hunt OS — User Manual

Welcome to **Hunt OS**, a minimal capability-enforced, privacy-first operating system engineered for compartmentalized daily computing, Tor/WireGuard routing isolation, and tamper-evident hardware assurance.

---

## 1. Verifying & Preparing Boot Media

Always verify cryptographic hashes and RFC 8032 Ed25519 signatures before flashing or booting an image:

```bash
# Build base artifacts & signed release directory
just build
make sign-release

# Verify SHA256SUMS + detached ISO & USB image signatures
python3 tools/sign_release.py verify --release-dir target/release
```

### Booting via USB (Bare Metal Intel / AMD / Laptop — Legacy BIOS / CSM)
Write the signed raw USB image to your physical flash drive (replace `/dev/sdX` carefully):
```bash
sudo dd if=target/release/hunt-os-usb-raw.img of=/dev/sdX bs=4M status=progress conv=fsync
```
> **Note:** On UEFI-only systems, enable Legacy/CSM boot to run the full OS image (`hunt-os-usb-raw.img` / `hunt-os-base-no-tor.iso`). See `docs/HARDWARE_TEST_LOG.md` for verified board notes and pre-boot findings.

### Booting in VMs (QEMU / VirtualBox / VMware)
- **QEMU CLI / GUI Desktop**:
  ```bash
  just run       # Headless verification mode
  just run-gui   # Interactive 1024x768x32 Bochs VBE graphical desktop
  ```
- **VirtualBox / VMware**: Attach `target/release/hunt-os-base-no-tor.iso` as an IDE CD-ROM (`Boot -> Optical`) with BIOS firmware and `e1000` (`82540EM`) networking.

---

## 2. Cryptographic Boot, Plausible Deniability & Personas

1. **Tamper-Evident Boot Fingerprint**: On every boot, Hunt OS hashes the active kernel binary in RAM using NIST SHA-256 and displays a `4x4` hexadecimal + VGA color-grid fingerprint. If even 1 byte changes unexpectedly, the grid visibly shifts.
2. **Real vs. Decoy Volume Unlock (Duress Boot)**:
   - Unlocking with your standard passphrase mounts the encrypted **Real** LFS volume and real keys.
   - Entering your **Duress** passphrase deterministically derives keys for an indistinguishable **Decoy** filesystem volume with zero forensic error difference.
3. **Shamir Split Recovery**: Storage keys can be partitioned into threshold shares (`shamir.rs`) for multi-location backup without single-point compromise.

### Personas (`Anon-Tor`, `Work-WG`, `Research`)
Use Persona switching to isolate activities across distinct virtual identities:
- **`Anon-Tor`**: Routes all traffic through stream-isolated `Arti/Tor` circuits with jittered UTC coarse clock offset and anonymous VFS root.
- **`Work-WG`**: Routes solely through encrypted `WireGuard` Noise tunnel with isolated WireGuard persona directory.
- **`Research`**: Ephemeral RAM-only workspace; switching away or closing triggers immediate cryptographic key and content wipe.

> **Fail-Closed Kernel Kill Switch**: If your active Tor circuit or WireGuard tunnel drops mid-session, Hunt OS drops 100% of packets for that identity in the kernel — plaintext IP/DNS leaks cannot bypass the switch.

---

## 3. Desktop Compositor, Trusted Input & Quick Settings

- **Master-Stack Tiling Window Manager**: Automatically arranges Terminal, `.happ` applications, and telemetry windows into non-overlapping tiles below a kernel-owned top bar (`1024x768x32`).
- **Tamper-Evident Privacy Indicator**: Located in the top-right screen perimeter:
  - **GREEN**: Camera & Microphone capabilities locked offline (`EACCES`).
  - **RED**: Sensor actively streaming (no Ring 3 window may draw over this perimeter).
- **Trusted Input Path (Hardware SAS)**: Press **`Ctrl+Alt+Home`** to enter the kernel-exclusive Secure Attention Sequence before toggling **Wi-Fi**, **Bluetooth**, **VPN (WireGuard)**, **Tor**, **Camera**, or **Mic** in Quick Settings. Unprivileged background events are dropped cleanly.

---

## 4. Hunt Shell (`hsh`) & Built-In Security Tools

Hunt Shell provides command history, tab completion (e.g. `dis<TAB>` -> `disasm`), pipelines (`|`), job control, ANSI colors, and lightweight scripting.

### Built-In Forensics & Inspection Commands
- `hex <addr> <len>` — Read-only hex + ASCII dump of permitted buffers/images.
- `disasm <addr> <len>` — Built-in `x86_64` instruction decoder (`REX`, `MOV`, `SYSCALL`, `INT3`, `HLT`, `RET`).
- `kmem` — Inspect read-only kernel memory layout summaries (`0x100000` code, `0x00800000` user arena, E820).
- `why <target>` — Explain **origin**, **granted capabilities**, and **active Tor/WireGuard connections** for any task, binary, or network identity.

---

## 5. Emergency Wipe, TPM & Anomaly Monitoring

- **Dead-Man's Switch**: Triggering the hardware panic hotkey or removing the bound USB security token immediately zeroes sensitive RAM keys (`scrub_sensitive_ram_keys`).
- **TPM Measured Boot**: When firmware TPM 2.0 is enabled (`docs/TPM_FIRMWARE.md`), disk key unsealing binds to boot PCR measurements and refuses decryption if measurements deviate.
- **Ring 3 Anomaly Detector**: A confined int8 quantized LSTM + n-gram daemon observes anonymized syscall patterns and logs alerts in **flag-only, never-kill** mode without holding task termination privileges.
