# Hunt OS External WireGuard VPS, Outside Leak Audit & Time-Box Schedule

## 1. WireGuard Exit VPS Setup (Cheap VPS Runbook)
To test Hunt OS against an external internet-facing WireGuard exit server on any minimal Ubuntu/Debian VPS (1 vCPU / 512 MB RAM, UDP `:51820`):

1. Provision a Debian/Ubuntu VPS and copy [net/vps/wg0-server.conf.template](../net/vps/wg0-server.conf.template) and [net/vps/setup_wg_vps.sh](../net/vps/setup_wg_vps.sh) to the server.
2. Run `CLIENT_PUBKEY=<hunt_os_pubkey> sudo ./setup_wg_vps.sh` on the VPS. It installs `wireguard-tools`, `nftables`, and `tcpdump`, configures fail-closed forwarding rules on `wg0`, and enables `wg-quick@wg0`.
3. Record packet captures from **outside the VM/client** while browsing or probing from Hunt OS:
   ```bash
   sudo tcpdump -ni <WAN_IFACE> -w target/vps_outside_capture.pcap 'not port 22'
   ```
4. Audit the external capture offline with [net/vps/external_leak_audit.py](../net/vps/external_leak_audit.py):
   ```bash
   python3 net/vps/external_leak_audit.py target/vps_outside_capture.pcap --forbidden-mac 52:54:00:12:34:56
   ```

## 2. Host-Side External Wire Capture & Leak Audit (Automated in QEMU)
Because this build/test environment runs offline without external cloud VPS SSH credentials, automated verification captures raw frames from **outside the VM** on the QEMU host bridge via `-netdev user,id=net0 -device e1000,netdev=net0,mac=52:54:00:12:34:56 -object filter-dump,id=dump0,netdev=net0,file=target/hunt_leak_capture.pcap`:

- **Intel 82540EM (`e1000`) Hardware TX (`kernel/src/drivers/net/e1000.rs`)**: Enables PCI Bus Master + MMIO and transmits Ethernet/IPv4/UDP packets through `KernelKillSwitch` + anti-leak policy in `kernel/src/net/wire_leak_probe.rs`.
- **Verified Outside Leak Probes (`tests/test_leak_audit.sh` / `just test-leak`)**:
  1. **IP Leak**: Direct TCP/UDP clearnet attempt to `1.1.1.1:80` blocked pre-NIC; 0 clearnet frames in host PCAP.
  2. **DNS Leak**: Plaintext `UDP :53` DNS lookup (`8.8.8.8:53`, `dnsleak-probe.invalid`) blocked pre-NIC; 0 port-53 frames in host PCAP.
  3. **WebRTC / STUN Leak**: RFC 5389 STUN Binding Request (`UDP :19302` / `:3478`, magic cookie `0x2112A442`) blocked pre-NIC; 0 STUN frames in host PCAP.
  4. **Encrypted WireGuard Wire Dissection**: Valid `148`-byte Type 1 Handshake Initiation (`mac1` per §5.4.4) and ChaCha20-Poly1305 encrypted Type 4 Transport Data (`UDP :51820`) captured on host PCAP (`tshark` dissects natively as `WireGuard`) using randomized session source MAC rather than QEMU hardware EEPROM MAC `52:54:00:12:34:56`.
  5. **Mid-Transfer Kill Switch**: Subsequent post-kill payload blocked pre-NIC; 0 frames emitted on the wire.

> **Remaining Manual External Step**: Once you spin up your remote VPS over the internet, plug the VPS public IP/public key/PSK into a static WireGuard peer config, attach QEMU via `-netdev socket` or TAP/SLIRP to reach the VPS, and run `external_leak_audit.py` on the live VPS WAN `tcpdump` capture.

---

## 3. Fixed Time-Box Schedule: WireGuard & Tor/Arti (4 Weeks Hard Cap)

To prevent networking/Tor runtime porting from stalling kernel & OS security milestones indefinitely, WireGuard and Tor are strictly **time-boxed to 4 calendar weeks**:

| Time-Box Window | Fixed Duration | Scope & Deliverables | Hard Exit / Cutover Criterion (Do Not Slip) |
|---|---|---|---|
| **WireGuard External & NIC RX** | **Weeks 1–2** (2 weeks) | Wire `e1000` RX ring into `smoltcp` PHY, add WireGuard cookie/rekey timers, connect live over QEMU TAP/user-net to real VPS `wg0`, and run WAN IP/DNS/WebRTC leak tests (`ipleak.net` / `tcpdump`). | At end of Week 2, if bidirectional VPS WAN routing still has unresolved edge cases, freeze at verified kernel `Noise_IKpsk2` + `e1000` TX + Kill Switch and defer WAN multi-peer roaming to `v0.2`. |
| **Tor / Arti Userland Port** | **Weeks 3–4** (2 weeks) | Port minimal `libc-lite` / `std` shim (sockets, clocks, threads, CSPRNG) needed to run `arti-client` in Ring 3 with per-app SOCKS5 stream isolation and one-click toggle. | At end of Week 4, if `arti-client` `async`/TLS runtime dependencies overrun the budget, freeze the kernel `ArtiTorController` stream-isolation gate and route Ring 3 apps through an external hardware/gateway Tor isolator until `post-v1.0`. |
| **Cover Traffic & Padding** | **Post-v1.0** | Constant-rate cover traffic & Tor/WireGuard packet padding. | Explicitly out of scope for the 4-week v1.0 milestone (`LivePacketViewer` tracks deferral). |
