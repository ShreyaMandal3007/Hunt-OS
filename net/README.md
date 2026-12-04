# Network Subsystem (`/net`)

This directory houses the privacy-first network stack for Hunt OS.

## Principles
- Capability-gated network access: No ambient network sockets; processes must hold an explicit Network Capability.
- DNS leak prevention: System-wide encrypted DNS (DNS-over-HTTPS / DNS-over-TLS) or direct Onion routing.
- WireGuard / Tor integration: Native tunneling and onion routing at the transport level.
- MAC randomization and fingerprint minimization.

## Implemented Kernel Subsystem (`kernel/src/net/`)
- `smol_stack.rs`: `no_std` `smoltcp v0.11.0` integration (`KillSwitchEthernetPhy`, Ethernet/ARP, IPv4/IPv6, DHCPv4, DNS, UDP, TCP).
- `identity.rs`: Per-app virtual network identities (virtual MAC, IP, route, randomized per-session MAC/hostname, and coarse jittered clocks).
- `killswitch.rs`: Kernel fail-closed egress kill switch dropping all clearnet and tunnel-down packets (`EgressVerdict`).
- `wireguard.rs`: Native `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake and transport using `x25519-dalek 2.0.1`, `chacha20poly1305 0.10.1`, and `blake2 0.10.6`, verified against WireGuard §5.4 reference constants.
- `arti_tor.rs`: Kernel Tor/Arti control plane with one-click toggle and per-app SHA-256 stream isolation tokens (userland Arti daemon awaits Ring 3 `libc-lite`/`std` port).
- `telemetry.rs`: Optional keystroke timing obfuscation (`50 ms` cadence buckets) and bounded live packet viewer ring buffer (`cover_traffic_enabled: false`, deferred post-v1.0).
