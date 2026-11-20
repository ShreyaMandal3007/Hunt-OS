# Network Subsystem (`/net`)

This directory houses the privacy-first network stack for Hunt OS.

## Principles
- Capability-gated network access: No ambient network sockets; processes must hold an explicit Network Capability.
- DNS leak prevention: System-wide encrypted DNS (DNS-over-HTTPS / DNS-over-TLS) or direct Onion routing.
- WireGuard / Tor integration: Native tunneling and onion routing at the transport level.
- MAC randomization and fingerprint minimization.
