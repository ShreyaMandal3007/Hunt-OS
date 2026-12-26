# Hunt OS — Published Release Hashes & Signature Verification

All official Hunt OS release builds are **bit-identical** across clean independent builds (verified automatically in CI via `just test-repro`) and signed using RFC 8032 **Ed25519** (`tools/sign_release.py`).

---

## 1. Reproducible Reference Build Hashes (`SOURCE_DATE_EPOCH=1733270400`)

Observed across two independent clean builds (`make clean && make iso`) on `nightly-2024-11-01` (`x86_64-hunt.json` + `--remap-path-prefix`):

```text
8852f1bbdbafcbfd593fb2c785700fbdde6b793afb2eb653b3fdfd5f9ced08b2  anomaly_service.happ
c0d96e6f91586439c3db374a8c62b61f5d79b071fa30251c49224a13d726ec71  hello_app.happ
fcaf0feeedbb8147c885bf5d799c14b25c11c128ecf0faa33f1d5bd3cd50662c  hunt-os-base-no-tor.iso
a8a2b1e039c491b540b498086a7dd006372216902dedadb608dbfce8dadfcec2  hunt-os-usb-raw.img
cc95c0745fb4f137f0ac0a57a0da9f9a1f42b75bddd80d2ce06ea2da721a5f03  hunt_kernel_stripped.elf
```

### Signed Release Key Scope
- **CI / Developer Verification Public Key** (for reproducing CI artifacts locally):
  - Algorithm: `Ed25519-RFC8032`
  - Key Scope: `ci-dev-deterministic`
  - Public Key (hex): `bee60800276d44cc1c55354ff5b45d25c9ce3992e90ea80bb71be1697ad135d3`
- **Production Offline Releases**: Generate an air-gapped release key via `python3 tools/sign_release.py keygen --out .keys/release_signing.key` and sign with `--key .keys/release_signing.key`. Never commit private `.key` files.

---

## 2. How to Verify Downloaded / Built Release Media

### Automated Verification (Ed25519 + SHA-256)
```bash
python3 tools/sign_release.py verify --release-dir target/release
```

### Manual SHA-256 Verification
```bash
(cd target/release && sha256sum -c SHA256SUMS)
```

### Reproduce Bit-for-Bit Locally
```bash
just test-repro
just test-release
```
