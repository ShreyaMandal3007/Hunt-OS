# Hunt OS — Published Release Hashes & Signature Verification

All official Hunt OS release builds are **bit-identical** across clean independent builds (verified automatically in CI via `just test-repro`) and signed using RFC 8032 **Ed25519** (`tools/sign_release.py`).

---

## 1. Reproducible Reference Build Hashes (`SOURCE_DATE_EPOCH=1733270400`)

Observed across two independent clean builds (`make clean && make iso`) on `nightly-2024-11-01` (`x86_64-hunt.json` + `--remap-path-prefix`):

```text
8852f1bbdbafcbfd593fb2c785700fbdde6b793afb2eb653b3fdfd5f9ced08b2  anomaly_service.happ
c0d96e6f91586439c3db374a8c62b61f5d79b071fa30251c49224a13d726ec71  hello_app.happ
598551f6c79ef5ab5352e786b1af3916556100f61e5198ede8be3d455e83eb94  hunt-os-base-no-tor.iso
82b62fe74fec6bdd5f1b65d4f3967f9209a36cfd5be148e6dc32a327f620535c  hunt-os-usb-raw.img
2c7afe7f7089652e41c9c7ad87ccea637b513920522e42a96fcf469698680cf0  hunt_kernel_stripped.elf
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
