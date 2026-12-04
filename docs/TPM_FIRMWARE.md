# Hunt OS Hardware / Firmware TPM 2.0 & swtpm Enablement Guide

## 1. Local Environment Finding
- Physical UEFI firmware (`TPM 2.0 Discrete` / `Intel PTT` / `AMD fTPM`) is motherboard-level configuration outside this Linux sandbox/QEMU container.
- `swtpm` (software TPM 2.0 emulator daemon) is not installed on this host (`which swtpm` returned absent).
- Therefore, in headless QEMU without `-tpmdev`, [kernel/src/crypto/tpm.rs](../kernel/src/crypto/tpm.rs) reads `TPM_DID_VID` (`0xFED4_0F00`) returning `0xFFFF_FFFF` and falls back transparently to kernel measured-PCR policy testing (`PCR[0]`, `PCR[4]`, `PCR[7]`).

## 2. Enabling TPM 2.0 in Real Motherboard Firmware (Bare-Metal)
Before booting Hunt OS on physical hardware:
1. Reboot into UEFI Setup (`F1` / `F2` / `Del`).
2. Navigate to **Security -> Security Chip / Trusted Computing**:
   - Set **TPM State** = `Enabled`
   - Set **Security Chip Type** = `TPM 2.0` (`Discrete TPM` preferred; `Intel PTT` / `AMD fTPM` supported over TIS/CRB `0xFED4_0000`).
3. Clear stale ownership if migrating keys, then save and reboot (`F10`).
4. Confirm Hunt OS serial/terminal logs: `[TPM] Hardware TPM 2.0 TIS/CRB detected @ 0xFED40000`.

## 3. Running QEMU with `swtpm` TPM 2.0 Emulator (`make run-tpm`)
Once `swtpm` (`swtpm-tools`) is installed on your Linux workstation:
```bash
mkdir -p /tmp/hunt_swtpm
swtpm socket --tpm2 --tpmstate dir=/tmp/hunt_swtpm \
    --ctrl type=unixio,path=/tmp/hunt_swtpm/swtpm-sock &
make run-tpm
```
`run-tpm` launches QEMU attached to `/tmp/hunt_swtpm/swtpm-sock` via `-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0`.
