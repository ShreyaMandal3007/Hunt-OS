#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ ! -d "target/release" ]]; then
    make sign-release
fi

echo "==> Verifying signed release ISO, USB image & SHA256SUMS..."
python3 tools/sign_release.py verify --release-dir target/release

# Tamper rejection checks on isolated copy
TMP_REL=$(mktemp -d)
trap 'rm -rf "${TMP_REL}"' EXIT
cp -r target/release/* "${TMP_REL}/"

python3 -c "
p = '${TMP_REL}/hunt-os-base-no-tor.iso'
b = bytearray(open(p, 'rb').read())
b[-1] ^= 0x01
open(p, 'wb').write(b)
"
if python3 tools/sign_release.py verify --release-dir "${TMP_REL}" 2>/dev/null; then
    echo "FAIL: Tampered ISO was erroneously accepted!"
    exit 1
fi
echo "[OK] Tampered ISO signature & hash rejected cleanly."

cp target/release/hunt-os-base-no-tor.iso "${TMP_REL}/hunt-os-base-no-tor.iso"
python3 -c "
p = '${TMP_REL}/hunt-os-usb-raw.img'
b = bytearray(open(p, 'rb').read())
b[512] ^= 0xFF
open(p, 'wb').write(b)
"
if python3 tools/sign_release.py verify --release-dir "${TMP_REL}" 2>/dev/null; then
    echo "FAIL: Tampered USB raw image was erroneously accepted!"
    exit 1
fi
echo "[OK] Tampered USB raw image signature & hash rejected cleanly."

echo "==> [RELEASE SIGNING PASSED] Signed ISO, USB image & SHA256SUMS verified!"
