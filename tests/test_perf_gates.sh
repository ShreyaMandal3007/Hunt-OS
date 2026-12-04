#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

make disk
python3 tools/build_iso.py --disk target/disk.img --out target/hunt_base_no_tor.iso
python3 tools/perf_gates.py
