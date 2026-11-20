# Hunt OS Threat Model & Security Architecture

**Status**: Draft v0.1  
**Target Architecture**: Bare-metal x86_64  
**Classification**: System Specification  

---

## 1. System Vision & Objectives

Hunt OS is a capability-based, privacy-first operating system designed for x86_64 architectures. The system rejects ambient authority (such as POSIX superuser/root UID 0) and enforces strict hardware and cryptographic boundaries between the microkernel, device drivers, network subsystems, and userland applications.

### Core Security Tenets
1. **Zero Ambient Authority**: Every resource access (memory frame, I/O port, IPC channel, network transmission) requires an explicit, unforgeable capability token.
2. **Memory Safety & Verified Toolchain**: Built on Rust nightly `no_std` with strict `unsafe` audits and pinned dependencies.
3. **Defense-in-Depth Hardware Isolation**: Hardware enforcement via x86_64 4-level paging, NX bit, SMEP, SMAP, and IOMMU (VT-d/AMD-Vi).
4. **Tamper-Evident Boot**: Visual cryptographic fingerprinting (4x4 color grid derived from SHA-256 kernel digest) to detect Evil Maid and boot-image manipulation.
5. **Audited Cryptography Only**: Strict prohibition of proprietary/custom cryptographic algorithms (Rule 6). Verification against official NIST/RFC test vectors on startup.

---

## 2. Attacker Profiles & Threat Vectors

### Attacker Profile A: Malicious Userland Application
- **Capabilities**: Executes arbitrary x86_64 Ring 3 code; can issue arbitrary syscalls; can attempt memory corruption, race conditions, or microarchitectural side-channel attacks (e.g., Spectre, Meltdown, MDS, L1TF).
- **Goal**: Escalate to Ring 0, access unmapped physical memory, forge capabilities, or spy on other processes.
- **Mitigation**:
  - Strict capability space isolation (CSpace).
  - Ring 3 / Ring 0 separation via Intel SDM Vol. 3A Chapter 5 segment privilege checks and `syscall`/`sysret` boundary.
  - Page-table level protections: User/Supervisor bit (`U/S = 0` for kernel pages), No-Execute bit (`NX = 1` for data), SMEP (`CR4.SMEP = 1`), and SMAP (`CR4.SMAP = 1`).
  - Kernel red zone disabled (`"disable-redzone": true`) to prevent asynchronous interrupt stack clobbering.

### Attacker Profile B: Compromised Device Driver or Malicious Hardware (DMA)
- **Capabilities**: Compromised device driver code or malicious peripheral on the PCIe bus attempting Direct Memory Access (DMA) to read/write kernel memory.
- **Goal**: Bypass CPU MMU and read secret cryptographic keys or tamper with kernel page tables.
- **Mitigation**:
  - Device drivers run in isolated Ring 3 domains or restricted Ring 0 modules without ambient physical address access.
  - IOMMU (Intel VT-d / AMD-Vi) programmed to restrict peripheral DMA strictly to explicitly assigned frame buffers.

### Attacker Profile C: Network Adversary (Passive / Active)
- **Capabilities**: Intercepts, modifies, reorders, or replays packets on the local network (Wi-Fi, Ethernet) or upstream ISP; performs DNS hijacking and metadata traffic analysis.
- **Goal**: Unmask user identity, correlate browsing patterns, compromise communications, or inject malicious updates.
- **Mitigation**:
  - No ambient network socket creation. Applications must hold an explicit Network Capability.
  - Encapsulated network transport by default: WireGuard (encrypted point-to-point tunnels) and Tor (multi-hop onion routing).
  - MAC address randomization on every link renegotiation.
  - Elimination of plaintext DNS leaks.

### Attacker Profile D: Physical Attacker (Cold Boot / Evil Maid)
- **Capabilities**: Temporary physical access to the device (e.g., unattended laptop). Can attempt DRAM cold-boot attacks or modify bootloader/kernel on persistent storage.
- **Goal**: Extract cryptographic keys from retained DRAM capacitance, or install a malicious kernel.
- **Mitigation**:
  - Tamper-evident boot: Visual 4x4 color-grid fingerprint displayed on COM1 and VGA before user secrets are unlocked.
  - Memory zeroization on deallocation and shutdown using `zeroize`.

---

## 3. Cryptographic & Verification Architecture

- **Hashing Engine**: `sha2 = "0.10.8"` pinned with `force-soft` (no SSE/AVX dependency in bare-metal stage).
- **Test Vectors**: NIST FIPS 180-4 test vectors (empty string, "abc", multi-block string) verified synchronously upon kernel entry prior to running subsystem code.
- **Boot Visualizer**: 4x4 character/color grid computed from the 32-byte SHA-256 digest of the running kernel memory image.

---

## 4. Key Architectural Decisions Needed

The following architectural questions require user confirmation before proceeding with subsequent implementation phases:

### [DECISION NEEDED - TM-1] Cold Boot RAM Protection
- **Option 1 (Recommended)**: Explicit memory zeroing (`zeroize`) of all physical user and dynamic pool frames during OS shutdown (ACPI S5 / reboot) and process teardown.
- **Option 2**: Configure hardware full-memory encryption (Intel TME / Total Memory Encryption or AMD TSME) during early boot if supported by CPUID, halting boot if unavailable.
- **Option 3**: Ephemeral session key wrapping for page cache with fast in-memory key disposal on tamper signal.

### [DECISION NEEDED - TM-2] Simultaneous Multithreading (SMT / Hyper-Threading)
- **Option 1 (Recommended)**: Provide a boot parameter (`hunt.nosmt=1`, enabled by default) that parks or disables hyperthreads to prevent cross-thread cache and port side channels (e.g., PortSmash, MDS, L1TF).
- **Option 2**: Implement core scheduling in the capability scheduler to guarantee that sibling hyperthreads always run threads belonging to the same capability domain.

### [DECISION NEEDED - TM-3] Hardware IOMMU / VT-d Enforcement Policy
- **Option 1 (Strict)**: If Intel VT-d (DMAR ACPI table) or AMD-Vi is absent or disabled in BIOS, boot halts immediately with an error to preserve DMA isolation guarantees.
- **Option 2 (Permissive with Warning)**: Boot continues in a degraded "untrusted hardware" mode with a red visualizer warning on VGA and COM1.

### [DECISION NEEDED - TM-4] TPM 2.0 PCR Integration
- **Option 1 (Recommended - Self-Contained)**: Rely on the standalone SHA-256 4x4 visualizer grid displayed directly to the human user, keeping Hunt OS free of closed-source vendor TPM/firmware dependencies.
- **Option 2 (Hybrid Measured Boot)**: Extend TPM 2.0 PCR[7] and PCR[8] with the kernel SHA-256 digest in addition to displaying the visualizer grid.
