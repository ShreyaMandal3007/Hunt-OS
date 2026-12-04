# Hunt OS Justfile
# Supports custom x86_64 target, BIOS MBR, and UEFI

default: build

# Build kernel image, MBR boot sector, and disk image
build:
	make build

# Run custom BIOS kernel in headless QEMU
run:
	make run

# Boot interactively into graphical Bochs LFB desktop (1024x768x32)
run-gui:
	make run-gui

# Run QEMU in debug mode (GDB server listening on :1234, paused waiting for debugger)
debug:
	make debug

# Run Step 0 automated test (verifies 512-byte boot sector, VGA and COM1 serial "Hunt OS")
test:
	make test-step0

# Run Step 1 automated test (verifies GDT, TSS, IST, IDT, #BP exception, Local APIC timer ticks)
test-step1:
	make test-step1

# Run Capability Isolation Adversary test (verifies 6 attack vectors thwarted)
test-capability:
	make test-capability

# Run Driver Subsystem & Security Milestone test (verifies keyboard/mouse work and unknown USB blocked)
test-drivers:
	make test-drivers

# Run Audited Cryptography, RFC/Wycheproof Vectors, CSPRNG & Dudect test
test-crypto:
	make test-crypto

# Run Filesystem, FDE, Shamir & Duress Boot Milestone test (boots Real or Decoy by passphrase)
test-fs:
	make test-fs

# Run Networking, smoltcp, WireGuard, Tor Isolation & Kill Switch Milestone test
test-net:
	make test-net

# Run Outside Host Packet Capture & IP/DNS/WebRTC Leak Audit (e1000 + filter-dump PCAP)
test-leak:
	make test-leak

# Run Compositor GUI, Tiling WM, Shell/Tools, libc-lite Ring 3 & Signed .happ Milestone test
test-gui:
	make test-gui

# Run 100x QEMU Power-Cut LFS crash-consistency test
test-powercut:
	make test-powercut

# Run tamper-evident visualizer test (verifies identical boots and avalanche effect on 1-byte flip)
test-tamper:
	make test-tamper

# Run all automated test suites (Step 0, Step 1 custom stages, UEFI, Limine, Multiboot, Tamper)
test-all:
	make test-all

# Build UEFI ESP image
uefi:
	make uefi

# Run UEFI image in QEMU with OVMF
run-uefi:
	make run-uefi

# Clean build artifacts
clean:
	make clean
