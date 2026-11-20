# Hunt OS Justfile

default: build

# Build kernel image
build:
	make build

# Build UEFI ESP image
uefi:
	make uefi

# Run custom BIOS kernel in QEMU
run:
	make run

# Run UEFI image in QEMU with OVMF
run-uefi:
	make run-uefi

# Run automated custom BIOS bootloader test suite
test-custom:
	make test-custom

# Run automated UEFI boot test in headless QEMU
test-uefi:
	make test-uefi

# Run Limine fallback compilation test
test-limine:
	make test-limine

# Run automated Multiboot legacy test suite
test-legacy:
	make test

# Run all automated test suites
test:
	make test-all

# Clean build artifacts
clean:
	make clean
