# Hunt OS Justfile

default: build

# Build kernel image
build:
	make build

# Run kernel in QEMU
run:
	make run

# Run automated custom bootloader test suite
test-custom:
	make test-custom

# Run automated Multiboot test suite
test:
	make test

# Clean build artifacts
clean:
	make clean
