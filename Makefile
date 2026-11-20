CARGO ?= /home/smileyface/.rustup/toolchains/nightly-2024-11-01-x86_64-unknown-linux-gnu/bin/cargo
CARGO_HOME ?= $(CURDIR)/.cargo-cache
NASM ?= nasm
LD ?= ld
OBJCOPY ?= objcopy
QEMU ?= qemu-system-x86_64

TARGET_DIR := target
KERNEL_ELF := $(TARGET_DIR)/hunt_os.bin
KERNEL_ELF32 := $(TARGET_DIR)/hunt_os32.bin
BOOT_OBJ := $(TARGET_DIR)/boot.o
RUST_LIB := $(TARGET_DIR)/x86_64-unknown-none/debug/libhunt_kernel.a

STAGE1_BIN := $(TARGET_DIR)/stage1.bin
STAGE2_BIN := $(TARGET_DIR)/stage2.bin
DISK_IMG := $(TARGET_DIR)/disk.img

.PHONY: all build run test test-custom clean disk

all: build disk

$(STAGE1_BIN): src/boot/stage1.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE1_BIN) src/boot/stage1.asm

$(STAGE2_BIN): src/boot/stage2.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE2_BIN) src/boot/stage2.asm

$(DISK_IMG): $(STAGE1_BIN) $(STAGE2_BIN)
	cat $(STAGE1_BIN) $(STAGE2_BIN) > $(DISK_IMG)

disk: $(DISK_IMG)

test-custom: disk
	@chmod +x tests/test_commit1.sh tests/test_commit2.sh tests/test_commit3.sh
	@./tests/test_commit1.sh
	@./tests/test_commit2.sh
	@./tests/test_commit3.sh

$(TARGET_DIR):
	mkdir -p $(TARGET_DIR)

$(BOOT_OBJ): src/boot/boot.asm | $(TARGET_DIR)
	$(NASM) -f elf64 -o $(BOOT_OBJ) src/boot/boot.asm

$(RUST_LIB): Cargo.toml rust-toolchain.toml src/lib.rs
	CARGO_HOME=$(CARGO_HOME) $(CARGO) build --target x86_64-unknown-none

$(KERNEL_ELF): $(BOOT_OBJ) $(RUST_LIB) linker.ld
	$(LD) -n -T linker.ld -o $(KERNEL_ELF) $(BOOT_OBJ) $(RUST_LIB)

$(KERNEL_ELF32): $(KERNEL_ELF)
	$(OBJCOPY) -O elf32-i386 $(KERNEL_ELF) $(KERNEL_ELF32)

build: $(KERNEL_ELF32)

run: build
	$(QEMU) -kernel $(KERNEL_ELF32) -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04

test: build
	@chmod +x tests/test_step1.sh
	@./tests/test_step1.sh

clean:
	rm -rf $(TARGET_DIR) $(CARGO_HOME)
