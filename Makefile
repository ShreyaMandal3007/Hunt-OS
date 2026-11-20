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
KERNEL_ELF64 := $(TARGET_DIR)/x86_64-unknown-none/debug/hunt_kernel_elf
KERNEL_PADDED := $(TARGET_DIR)/kernel_padded.bin
DISK_IMG := $(TARGET_DIR)/disk.img

.PHONY: all build run test test-custom clean disk

all: build disk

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

$(STAGE1_BIN): src/boot/stage1.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE1_BIN) src/boot/stage1.asm

$(STAGE2_BIN): src/boot/stage2.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE2_BIN) src/boot/stage2.asm

$(KERNEL_ELF64): Cargo.toml rust-toolchain.toml src/main.rs linker.ld
	CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tlinker.ld" $(CARGO) build --target x86_64-unknown-none --bin hunt_kernel_elf
	objcopy --strip-all $(KERNEL_ELF64) $(TARGET_DIR)/hunt_kernel_stripped.elf

$(KERNEL_PADDED): $(KERNEL_ELF64)
	dd if=/dev/zero of=$(KERNEL_PADDED) bs=512 count=256 2>/dev/null
	dd if=$(TARGET_DIR)/hunt_kernel_stripped.elf of=$(KERNEL_PADDED) conv=notrunc 2>/dev/null

$(DISK_IMG): $(STAGE1_BIN) $(STAGE2_BIN) $(KERNEL_PADDED)
	cat $(STAGE1_BIN) $(STAGE2_BIN) $(KERNEL_PADDED) > $(DISK_IMG)

disk: $(DISK_IMG)

build: $(KERNEL_ELF32) $(DISK_IMG)

run: disk
	$(QEMU) -drive format=raw,file=$(DISK_IMG) -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04

test: build
	@chmod +x tests/test_step1.sh
	@./tests/test_step1.sh

test-custom: disk
	@chmod +x tests/test_commit1.sh tests/test_commit2.sh tests/test_commit3.sh tests/test_commit4.sh
	@./tests/test_commit1.sh
	@./tests/test_commit2.sh
	@./tests/test_commit3.sh
	@./tests/test_commit4.sh

clean:
	rm -rf $(TARGET_DIR) $(CARGO_HOME)
