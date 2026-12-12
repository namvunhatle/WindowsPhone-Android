# SPDX-License-Identifier: GPL-3.0-or-later
# Needs clang and lld. `make test` additionally needs qemu-user (or qemu-user-static).
CC      = clang
BUILD   := build
QEMU_ARM     = $(shell command -v qemu-arm-static || command -v qemu-arm)
QEMU_AARCH64 = $(shell command -v qemu-aarch64-static || command -v qemu-aarch64)
COMMON  := -O2 -ffreestanding -nostdlib -static -fno-stack-protector -fno-pic -fuse-ld=lld -Wall -Wextra

all: $(BUILD)/probe $(BUILD)/hello-armv7

# Same probe as static-pie (ET_DYN, no relocations) for Termux, whose exec wrapper rejects ET_EXEC.
$(BUILD)/probe-pie: probe.c | $(BUILD)
	$(CC) --target=aarch64-linux-gnu -O2 -ffreestanding -nostdlib -fno-stack-protector -fPIE -pie -fuse-ld=lld -Wall -Wextra -Wl,-z,norelro -Wl,--no-dynamic-linker $< -o $@

# Linked high so the low 4 GiB stays free for a 32-bit guest.
$(BUILD)/probe: probe.c | $(BUILD)
	$(CC) --target=aarch64-linux-gnu $(COMMON) -Wl,--image-base=0x7f00000000 -Wl,-z,norelro $< -o $@

$(BUILD)/hello-armv7: hello-armv7.c | $(BUILD)
	$(CC) --target=armv7-linux-gnueabihf -mthumb $(COMMON) $< -o $@

$(BUILD):
	mkdir -p $@

# Host-side check that both binaries build and behave; seccomp/ptrace results under qemu are meaningless.
test: all
	$(QEMU_ARM) $(BUILD)/hello-armv7; test $$? -eq 42
	$(QEMU_AARCH64) $(BUILD)/probe $(BUILD)/hello-armv7 > $(BUILD)/out.txt
	cat $(BUILD)/out.txt
	grep -q '^probe.done=1$$' $(BUILD)/out.txt

clean:
	rm -rf $(BUILD)

.PHONY: all test clean
