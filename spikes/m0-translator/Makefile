# SPDX-License-Identifier: GPL-3.0-or-later
# Host build: any C11 compiler. Guest programs need clang (CLANG=) with an ARM target and lld.
# `make test` runs the unit tests and the guest programs; `make bench` compares speed with native.
CC      ?= cc
CLANG   ?= clang
CFLAGS  ?= -O2 -g
BUILD   := build
WARN    := -std=gnu11 -Wall -Wextra -Wshadow
GUEST   := --target=armv7-linux-gnueabi -mthumb -mcpu=cortex-a15 -mfpu=none -mfloat-abi=soft \
           -ffreestanding -fomit-frame-pointer -nostdlib -static -fno-stack-protector -fno-pic -fno-builtin -fuse-ld=lld \
           -Wl,--image-base=0x10000 -Wall -Wextra
LIB     := decode.c exec.c

all: $(BUILD)/m0-run $(BUILD)/test-thumb

$(BUILD)/m0-run: m0-run.c $(LIB) thumb.h | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) m0-run.c $(LIB) -o $@ -lm

$(BUILD)/test-thumb: test-thumb.c $(LIB) thumb.h | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) test-thumb.c $(LIB) -o $@ -lm

# Guest programs: the same workload.h as the host reference, built at several optimisation levels.
$(BUILD)/guest-%: guest.c workload.h | $(BUILD)
	$(CLANG) $(GUEST) -$* $< -o $@

$(BUILD)/native: native.c workload.h | $(BUILD)
	$(CC) -O2 $(WARN) $< -o $@

# The probe's hello program, built the same way as the other guests.
$(BUILD)/hello-armv7: ../m0-probe/hello-armv7.c | $(BUILD)
	$(CLANG) $(GUEST) -O2 $< -o $@

# Speed comparison: the same workload repeated BENCH_REPS times, interpreted and native.
BENCH_REPS ?= 500
$(BUILD)/bench-guest: guest.c workload.h | $(BUILD)
	$(CLANG) $(GUEST) -O2 -DREPS=$(BENCH_REPS) $< -o $@

$(BUILD)/bench-native: native.c workload.h | $(BUILD)
	$(CC) -O2 $(WARN) -DREPS=$(BENCH_REPS) $< -o $@

GUESTS := $(BUILD)/guest-O0 $(BUILD)/guest-O1 $(BUILD)/guest-O2 $(BUILD)/guest-Os

test: all $(GUESTS) $(BUILD)/native $(BUILD)/hello-armv7
	$(BUILD)/test-thumb
	$(BUILD)/native > $(BUILD)/expected.txt
	for g in $(GUESTS); do $(BUILD)/m0-run $$g > $(BUILD)/out.txt && cmp $(BUILD)/out.txt $(BUILD)/expected.txt \
		&& echo "ok: $$g matches native" || exit 1; done
	$(BUILD)/m0-run $(BUILD)/hello-armv7 > $(BUILD)/out.txt; test $$? -eq 42
	echo "hello from armv7" | cmp - $(BUILD)/out.txt && echo "ok: hello-armv7"

bench: $(BUILD)/m0-run $(BUILD)/bench-guest $(BUILD)/bench-native
	./bench.sh $(BUILD)

$(BUILD):
	mkdir -p $@

clean:
	rm -rf $(BUILD)

.PHONY: all test bench clean
