# SPDX-License-Identifier: GPL-3.0-or-later
# M0.4 host test: ARM32 PE program calling NT system calls through the Thumb-2 interpreter.
# Needs a C compiler plus clang and lld (lld-link) for the ARM32 PE images, which are built here, never committed.
CC     ?= cc
CLANG  ?= clang
BUILD  := build
TR     := ../m0-translator
PE     := ../m0-pe
CL     := --target=thumbv7-windows-msvc -O1 -ffreestanding -fno-stack-protector -Wall -Wextra
LINK   := lld-link /machine:arm /nodefaultlib /subsystem:console

$(BUILD)/nt-run: nt-run.c $(TR)/decode.c $(TR)/exec.c $(TR)/thumb.h $(PE)/pe.c $(PE)/pe.h | $(BUILD)
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -I$(TR) -I$(PE) nt-run.c $(TR)/decode.c $(TR)/exec.c $(PE)/pe.c -o $@ -lm

$(BUILD)/pe-info: pe-info.c $(TR)/decode.c $(TR)/exec.c $(TR)/thumb.h $(PE)/pe.c $(PE)/pe.h | $(BUILD)
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -I$(TR) -I$(PE) pe-info.c $(TR)/decode.c $(TR)/exec.c $(PE)/pe.c -o $@ -lm

$(BUILD)/%.obj: %.c | $(BUILD)
	$(CLANG) $(CL) -c $< -o $@

$(BUILD)/ntdll.dll: $(BUILD)/ntdll_stub.obj
	$(LINK) /dll /noentry /base:0x10000000 /out:$@ /implib:$(BUILD)/ntdll.lib $<

$(BUILD)/hello-nt.exe: $(BUILD)/hello-nt.obj $(BUILD)/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ $(BUILD)/hello-nt.obj $(BUILD)/ntdll.lib

test: $(BUILD)/nt-run $(BUILD)/pe-info $(BUILD)/hello-nt.exe
	$(BUILD)/nt-run $(BUILD)/hello-nt.exe > $(BUILD)/out.txt; test $$? -eq 42
	$(BUILD)/pe-info -v $(BUILD)/ntdll.dll | grep -q '^      1  NtWriteFile$$' && echo "ok: pe-info decoded the NtWriteFile stub"
	echo "hello from NT" | cmp - $(BUILD)/out.txt && echo "ok: hello-nt.exe printed through NtWriteFile and exited through NtTerminateProcess"

# Static-pie binaries for an aarch64 Linux/Android device (no libc on the device needed; works from adb shell and Termux).
# Needs aarch64-linux-gnu-gcc. Run `make phone` then see README for pushing and running.
A64CC ?= aarch64-linux-gnu-gcc
A64   := $(BUILD)/aarch64
$(A64)/nt-run: nt-run.c $(TR)/decode.c $(TR)/exec.c $(TR)/thumb.h $(PE)/pe.c $(PE)/pe.h | $(BUILD)
	mkdir -p $(A64)
	$(A64CC) -O2 -std=gnu11 -D_GNU_SOURCE -static-pie -fPIE -Wall -Wextra -I$(TR) -I$(PE) nt-run.c $(TR)/decode.c $(TR)/exec.c $(PE)/pe.c -o $@ -lm
$(A64)/m0-run: $(TR)/m0-run.c $(TR)/decode.c $(TR)/exec.c $(TR)/thumb.h | $(BUILD)
	mkdir -p $(A64)
	$(A64CC) -O2 -std=gnu11 -static-pie -fPIE -Wall -Wextra -I$(TR) $(TR)/m0-run.c $(TR)/decode.c $(TR)/exec.c -o $@ -lm
# Everything to push: the two runners plus the (architecture independent) guest images.
phone: $(A64)/nt-run $(A64)/m0-run $(BUILD)/hello-nt.exe $(BUILD)/ntdll.dll
	$(MAKE) -C $(TR) build/bench-guest build/bench-native
	cp $(BUILD)/hello-nt.exe $(BUILD)/ntdll.dll $(TR)/build/bench-guest $(A64)/

$(BUILD):
	mkdir -p $@
clean:
	rm -rf $(BUILD)
.PHONY: test phone clean
