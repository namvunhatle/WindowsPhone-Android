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
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -I$(TR) -I$(PE) nt-run.c $(TR)/decode.c $(TR)/exec.c $(PE)/pe.c -o $@

$(BUILD)/%.obj: %.c | $(BUILD)
	$(CLANG) $(CL) -c $< -o $@

$(BUILD)/ntdll.dll: $(BUILD)/ntdll_stub.obj
	$(LINK) /dll /noentry /base:0x10000000 /out:$@ /implib:$(BUILD)/ntdll.lib $<

$(BUILD)/hello-nt.exe: $(BUILD)/hello-nt.obj $(BUILD)/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ $(BUILD)/hello-nt.obj $(BUILD)/ntdll.lib

test: $(BUILD)/nt-run $(BUILD)/hello-nt.exe
	$(BUILD)/nt-run $(BUILD)/hello-nt.exe > $(BUILD)/out.txt; test $$? -eq 42
	echo "hello from NT" | cmp - $(BUILD)/out.txt && echo "ok: hello-nt.exe printed through NtWriteFile and exited through NtTerminateProcess"

$(BUILD):
	mkdir -p $@
clean:
	rm -rf $(BUILD)
.PHONY: test clean
