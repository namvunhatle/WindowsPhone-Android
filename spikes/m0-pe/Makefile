# SPDX-License-Identifier: GPL-3.0-or-later
# Host test for the PE/ARMNT loader. Needs clang and lld (lld-link). The test images are built here, not committed.
CC := clang
BUILD := build
CL := --target=thumbv7-windows-msvc -O1 -ffreestanding -fno-stack-protector -Wall -Wextra
LINK := lld-link /machine:arm /nodefaultlib /subsystem:console

test: $(BUILD)/pe_test $(BUILD)/lib.dll $(BUILD)/app.exe
	$(BUILD)/pe_test $(BUILD)/lib.dll $(BUILD)/app.exe

$(BUILD)/pe_test: test.c pe.c pe.h | $(BUILD)
	$(CC) -O1 -g -Wall -Wextra -D_GNU_SOURCE test.c pe.c -o $@

$(BUILD)/lib.obj: lib.c | $(BUILD)
	$(CC) $(CL) -c $< -o $@
$(BUILD)/app.obj: app.c | $(BUILD)
	$(CC) $(CL) -c $< -o $@
$(BUILD)/lib.dll: $(BUILD)/lib.obj
	$(LINK) /dll /noentry /base:0x10000000 /out:$@ /implib:$(BUILD)/lib.lib $<
$(BUILD)/app.exe: $(BUILD)/app.obj $(BUILD)/lib.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ $(BUILD)/app.obj $(BUILD)/lib.lib

$(BUILD):
	mkdir -p $@
clean:
	rm -rf $(BUILD)
.PHONY: test clean
