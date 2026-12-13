# SPDX-License-Identifier: GPL-3.0-or-later
# M1 ntkernel prototype. Host build only needs a C compiler; firmware files are supplied by you.
CC ?= cc
TR := ../m0-translator
PE := ../m0-pe

build/nt-boot: nt-boot.c hive.c hive.h hostfs.c hostfs.h ioq.c ioq.h ntime.c ntime.h $(TR)/decode.c $(TR)/exec.c $(TR)/thumb.h $(PE)/pe.c $(PE)/pe.h
	mkdir -p build
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -I$(TR) -I$(PE) nt-boot.c hive.c hostfs.c ioq.c ntime.c $(TR)/decode.c $(TR)/exec.c $(PE)/pe.c -o $@ -lm

build/hive-test: test/hive_test.c hive.c hive.h
	mkdir -p build
	$(CC) -O1 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow test/hive_test.c hive.c -o $@

build/hostfs-test: test/hostfs_test.c hostfs.c hostfs.h
	mkdir -p build
	$(CC) -O1 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow test/hostfs_test.c hostfs.c -o $@

build/ioq-test: test/ioq_test.c ioq.c ioq.h
	mkdir -p build
	$(CC) -O1 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow test/ioq_test.c ioq.c -o $@

build/ntime-test: test/ntime_test.c ntime.c ntime.h
	mkdir -p build
	$(CC) -O1 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wshadow test/ntime_test.c ntime.c -o $@

clean:
	rm -rf build
.PHONY: clean

# Test against a fake ntdll built here (needs clang and lld-link); real firmware is never used in CI.
CLANG := clang
CL    := --target=thumbv7-windows-msvc -mfpu=none -O1 -ffreestanding -fno-stack-protector -Wall -Wextra
LINK  := lld-link /machine:arm /nodefaultlib /subsystem:console
build/test/%.obj: test/%.c
	mkdir -p build/test
	$(CLANG) $(CL) -c $< -o $@
build/test/ntdll.dll: build/test/ntdll_fake.obj
	$(LINK) /dll /noentry /base:0x6a200000 /out:$@ /implib:build/test/ntdll.lib $<
build/test/app.exe: build/test/app_fake.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_fake.obj build/test/ntdll.lib

build/test/threads.exe: build/test/app_threads.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_threads.obj build/test/ntdll.lib

build/test/alpc.exe: build/test/app_alpc.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_alpc.obj build/test/ntdll.lib

build/test/waits.exe: build/test/app_waits.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_waits.obj build/test/ntdll.lib

build/test/token.exe: build/test/app_token.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_token.obj build/test/ntdll.lib

build/test/app_unimpl.obj: test/app_fake.c
	mkdir -p build/test
	$(CLANG) $(CL) -DUNIMPL -c $< -o $@
build/test/unimpl.exe: build/test/app_unimpl.obj build/test/ntdll.dll
	$(LINK) /base:0x400000 /entry:app_main /out:$@ build/test/app_unimpl.obj build/test/ntdll.lib

test: build/nt-boot build/hive-test build/hostfs-test build/ioq-test build/ntime-test build/test/app.exe build/test/unimpl.exe build/test/threads.exe build/test/alpc.exe build/test/waits.exe build/test/token.exe
	mkdir -p build/test/config
	printf 'LOCALE-FIXTURE' > build/test/locale.nls
	HIVE_OUT=build/test/config/SOFTWARE build/hive-test
	build/hostfs-test
	build/ioq-test
	build/ntime-test
	build/nt-boot build/test unimpl.exe 2> build/test/err.txt; test $$? -eq 125
	grep -q 'UNIMPLEMENTED SYSTEM CALL' build/test/err.txt && grep -q 'NtDisplayString' build/test/err.txt
	@echo "ok: an unimplemented system call stops with a report"
	build/nt-boot build/test threads.exe 2> build/test/threads.txt; test $$? -eq 42 || { cat build/test/threads.txt; false; }
	@echo "ok: threads, waits, alerts and sleeps schedule correctly"
	build/nt-boot build/test alpc.exe 2> build/test/alpc.txt; test $$? -eq 42 || { cat build/test/alpc.txt; false; }
	@echo "ok: ALPC connect, accept, request and reply work between two threads"
	build/nt-boot build/test waits.exe 2> build/test/waits.txt; test $$? -eq 42 || { cat build/test/waits.txt; false; }
	@echo "ok: mutants, semaphores and multiple waits work"
	build/nt-boot build/test token.exe 2> build/test/token.txt; test $$? -eq 42 || { cat build/test/token.txt; false; }
	@echo "ok: the current process token opens and adjusts"
	build/nt-boot build/test app.exe; test $$? -eq 42
	@echo "ok: nt-boot ran the test program through the fake ntdll"
.PHONY: test
