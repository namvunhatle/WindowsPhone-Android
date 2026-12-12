// SPDX-License-Identifier: GPL-3.0-or-later
// m0-probe: reports what the device offers to a Windows-on-Android runtime.
//
// Freestanding arm64 Linux program (no libc, raw system calls) so that the same binary runs from
// adb shell and from an app's native library directory. Output is `key=value` lines.
//
//   probe [path-to-hello-armv7]

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

/* ---- system calls (arm64) ------------------------------------------------------------------ */

enum {
    SYS_fcntl_unused = 25, SYS_ftruncate = 46, SYS_openat = 56, SYS_close = 57, SYS_pipe2 = 59,
    SYS_read = 63, SYS_write = 64, SYS_exit_group = 94, SYS_ptrace = 117, SYS_kill = 129,
    SYS_prctl = 167, SYS_uname = 160, SYS_getpid = 172, SYS_munmap = 215, SYS_clone = 220,
    SYS_execve = 221, SYS_mmap = 222, SYS_mprotect = 226, SYS_wait4 = 260, SYS_prlimit64 = 261,
    SYS_seccomp = 277, SYS_memfd_create = 279,
};

static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

/* The compiler may emit calls to these even when freestanding. Volatile stops it turning the
 * loops back into calls to themselves. */
void *memset(void *d, int c, unsigned long n)
{
    volatile u8 *p = d;
    while (n--) *p++ = (u8)c;
    return d;
}
void *memcpy(void *d, const void *s, unsigned long n)
{
    volatile u8 *p = d;
    const u8 *q = s;
    while (n--) *p++ = *q++;
    return d;
}

static unsigned long slen(const char *s)
{
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}
static int starts(const char *s, const char *p)
{
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static int seq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

/* ---- output -------------------------------------------------------------------------------- */

static void out(const char *s) { sc(SYS_write, 1, (long)s, (long)slen(s), 0, 0, 0); }
static void outn(long v)
{
    char b[24];
    int i = 23;
    int neg = v < 0;
    u64 u = neg ? -(u64)v : (u64)v;
    b[i] = 0;
    do { b[--i] = '0' + u % 10; u /= 10; } while (u);
    if (neg) b[--i] = '-';
    out(b + i);
}
static void outx(u64 v)
{
    char b[19];
    int i = 18;
    b[i] = 0;
    do { b[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    b[--i] = 'x';
    b[--i] = '0';
    out(b + i);
}
static void kv(const char *k, const char *v) { out(k); out("="); out(v); out("\n"); }
static void kvn(const char *k, long v) { out(k); out("="); outn(v); out("\n"); }
static void kvx(const char *k, u64 v) { out(k); out("="); outx(v); out("\n"); }

/* "yes" for success, otherwise "no(errno N)". */
static void kvr(const char *k, long r)
{
    out(k);
    out("=");
    if (r < 0 && r > -4096) { out("no(errno "); outn(-r); out(")"); }
    else out("yes");
    out("\n");
}

/* ---- files --------------------------------------------------------------------------------- */

static long slurp(const char *path, char *buf, long cap)
{
    long fd = sc(SYS_openat, -100, (long)path, 0, 0, 0, 0);
    if (fd < 0) { buf[0] = 0; return fd; }
    long n = 0, r;
    while (n < cap - 1 && (r = sc(SYS_read, fd, (long)buf + n, cap - 1 - n, 0, 0, 0)) > 0) n += r;
    sc(SYS_close, fd, 0, 0, 0, 0, 0);
    buf[n] = 0;
    return n;
}

/* Value after "prefix" on the first line that starts with it (skips ": " and tabs), or 0. */
static char *field(char *buf, const char *prefix)
{
    for (char *p = buf; *p;) {
        if (starts(p, prefix)) {
            p += slen(prefix);
            while (*p == ' ' || *p == '\t' || *p == ':') p++;
            return p;
        }
        while (*p && *p != '\n') p++;
        if (*p) p++;
    }
    return 0;
}
static void end_of_line(char *p) { while (*p && *p != '\n') p++; *p = 0; }

/* ---- process helpers ----------------------------------------------------------------------- */

static long do_fork(void) { return sc(SYS_clone, 17 /* SIGCHLD */, 0, 0, 0, 0, 0); }
static void do_exit(long c) { for (;;) sc(SYS_exit_group, c, 0, 0, 0, 0, 0); }
static int wait_for(long pid)
{
    int st = 0;
    sc(SYS_wait4, pid, (long)&st, 0, 0, 0, 0);
    return st;
}
static int exited(int st) { return (st & 0x7f) == 0; }
static int exit_code(int st) { return (st >> 8) & 0xff; }
static int signaled(int st) { return (st & 0x7f) != 0 && (st & 0xff) != 0x7f; }
static int stopped(int st) { return (st & 0xff) == 0x7f; }

/* ---- probes -------------------------------------------------------------------------------- */

static char buf[32768];

static void probe_system(void)
{
    char u[6 * 65];
    sc(SYS_uname, (long)u, 0, 0, 0, 0, 0);
    kv("kernel.release", u + 65 * 2);
    kv("kernel.machine", u + 65 * 4);

    if (slurp("/proc/self/attr/current", buf, sizeof buf) > 0) { end_of_line(buf); kv("selinux.context", buf); }
    else kv("selinux.context", "unreadable");
    if (slurp("/sys/fs/selinux/enforce", buf, sizeof buf) > 0) kv("selinux.enforce", buf);

    if (slurp("/proc/meminfo", buf, sizeof buf) > 0) {
        char *p = field(buf, "MemTotal");
        if (p) { end_of_line(p); kv("mem.total", p); }
    }
    u64 lim[2];
    if (sc(SYS_prlimit64, 0, 9 /* RLIMIT_AS */, 0, (long)lim, 0, 0) == 0) kvx("rlimit.as", lim[0]);
    if (sc(SYS_prlimit64, 0, 6 /* RLIMIT_NPROC */, 0, (long)lim, 0, 0) == 0) kvx("rlimit.nproc", lim[0]);
    if (slurp("/proc/sys/vm/mmap_min_addr", buf, sizeof buf) > 0) { end_of_line(buf); kv("mmap_min_addr", buf); }
}

static void probe_cpu(void)
{
    if (slurp("/proc/cpuinfo", buf, sizeof buf) > 0) {
        long count = 0;
        const char *parts[16];
        int np = 0;
        static char names[16][12];
        for (char *p = buf; *p;) {
            if (starts(p, "processor")) count++;
            if (starts(p, "CPU part") && np < 16) {
                char *v = field(p, "CPU part");
                int i = 0;
                while (v[i] && v[i] != '\n' && i < 11) { names[np][i] = v[i]; i++; }
                names[np][i] = 0;
                int dup = 0;
                for (int j = 0; j < np; j++) if (seq(parts[j], names[np])) dup = 1;
                if (!dup) { parts[np] = names[np]; np++; }
            }
            while (*p && *p != '\n') p++;
            if (*p) p++;
        }
        kvn("cpu.count", count);
        out("cpu.parts=");
        for (int j = 0; j < np; j++) { out(parts[j]); out(j + 1 < np ? "," : ""); }
        out("\n");
        char *f = field(buf, "Features");
        if (f) { end_of_line(f); kv("cpu.features", f); }
    }

    static u64 auxv[256];
    long n = 0;
    long fd = sc(SYS_openat, -100, (long)"/proc/self/auxv", 0, 0, 0, 0);
    if (fd >= 0) { n = sc(SYS_read, fd, (long)auxv, sizeof auxv, 0, 0, 0); sc(SYS_close, fd, 0, 0, 0, 0, 0); }
    u64 hw = 0, hw2 = 0;
    for (long i = 0; i + 1 < n / 8; i += 2) {
        if (auxv[i] == 16) hw = auxv[i + 1];
        if (auxv[i] == 26) hw2 = auxv[i + 1];
    }
    kvx("hwcap", hw);
    kvx("hwcap2", hw2);
    kv("cpu.lse", hw & (1UL << 8) ? "yes" : "no");
    kv("cpu.fp16", hw & (1UL << 9) ? "yes" : "no");
    kv("cpu.dotprod", hw & (1UL << 20) ? "yes" : "no");
    kv("cpu.sve", hw & (1UL << 22) ? "yes" : "no");
    kv("cpu.lrcpc", hw & (1UL << 15) ? "yes" : "no");
    kv("cpu.jscvt", hw & (1UL << 13) ? "yes" : "no");
    kv("cpu.pauth", hw & (1UL << 30) ? "yes" : "no");
    kv("cpu.bti", hw2 & (1UL << 17) ? "yes" : "no");
    kv("cpu.mte", hw2 & (1UL << 18) ? "yes" : "no");
}

/* Can this device run AArch32 user code? Exec a static armv7 binary in a child. */
static void probe_aarch32(const char *hello)
{
    if (!hello) { kv("aarch32.exec", "skipped (no armv7 binary given)"); return; }
    long pid = do_fork();
    if (pid == 0) {
        const char *argv[] = { hello, 0 };
        const char *envp[] = { 0 };
        long r = sc(SYS_execve, (long)hello, (long)argv, (long)envp, 0, 0, 0);
        do_exit(100 + (r < 0 ? -r : 0) % 100);
    }
    int st = wait_for(pid);
    if (exited(st) && exit_code(st) == 42) kv("aarch32.exec", "yes");
    else if (exited(st) && exit_code(st) >= 100) { out("aarch32.exec=no(errno "); outn(exit_code(st) - 100); out(")\n"); }
    else { out("aarch32.exec=no(status "); outx(st); out(")\n"); }
}

struct sock_filter { u16 code; u8 jt, jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };

#define SVC_FN(name)                                                                         \
    __attribute__((noinline, aligned(256))) static long name(void)                            \
    {                                                                                         \
        register long x8 __asm__("x8") = SYS_getpid;                                          \
        register long x0 __asm__("x0");                                                       \
        __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");                           \
        return x0;                                                                            \
    }
SVC_FN(svc_site_a)
SVC_FN(svc_site_b)

static void probe_seccomp(void)
{
    if (slurp("/proc/self/status", buf, sizeof buf) > 0) {
        char *v = field(buf, "Seccomp:");
        if (v) { char *e = v; end_of_line(e); kv("seccomp.inherited_mode", v); }
        slurp("/proc/self/status", buf, sizeof buf);
        v = field(buf, "Seccomp_filters:");
        if (v) { end_of_line(v); kv("seccomp.inherited_filters", v); }
    }
    kvr("seccomp.no_new_privs", sc(SYS_prctl, 38, 1, 0, 0, 0, 0));

    /* Trap one system-call site by instruction address (how an NT kernel replacement would
     * intercept guest `svc`): site B traps, site A must not. */
    int fds[2];
    sc(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0);
    long pid = do_fork();
    if (pid == 0) {
        u32 lo = (u32)(u64)svc_site_b, hi = lo + 256;
        struct sock_filter f[] = {
            { 0x20, 0, 0, 0 },                 /* ld  nr */
            { 0x15, 0, 4, SYS_getpid },        /* jeq getpid else allow */
            { 0x20, 0, 0, 8 },                 /* ld  instruction_pointer (low) */
            { 0x35, 0, 2, lo },                /* jge lo else allow */
            { 0x35, 1, 0, hi },                /* jge hi -> allow */
            { 0x06, 0, 0, 0x00030000 },        /* ret TRAP */
            { 0x06, 0, 0, 0x7fff0000 },        /* ret ALLOW */
        };
        struct sock_fprog p = { sizeof f / sizeof f[0], f };
        long r = sc(SYS_seccomp, 1 /* SET_MODE_FILTER */, 0, (long)&p, 0, 0, 0);
        if (r < 0) do_exit(100 + (-r) % 100);
        svc_site_a();
        sc(SYS_write, fds[1], (long)"x", 1, 0, 0, 0);
        svc_site_b();
        do_exit(0); /* not trapped */
    }
    sc(SYS_close, fds[1], 0, 0, 0, 0, 0);
    char c = 0;
    long got = sc(SYS_read, fds[0], (long)&c, 1, 0, 0, 0);
    int st = wait_for(pid);
    if (signaled(st) && (st & 0x7f) == 31 && got == 1) kv("seccomp.trap_by_ip", "yes");
    else if (exited(st) && exit_code(st) >= 100) { out("seccomp.trap_by_ip=no(errno "); outn(exit_code(st) - 100); out(")\n"); }
    else { out("seccomp.trap_by_ip=no(status "); outx(st); out(")\n"); }

    /* User-space notification listener. */
    pid = do_fork();
    if (pid == 0) {
        struct sock_filter f[] = { { 0x06, 0, 0, 0x7fff0000 } };
        struct sock_fprog p = { 1, f };
        sc(SYS_prctl, 38, 1, 0, 0, 0, 0);
        long r = sc(SYS_seccomp, 1, 8 /* NEW_LISTENER */, (long)&p, 0, 0, 0);
        do_exit(r < 0 ? 100 + (-r) % 100 : 0);
    }
    st = wait_for(pid);
    if (exited(st) && exit_code(st) == 0) kv("seccomp.user_notif", "yes");
    else if (exited(st)) { out("seccomp.user_notif=no(errno "); outn(exit_code(st) - 100); out(")\n"); }
    else kv("seccomp.user_notif", "no(killed)");
}

static void probe_ptrace(void)
{
    long pid = do_fork();
    if (pid == 0) {
        long r = sc(SYS_ptrace, 0 /* TRACEME */, 0, 0, 0, 0, 0);
        if (r < 0) do_exit(100 + (-r) % 100);
        sc(SYS_kill, sc(SYS_getpid, 0, 0, 0, 0, 0, 0), 19 /* SIGSTOP */, 0, 0, 0, 0);
        sc(SYS_getpid, 0, 0, 0, 0, 0, 0);
        do_exit(0);
    }
    int st = wait_for(pid);
    if (!stopped(st)) {
        out("ptrace.traceme=no(errno "); outn(exited(st) ? exit_code(st) - 100 : -1); out(")\n");
        kv("ptrace.sysemu", "skipped");
        return;
    }
    kv("ptrace.traceme", "yes");
    long r = sc(SYS_ptrace, 31 /* SYSEMU */, pid, 0, 0, 0, 0);
    st = wait_for(pid);
    kv("ptrace.sysemu", r == 0 && stopped(st) && ((st >> 8) & 0xff) == 5 ? "yes" : "no");
    sc(SYS_kill, pid, 9, 0, 0, 0, 0);
    wait_for(pid);
}

static void flush_icache(void *p)
{
    u64 a = (u64)p;
    __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" : : "r"(a) : "memory");
}

static long run_code(void *p)
{
    flush_icache(p);
    return ((long (*)(void))p)();
}

static void probe_jit(void)
{
    static const u32 code[] = { 0xd2800540 /* mov x0,#42 */, 0xd65f03c0 /* ret */ };
    const long ANON = 0x22; /* MAP_PRIVATE|MAP_ANONYMOUS */

    long m = sc(SYS_mmap, 0, 4096, 3, ANON, -1, 0);
    if (m < 0 && m > -4096) kvr("jit.rw_then_rx", m);
    else {
        memcpy((void *)m, code, sizeof code);
        long r = sc(SYS_mprotect, m, 4096, 5, 0, 0, 0);
        if (r < 0) kvr("jit.rw_then_rx", r);
        else kv("jit.rw_then_rx", run_code((void *)m) == 42 ? "yes" : "no(wrong result)");
        sc(SYS_munmap, m, 4096, 0, 0, 0, 0);
    }

    m = sc(SYS_mmap, 0, 4096, 7, ANON, -1, 0);
    if (m < 0 && m > -4096) kvr("jit.mmap_rwx", m);
    else {
        memcpy((void *)m, code, sizeof code);
        kv("jit.mmap_rwx", run_code((void *)m) == 42 ? "yes" : "no(wrong result)");
        sc(SYS_munmap, m, 4096, 0, 0, 0, 0);
    }

    /* Two views of one memfd: write through RW, execute through RX. */
    long fd = sc(SYS_memfd_create, (long)"jit", 0, 0, 0, 0, 0);
    if (fd < 0) { kvr("jit.memfd_dual_map", fd); return; }
    sc(SYS_ftruncate, fd, 4096, 0, 0, 0, 0);
    long rw = sc(SYS_mmap, 0, 4096, 3, 1 /* MAP_SHARED */, fd, 0);
    long rx = sc(SYS_mmap, 0, 4096, 5, 1, fd, 0);
    if ((rw < 0 && rw > -4096) || (rx < 0 && rx > -4096)) kvr("jit.memfd_dual_map", rw < 0 && rw > -4096 ? rw : rx);
    else {
        memcpy((void *)rw, code, sizeof code);
        kv("jit.memfd_dual_map", run_code((void *)rx) == 42 ? "yes" : "no(wrong result)");
    }
    sc(SYS_close, fd, 0, 0, 0, 0, 0);
}

/* A 32-bit guest needs the low 4 GiB of address space. */
static void probe_low_memory(void)
{
    const long FLAGS = 0x22 | 0x100000 | 0x4000; /* PRIVATE|ANON|FIXED_NOREPLACE|NORESERVE */
    kvr("lowmem.map_64k", sc(SYS_mmap, 0x10000, 4096, 3, FLAGS, -1, 0));
    kvr("lowmem.reserve_0_2g", sc(SYS_mmap, 0x1000000, 0x7f000000UL, 0, FLAGS, -1, 0));
    kvr("lowmem.reserve_2g_4g", sc(SYS_mmap, 0x80000000UL, 0x7ff00000UL, 0, FLAGS, -1, 0));
}

/* ---- entry --------------------------------------------------------------------------------- */

void cstart(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *hello = argc > 1 ? argv[1] : 0;

    kv("probe.version", "1");
    probe_system();
    probe_cpu();
    probe_aarch32(hello);
    probe_seccomp();
    probe_ptrace();
    probe_jit();
    probe_low_memory();
    kv("probe.done", "1");
    do_exit(0);
}

__asm__(".globl _start\n_start:\n mov x0, sp\n bl cstart\n");
