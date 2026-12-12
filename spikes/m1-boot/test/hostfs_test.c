// SPDX-License-Identifier: GPL-3.0-or-later
// Path mapping: a flat System32 folder, a full C/ tree, case-insensitive names, and paths that must not resolve.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../hostfs.h"

static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "hostfs_test: FAILED %s (line %d)\n", #c, __LINE__); failures++; } } while (0)

static void touch(const char *root, const char *rel)
{
    char p[512];
    FILE *f;

    snprintf(p, sizeof p, "%s/%s", root, rel);
    f = fopen(p, "w");
    if (f) { fputs("x", f); fclose(f); }
}

static void dir(const char *root, const char *rel)
{
    char p[512];

    snprintf(p, sizeof p, "%s/%s", root, rel);
    mkdir(p, 0755);
}

int main(void)
{
    char root[] = "/tmp/hostfs-test-XXXXXX", out[1024];
    int is_dir = -1;

    if (!mkdtemp(root)) { perror("mkdtemp"); return 1; }
    touch(root, "ntdll.dll");
    dir(root, "config");
    touch(root, "config/SYSTEM");
    dir(root, "C");
    dir(root, "C/Users");
    touch(root, "C/Users/Readme.TXT");

    // Flat folder: System32 is the folder itself.
    CHECK(hostfs_resolve(root, "\\??\\C:\\Windows\\System32\\NTDLL.DLL", out, sizeof out, &is_dir) == 0 && !is_dir && strcasestr(out, "/ntdll.dll"));
    CHECK(hostfs_resolve(root, "\\SystemRoot\\System32\\config\\system", out, sizeof out, &is_dir) == 0 && !is_dir && strcasestr(out, "/config/SYSTEM"));
    CHECK(hostfs_resolve(root, "\\DosDevices\\c:\\windows\\system32", out, sizeof out, &is_dir) == 0 && is_dir);
    CHECK(hostfs_resolve(root, "\\??\\C:\\", out, sizeof out, &is_dir) == 0 && is_dir);
    // A full tree under C/ wins and is matched case-insensitively.
    CHECK(hostfs_resolve(root, "\\??\\C:\\users\\readme.txt", out, sizeof out, &is_dir) == 0 && !is_dir && strcasestr(out, "/C/Users/Readme.TXT"));
    // Missing files, escapes and non-drive names.
    CHECK(hostfs_resolve(root, "\\??\\C:\\Windows\\System32\\nothing.dll", out, sizeof out, &is_dir) == -1);
    CHECK(hostfs_resolve(root, "\\??\\C:\\Windows\\System32\\..\\..\\etc\\passwd", out, sizeof out, &is_dir) == -1);
    CHECK(hostfs_resolve(root, "\\??\\D:\\x", out, sizeof out, &is_dir) == -2);
    CHECK(hostfs_resolve(root, "\\Device\\NamedPipe\\x", out, sizeof out, &is_dir) == -2);

    {
        char cmd[600];

        snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
        if (system(cmd)) failures++;
    }
    if (failures) return 1;
    puts("ok: host path mapping");
    return 0;
}
