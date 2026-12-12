// SPDX-License-Identifier: GPL-3.0-or-later
#include "hostfs.h"

#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

// Path of the file below `base` named by `rel` (components separated by backslashes), matched case-insensitively.
static int walk_ci(const char *base, const char *rel, char *out, size_t n)
{
    char cur[1024];
    struct stat st;

    snprintf(cur, sizeof cur, "%s", base);
    while (*rel) {
        char comp[256], next[1024];
        size_t len = strcspn(rel, "\\");
        DIR *d;
        struct dirent *e;
        int found = 0;

        if (len == 0) { rel++; continue; }
        if (len >= sizeof comp) return -1;
        memcpy(comp, rel, len);
        comp[len] = 0;
        rel += len;
        if (!strcmp(comp, ".") || !strcmp(comp, "..") || strchr(comp, '/')) return -1; // never leave the folder
        snprintf(next, sizeof next, "%s/%s", cur, comp);
        if (stat(next, &st) == 0) {
            // the exact spelling exists; on a case-insensitive host it may differ from the directory's, which is fine
            snprintf(cur, sizeof cur, "%s", next);
            continue;
        }
        if (!(d = opendir(cur))) return -1;
        while ((e = readdir(d))) {
            if (!strcasecmp(e->d_name, comp)) {
                snprintf(next, sizeof next, "%s/%s", cur, e->d_name);
                found = 1;
                break;
            }
        }
        closedir(d);
        if (!found) return -1;
        snprintf(cur, sizeof cur, "%s", next);
    }
    if (stat(cur, &st) != 0) return -1;
    snprintf(out, n, "%s", cur);
    return 0;
}

static int starts_with_ci(const char *s, const char *prefix, const char **rest)
{
    size_t n = strlen(prefix);

    if (strncasecmp(s, prefix, n) != 0) return 0;
    *rest = s + n;
    return 1;
}

int hostfs_resolve(const char *root, const char *nt_path, char *out, size_t n, int *is_dir)
{
    const char *p = nt_path, *rest = NULL;
    char base[1024], rel[1024];
    struct stat st;

    // Drive-relative path: strip the prefix, keep what is after "C:\". A bare "C:\..." is what a process's
    // own ImagePathName usually is (it has no \??\ prefix yet).
    if (starts_with_ci(p, "\\??\\", &rest) || starts_with_ci(p, "\\DosDevices\\", &rest)) {
        if (!((rest[0] == 'C' || rest[0] == 'c') && rest[1] == ':' && (rest[2] == '\\' || rest[2] == 0))) return -2;
        rest += 2;
        snprintf(rel, sizeof rel, "%s", rest);
    } else if ((p[0] == 'C' || p[0] == 'c') && p[1] == ':' && (p[2] == '\\' || p[2] == 0)) {
        snprintf(rel, sizeof rel, "%s", p + 2);
    } else if (starts_with_ci(p, "\\SystemRoot", &rest) && (*rest == '\\' || !*rest)) {
        snprintf(rel, sizeof rel, "\\Windows%s", rest);
    } else if (starts_with_ci(p, "\\Device\\HarddiskVolume", &rest)) {
        while (*rest >= '0' && *rest <= '9') rest++;
        snprintf(rel, sizeof rel, "%s", rest);
    } else {
        return -2;
    }

    snprintf(base, sizeof base, "%s/C", root);
    if (stat(base, &st) == 0 && walk_ci(base, rel, out, n) == 0) goto found;

    // Flat folder: System32 is the folder itself, and C:\, C:\Windows are directories that exist.
    {
        const char *sub;

        if (starts_with_ci(rel, "\\Windows\\System32", &sub) && (*sub == '\\' || !*sub)) {
            if (walk_ci(root, sub, out, n) != 0) return -1;
            stat(out, &st);
            *is_dir = S_ISDIR(st.st_mode) != 0;
            return 0;
        }
        if (!rel[0] || !strcmp(rel, "\\") || !strcasecmp(rel, "\\Windows") || !strcasecmp(rel, "\\Windows\\")) {
            snprintf(out, n, "%s", root);
            *is_dir = 1;
            return 0;
        }
    }
    return -1;
found:
    stat(out, &st);
    *is_dir = S_ISDIR(st.st_mode) != 0;
    return 0;
}
