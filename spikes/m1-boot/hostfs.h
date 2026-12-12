// SPDX-License-Identifier: GPL-3.0-or-later
// Maps NT paths (\??\C:\Windows\System32\x.dll, \SystemRoot\..., \Device\HarddiskVolume2\...) to files under the
// folder that holds the firmware files, matching names case-insensitively like NTFS does.
//
//   <root>/C/<path>              a full tree extracted from the image, when present
//   <root>/<name>                C:\Windows\System32\<name>, for the flat folder ffu_extract.py fills
#ifndef HOSTFS_H
#define HOSTFS_H

#include <stddef.h>

// 0 and `out` set when the path exists (`*is_dir` says whether it is a directory), -1 when it does not,
// -2 when the path is not a drive path at all (a device name, for example).
int hostfs_resolve(const char *root, const char *nt_path, char *out, size_t n, int *is_dir);

#endif
