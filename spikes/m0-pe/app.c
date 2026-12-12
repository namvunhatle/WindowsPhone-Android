/* SPDX-License-Identifier: GPL-3.0-or-later */
__declspec(dllimport) int lib_add(int, int);
__declspec(dllimport) int lib_value;
static const char msg[] = "hello";
const char *const msg_ptr = msg;   /* needs a base relocation */
int app_main(void) { return lib_add(lib_value, 35); }
