/* SPDX-License-Identifier: GPL-3.0-or-later */
__declspec(dllexport) int lib_add(int a, int b) { return a + b; }
__declspec(dllexport) int lib_value = 7;
int _DllMainCRTStartup(void *h, unsigned r, void *x) { (void)h; (void)r; (void)x; return 1; }
