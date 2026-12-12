# m0-pe

PE/COFF ARMNT (Thumb-2) loader for [M0.3](../../docs/plan.md#m0--feasibility-spike): sections, base relocations (`HIGHLOW`, `THUMB_MOV32`), imports and exports. It maps an image into a caller-provided buffer and does not execute it.

```bash
make test   # builds lib.dll and app.exe with clang + lld-link, then runs the host tests
```

The test images are built from `lib.c` and `app.c` and are never committed. Mapping `ntdll.dll` from user-supplied firmware on the device is still open (needs the M0.1 results and a firmware image).
