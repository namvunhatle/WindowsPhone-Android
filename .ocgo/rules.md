# WindowsPhone-Android worker rules

Read `AGENTS.md` and the latest `docs/handoff-m1.md` before editing: they say where the project stands.

## Clean room

- Never add Microsoft firmware, DLLs, EXEs, registry hives or their contents to the repository, a brief or a commit. The firmware stays on the maintainer's machine; tests use the fake ntdll in `spikes/m1-boot/test`.
- Never put absolute home paths in files, docs or commits.
- `scripts/ci.sh` enforces the clean-room and secret rules; run it before reporting done.

## Scope and style

- One brief is one job. Edit only the files the brief lists; `spikes/m1-boot/nt-boot.c` is shared, so change only the named functions.
- Code, comments, docs and commit messages are in English. Commits follow Conventional Commits (`type(scope): summary`).
- Do not loosen tests or CI, and do not edit `.ocgo/`.

## Checks

- Fast: `make -C spikes/m1-boot test` (needs clang and lld-link).
- Full: `./scripts/ci.sh`. Without qemu the m0 spikes are skipped; say so under Evidence.
- The real `ntdll.dll`/`smss.exe` run happens on the maintainer's Mac. If the brief needs its output, stop with `status: blocked`; never upload the files.
