# Working on this repository (agents and people)

**Cloud first.** Do everything that does not need the firmware in a cloud session: it is the default place to work, whatever agent you use. Only the steps that need the real `ntdll.dll`/`smss.exe` run on the maintainer's Mac.

## Do in the cloud

- Interpreter (`spikes/m0-translator`), PE loader, `nt-boot` services, hive/hostfs/ioq/time code, refactors, docs.
- Test with no firmware: `make -C spikes/m1-boot test` (fake ntdll), the other spike `make test` targets, `scripts/ci.sh`.
- Branch `claude/<topic>-<timestamp>`, Conventional Commits, push, draft PR, squash merge once `ci` and `pr-title` are green.

## Do on the Mac (only when the real files are needed)

1. Get the cloud branch: `git fetch origin && git checkout <branch>`.
2. `make -C spikes/m1-boot build/nt-boot`, then `build/nt-boot -k <folder with the extracted files> smss.exe 2>&1 | tail -80`.
3. Paste the text report back to the cloud session. Never paste or upload binaries.

Running the whole loop in a local session is allowed when a lot of iterations are expected, but it is not the default: the cloud session reads the report and does the editing.

## Hard rules

- Firmware, extracted DLLs/EXEs and registry hives stay on the maintainer's machine. Never commit them, upload them or put them in a cloud environment (`scripts/ci.sh` rejects them).
- Keep personal paths such as `/Users/<name>/` out of the repo.
- Clean-room: see `CONTRIBUTING.md`.

Where the project stands and what to do next: `docs/handoff-m1.md`.
