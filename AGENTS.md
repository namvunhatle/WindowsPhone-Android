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

## Parallel work (worktrees and the worker)

The master session plans, writes the brief and reviews; the worker (`ocgo-worker`, config in `.ocgo/`) executes one job at a time. A job done by the master uses a manual worktree; a worker run gets its own automatically.

- **One job, one branch, one worktree.** Manual worktree: `git worktree add -b claude/<topic>-<timestamp> ../WindowsPhone-Android.wt/<topic> origin/main`. A worker run creates its own worktree and `worker/<name>` branch (or `--branch`). Never work in a checkout another session is using.
- **Base is `origin/main`.** Fetch first. Pass `--base origin/main` to the worker; the default `HEAD` inherits unmerged work.
- **One brief = one branch.** Push only the job's branch; the master cherry-picks a passing worker commit into the integration branch. Open a draft PR per milestone, not per task. Never merge, tag or force-push.
- **Update after a merge.** Cherry-pick the new `origin/main` commits into the integration branch (`git cherry-pick <old-main>..origin/main`); the console hook denies `git merge`, and a pushed branch is never rebased. Resolve conflicts, push.
- **Milestone merge.** At a milestone the loop marks the integration PR ready and adds `loop:merge`; `.github/workflows/loop-merge.yml` waits for `ci` and `pr-title` and squash-merges. Remove the label to veto. The loop never merges to main itself.
- **Conflict rule.** `spikes/m1-boot/nt-boot.c` is the hot spot: one active branch edits it at a time. Parallel jobs go to disjoint files (`spikes/m0-*`, `scripts/`, `docs/`, `spikes/m1-boot/test/`).
- **Clean up.** `git worktree remove <path>` once the branch merges; `git worktree list` shows the worker's run worktrees.

## Unattended runs (optional)

`scripts/auto-loop.sh` runs rounds of a headless Claude Code session on the Mac, each starting from `docs/handoff-m1.md`. With `AUTO_MERGE=1` it squash-merges PRs from `claude/auto-*` branches whose diff is only under `spikes/` and `docs/` and whose checks pass; everything else stays open for review. Each round starts with `scripts/boot-report.sh` (nt-boot on the real files, report plus a stop signature); the loop stops when the signature does not change for `MAX_STALL` rounds or `MAX_HOURS` run out, and tells the session to use `ocgo-worker` for firmware-free jobs. Watch `~/auto-loop-logs/status`. Stop it with `touch ~/auto-loop-logs/STOP`. `scripts/ci.sh` rejects pasted byte dumps and instruction traces of firmware code, which keeps the clean-room rule even when nobody reviews the diff. Read the header of the script before using it: the session runs without permission prompts.

## Hard rules

- Firmware, extracted DLLs/EXEs and registry hives stay on the maintainer's machine. Never commit them, upload them or put them in a cloud environment (`scripts/ci.sh` rejects them).
- Keep personal paths such as `/Users/<name>/` out of the repo.
- Clean-room: see `CONTRIBUTING.md`.

Where the project stands and what to do next: `docs/handoff-m1.md`.
