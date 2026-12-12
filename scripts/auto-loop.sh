#!/usr/bin/env bash
# Unattended M1 loop for the maintainer's Mac (the firmware files are only there, see AGENTS.md).
#
# Each round starts a fresh Claude Code session in headless mode. It reads AGENTS.md and docs/handoff-m1.md, runs
# nt-boot against the real files, fixes what stops it, opens a draft PR and updates the handoff. The next round starts
# from the handoff, so no state lives in the session.
#
# After a round, PRs from branches named claude/auto-* are merged by this script (squash) when ALL of these hold:
# only files under spikes/ and docs/ changed, and the CI checks of the PR pass. Anything else is left open for you.
#
# Usage:   ROUNDS=10 scripts/auto-loop.sh
# Stop:    touch ~/auto-loop-logs/STOP   (checked between rounds), or Ctrl-C.
# Options (environment): ROUNDS (default 10), DLLS (folder with ntdll.dll and smss.exe), LOGDIR (default
# ~/auto-loop-logs), MAX_STALL (stop after this many rounds with no merged progress, default 2), AUTO_MERGE (1 to merge
# as described above, default 0), CLAUDE_FLAGS (default --dangerously-skip-permissions: the session runs commands
# without asking, so run this only on a machine and account you accept that for).
#
# Not tested end to end in CI: it needs the real firmware, a logged-in `claude` and `gh`.
set -uo pipefail

cd "$(dirname "$0")/.."
ROUNDS=${ROUNDS:-10}
DLLS=${DLLS:-$HOME/Downloads/dlls}
LOGDIR=${LOGDIR:-$HOME/auto-loop-logs}
MAX_STALL=${MAX_STALL:-2}
AUTO_MERGE=${AUTO_MERGE:-0}
CLAUDE_FLAGS=${CLAUDE_FLAGS:---dangerously-skip-permissions}
ALLOWED='^(spikes/|docs/)'

for tool in claude gh git make cc; do
  command -v "$tool" >/dev/null 2>&1 || { echo "auto-loop: $tool not found" >&2; exit 1; }
done
[ -f "$DLLS/ntdll.dll" ] && [ -f "$DLLS/smss.exe" ] || { echo "auto-loop: $DLLS has no ntdll.dll and smss.exe" >&2; exit 1; }
mkdir -p "$LOGDIR"

read -r -d '' PROMPT <<EOT
You are running unattended on the maintainer's Mac: nobody answers questions, so decide and continue.
Read AGENTS.md and docs/handoff-m1.md first. The firmware files are in $DLLS (use this full path with nt-boot).
Do the next step of the handoff: build nt-boot, run it with the real files, fix what stops it, and repeat for a few
iterations. Work on a branch named claude/auto-<topic>-<timestamp> created from an up to date main. Before pushing run
make -C spikes/m1-boot test and scripts/ci.sh. Use Conventional Commits, push, open a draft pull request, and update
docs/handoff-m1.md with the new state (what works, where it stops, hypotheses). Hard rules: change only files under
spikes/ and docs/; never commit firmware, extracted DLLs or EXEs, hives, byte dumps or disassembly of them; no absolute
home paths. If you cannot make progress, write the blocker into the handoff in a pull request and stop.
EOT

merge_ready_prs() {
  local n files
  for n in $(gh pr list --state open --json number,headRefName --jq '.[]|select(.headRefName|startswith("claude/auto-"))|.number'); do
    files=$(gh pr view "$n" --json files --jq '.files[].path')
    if [ -z "$files" ] || echo "$files" | grep -qvE "$ALLOWED"; then
      echo "auto-loop: PR #$n touches files outside spikes/ and docs/: left for review"
      continue
    fi
    if [ "$AUTO_MERGE" != 1 ]; then echo "auto-loop: PR #$n is eligible; AUTO_MERGE is off, left for review"; continue; fi
    echo "auto-loop: waiting for the checks of PR #$n"
    if gh pr checks "$n" --watch --fail-fast >/dev/null 2>&1; then
      gh pr ready "$n" >/dev/null 2>&1
      gh pr merge "$n" --squash && echo "auto-loop: merged PR #$n"
    else
      echo "auto-loop: checks of PR #$n failed: left open"
    fi
  done
}

stall=0
for round in $(seq 1 "$ROUNDS"); do
  [ -e "$LOGDIR/STOP" ] && { echo "auto-loop: STOP file found"; break; }
  git checkout -q main && git pull -q --ff-only || { echo "auto-loop: cannot update main" >&2; break; }
  before=$(git rev-parse HEAD)
  log="$LOGDIR/round-$(date +%Y%m%d-%H%M%S)-$round.log"
  echo "auto-loop: round $round of $ROUNDS, log $log"
  # shellcheck disable=SC2086
  claude -p "$PROMPT" $CLAUDE_FLAGS >"$log" 2>&1 || echo "auto-loop: claude exited with an error, see the log"
  merge_ready_prs
  git checkout -q main && git pull -q --ff-only
  if [ "$(git rev-parse HEAD)" = "$before" ]; then stall=$((stall + 1)); else stall=0; fi
  [ "$stall" -ge "$MAX_STALL" ] && { echo "auto-loop: no progress on main for $stall rounds, stopping"; break; }
done
echo "auto-loop: done"
