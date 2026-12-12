#!/usr/bin/env bash
# Unattended M1 loop for the maintainer's Mac (the firmware files are only there, see AGENTS.md).
#
# Each round: (1) this script runs nt-boot on the real files (scripts/boot-report.sh) and records where it stops;
# (2) a fresh headless Claude Code session reads the report and docs/handoff-m1.md, fixes what stops the run, may hand
# firmware-free jobs to the OCGO worker, and opens a draft PR; (3) the script runs nt-boot again. If the stop signature
# changed, that is progress; if it stayed the same for MAX_STALL rounds, the loop stops instead of burning tokens.
# No state lives in the session: the handoff and the status file carry it.
#
# After a round, PRs from branches named claude/auto-* are merged (squash) when AUTO_MERGE=1, only files under spikes/
# and docs/ changed, and the CI checks pass. Anything else stays open for you.
#
# Usage:   ROUNDS=20 MAX_HOURS=8 scripts/auto-loop.sh
# Watch:   cat ~/auto-loop-logs/status ; tail -f ~/auto-loop-logs/round-*.log
# Stop:    touch ~/auto-loop-logs/STOP   (checked between rounds), or Ctrl-C.
# Options (environment): ROUNDS (10), MAX_HOURS (wall-clock budget, 8), DLLS (folder with ntdll.dll and smss.exe),
# LOGDIR (~/auto-loop-logs), MAX_STALL (rounds with an unchanged stop signature and no merged commit, 3), AUTO_MERGE
# (0), WORKER (1 = tell the session it may use ocgo-worker when installed), CLAUDE_FLAGS (default
# --dangerously-skip-permissions: the session runs commands without asking, so run this only on a machine and account
# you accept that for), FAIL_SLEEP (seconds to wait after a failed session, e.g. a usage limit, 900), CLAUDE_CMD (the
# headless agent command, default `claude`; any CLI that takes `-p <prompt>` works, e.g. a Claude Code build pointed at
# another model; with ANTHROPIC_API_KEY set the default uses the API instead of a subscription).
#
# Not tested end to end in CI: it needs the real firmware, a logged-in `claude` and `gh`.
set -uo pipefail

cd "$(dirname "$0")/.."
ROUNDS=${ROUNDS:-10}
MAX_HOURS=${MAX_HOURS:-8}
DLLS=${DLLS:-$HOME/Downloads/dlls}
LOGDIR=${LOGDIR:-$HOME/auto-loop-logs}
MAX_STALL=${MAX_STALL:-3}
AUTO_MERGE=${AUTO_MERGE:-0}
WORKER=${WORKER:-1}
FAIL_SLEEP=${FAIL_SLEEP:-900}
CLAUDE_FLAGS=${CLAUDE_FLAGS:---dangerously-skip-permissions}
CLAUDE_CMD=${CLAUDE_CMD:-claude}
ALLOWED='^(spikes/|docs/)'

for tool in $CLAUDE_CMD gh git make cc; do
  command -v "$tool" >/dev/null 2>&1 || { echo "auto-loop: $tool not found" >&2; exit 1; }
done
[ -f "$DLLS/ntdll.dll" ] && [ -f "$DLLS/smss.exe" ] || { echo "auto-loop: $DLLS has no ntdll.dll and smss.exe" >&2; exit 1; }
mkdir -p "$LOGDIR"

# One loop at a time.
if ! mkdir "$LOGDIR/lock" 2>/dev/null; then echo "auto-loop: another loop holds $LOGDIR/lock (remove it if stale)" >&2; exit 1; fi
trap 'rmdir "$LOGDIR/lock" 2>/dev/null' EXIT

# Keep the Mac awake for the whole run.
if [ "$(uname)" = Darwin ] && [ -z "${AUTO_LOOP_AWAKE:-}" ] && command -v caffeinate >/dev/null 2>&1; then
  rmdir "$LOGDIR/lock" 2>/dev/null; trap - EXIT
  AUTO_LOOP_AWAKE=1 exec caffeinate -i "$0" "$@"
fi

status() { printf '%s  %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOGDIR/history" >"$LOGDIR/status"; }

worker_note=""
if [ "$WORKER" = 1 ] && command -v ocgo-worker >/dev/null 2>&1; then
  worker_note="The OCGO worker (ocgo-worker, config in .ocgo/, see AGENTS.md 'Parallel work') is installed. Run
ocgo-worker --help once to learn its flags. Hand it jobs that need no firmware and touch files other than nt-boot.c
(unit tests under spikes/m1-boot/test, spikes/m0-*, scripts/, docs/; refactors of hive/hostfs/ioq/ntime). Write one
brief per job, pass --base origin/main, cherry-pick a passing worker commit into your branch after reading its diff.
Never give the worker firmware paths or boot reports: it must stop with status: blocked instead."
fi

make_prompt() {
  cat <<EOT
You are running unattended on the maintainer's Mac: nobody answers questions, so decide and continue.
Read AGENTS.md and docs/handoff-m1.md first. The firmware files are in $DLLS (use this full path with nt-boot).
Goal of the whole loop: boot Windows 10 Mobile far enough to reach a console; each round moves the stop point forward.
The loop already ran nt-boot for you. Current stop signature: $(cat "$LOGDIR/signature" 2>/dev/null || echo unknown).
The last 150 lines of the run are in $LOGDIR/report.txt. Start from them. To see more, run
scripts/boot-report.sh $DLLS $LOGDIR/work (extra trace flags: NTBOOT_ARGS='-k -t -n 5000000').
Fix what stops the run, rebuild and rerun, and repeat for as long as each fix moves the stop point. Work on a branch
named claude/auto-<topic>-<timestamp> created from an up to date origin/main. Before pushing run
make -C spikes/m1-boot test and scripts/ci.sh. Use Conventional Commits, push, open a draft pull request, and update
docs/handoff-m1.md with the new state (what works, where it stops now, hypotheses). Hard rules: change only files under
spikes/ and docs/; never commit firmware, extracted DLLs or EXEs, hives, byte dumps or disassembly of them (summarise
what you learned in words and struct offsets from public documentation); no absolute home paths. If a fix needs
something only the maintainer can supply (a file missing from the extraction, a decision), write it as a short
"Needs the maintainer" item at the top of the handoff in a pull request and stop.
$worker_note
EOT
}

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

report() { scripts/boot-report.sh "$DLLS" "$LOGDIR" >/dev/null 2>&1 || true; }

deadline=$(( $(date +%s) + MAX_HOURS * 3600 ))
stall=0
git checkout -q main && git pull -q --ff-only || { echo "auto-loop: cannot update main" >&2; exit 1; }
report
sig=$(cat "$LOGDIR/signature" 2>/dev/null || echo none)
status "start: $sig"

for round in $(seq 1 "$ROUNDS"); do
  [ -e "$LOGDIR/STOP" ] && { status "STOP file found"; break; }
  [ "$(date +%s)" -ge "$deadline" ] && { status "time budget of $MAX_HOURS h used"; break; }
  git checkout -q main && git pull -q --ff-only || { status "cannot update main"; break; }
  before=$(git rev-parse HEAD)
  log="$LOGDIR/round-$(date +%Y%m%d-%H%M%S)-$round.log"
  status "round $round/$ROUNDS, stop: $sig, log $log"
  # shellcheck disable=SC2086
  if ! $CLAUDE_CMD -p "$(make_prompt)" $CLAUDE_FLAGS >"$log" 2>&1; then
    # A login, permission or key problem will not fix itself: stop at once instead of sleeping and retrying.
    if grep -qiE 'disabled|api key|not logged in|log in|login|unauthori[sz]ed|invalid.*key|credit balance' "$log"; then
      status "stopping: $CLAUDE_CMD cannot run: $(head -c 200 "$log" | tr '\n' ' ')"
      break
    fi
    status "claude exited with an error (usage limit?), waiting ${FAIL_SLEEP}s; see $log"
    stall=$((stall + 1))
    [ "$stall" -ge "$MAX_STALL" ] && { status "stopping: $stall failed or idle rounds in a row"; break; }
    sleep "$FAIL_SLEEP"
    continue
  fi
  merge_ready_prs
  git checkout -q main && git pull -q --ff-only
  # Progress is a different stop point, measured on the merged main or on the round's branch, whichever moved.
  branch=$(git for-each-ref --sort=-committerdate --count=1 --format='%(refname:short)' 'refs/remotes/origin/claude/auto-*' | sed 's#^origin/##')
  [ -n "$branch" ] && git fetch -q origin "$branch" 2>/dev/null && git checkout -q "$branch" 2>/dev/null
  report
  newsig=$(cat "$LOGDIR/signature" 2>/dev/null || echo none)
  git checkout -q main
  if [ "$newsig" != "$sig" ] || [ "$(git rev-parse HEAD)" != "$before" ]; then stall=0; else stall=$((stall + 1)); fi
  status "round $round done: $sig -> $newsig (stalled rounds: $stall)"
  sig=$newsig
  [ "$stall" -ge "$MAX_STALL" ] && { status "stopping: the stop point did not move for $stall rounds"; break; }
done
status "done"
