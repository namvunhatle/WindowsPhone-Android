# OCGO worker config for WindowsPhone-Android (read by ocgo-worker; bash).
# Every run gets its own worktree and branch; the master plans and reviews, the worker executes one brief.
worktree=1

# Commands the worker runs all the time, so --watch does not stop to ask.
# Anything else still asks; BASE_DENIED (push to main, force-push, merge, tag, rm -r, gh api, ...) stays blocked.
extra_allowed="Bash(make:*),Bash(cc:*),Bash(clang:*),Bash(lld-link:*),Bash(ld.lld:*),Bash(./scripts/ci.sh),Bash(./scripts/ci.sh:*),Bash(bash scripts/ci.sh),Bash(bash scripts/ci.sh:*),Bash(python3 scripts/test_ffu_extract.py),Bash(touch:*),Bash(mv:*),Bash(chmod:*),Bash(sed -n:*)"

# Nothing here downloads or extracts firmware: that only happens on the maintainer's Mac, by hand.
extra_denied="Bash(scripts/fetch-w10m-ffu.sh:*),Bash(./scripts/fetch-w10m-ffu.sh:*),Bash(scripts/extract-w10m-dlls.sh:*),Bash(./scripts/extract-w10m-dlls.sh:*)"
