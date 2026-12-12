#!/usr/bin/env bash
# Configure a repository created from this template.
#
#   ./scripts/bootstrap.sh OWNER/REPO            # dry run: print the commands, change no settings
#   ./scripts/bootstrap.sh OWNER/REPO --apply    # apply the settings with gh
#
# Run the dry run first and read every command. --apply changes repository settings and is meant
# for the repository owner.
set -euo pipefail

REPO="${1:-}"
MODE="${2:-}"

usage() {
  echo "usage: $0 OWNER/REPO [--apply]" >&2
  echo "  without --apply this is a dry run: it prints commands and calls no API" >&2
}

[ -n "$REPO" ] || { usage; exit 2; }
case "$REPO" in
  */*) ;;
  *) echo "error: expected OWNER/REPO, got '$REPO'" >&2; exit 2 ;;
esac

APPLY=0
case "$MODE" in
  "") ;;
  --apply) APPLY=1 ;;
  *) usage; exit 2 ;;
esac

require() {
  command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is not installed" >&2; exit 1; }
}
require gh

if [ "$APPLY" = 1 ]; then
  gh auth status >/dev/null 2>&1 || { echo "error: gh is not authenticated; run: gh auth login" >&2; exit 1; }
fi

# api METHOD PATH [JSON_BODY]
api() {
  local method="$1" api_path="$2" body="${3:-}"
  local url="repos/$REPO$api_path"
  if [ "$APPLY" = 1 ]; then
    echo "+ gh api -X $method $url${body:+ --input -}"
    if [ -n "$body" ]; then
      printf '%s\n' "$body" | gh api -X "$method" "$url" --input - >/dev/null
    else
      gh api -X "$method" "$url" >/dev/null
    fi
  else
    echo "+ gh api -X $method $url"
    if [ -n "$body" ]; then
      printf '%s\n' "$body" | sed 's/^/    /'
    fi
  fi
}

echo "== repository merge settings: squash only, delete branch on merge =="
api PATCH "" '{"allow_squash_merge":true,"allow_merge_commit":false,"allow_rebase_merge":false,"delete_branch_on_merge":true}'

echo "== security features: secret scanning, push protection, Dependabot updates =="
api PATCH "" '{"security_and_analysis":{"secret_scanning":{"status":"enabled"},"secret_scanning_push_protection":{"status":"enabled"}}}'
api PUT "/vulnerability-alerts"
api PUT "/automated-security-fixes"

echo "== ruleset: main requires a PR and the ci + pr-title checks =="
api POST "/rulesets" '{"name":"main","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":false,"require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"ci"},{"context":"pr-title"}]}}]}'

echo "== ruleset: tags v* cannot be moved, deleted or force-pushed =="
api POST "/rulesets" '{"name":"release-tags","target":"tag","enforcement":"active","conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"update"}]}'

echo "== milestones =="
milestone() {
  local title="$1" description="$2"
  if [ "$APPLY" = 1 ]; then
    local titles
    titles=$(gh api "repos/$REPO/milestones?state=all" --paginate --jq '.[].title')
    if [[ $'\n'"$titles"$'\n' == *$'\n'"$title"$'\n'* ]]; then
      echo "= milestone '$title' already exists"
    else
      echo "+ gh api -X POST repos/$REPO/milestones -f title='$title'"
      gh api -X POST "repos/$REPO/milestones" -f title="$title" -f description="$description" >/dev/null
    fi
  else
    echo "+ gh api -X POST repos/$REPO/milestones -f title='$title' -f description='$description' (skipped if it exists)"
  fi
}
milestone "v0.1.0" "First experimental version"
milestone "v1.0" "First stable version"

echo "== labels =="
if [ "$APPLY" = 1 ]; then
  echo "+ gh workflow run sync-labels.yml -R $REPO"
  gh workflow run sync-labels.yml -R "$REPO"
else
  echo "+ gh workflow run sync-labels.yml -R $REPO"
fi

cat <<'NOTE'

Notes:
- Rulesets on a private repository require GitHub Pro (or Team/Enterprise).
- Secret scanning on a private repository may require GitHub Advanced Security.
- The sync-labels workflow must exist on the default branch; push the template first.
- Re-running --apply is safe for settings and rulesets that already exist, except the rulesets:
  a second run creates duplicates, so delete the old ones first if you change the rules.
NOTE
