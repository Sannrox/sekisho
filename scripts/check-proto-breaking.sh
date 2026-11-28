#!/usr/bin/env bash
# Compare proto/ to the last final v* tag reachable from BASE.
# A reported break passes only when the pull request is marked breaking
# (`type!:` title or a Breaking/Upgrade section) and labelled risk:breaking.
# No final tag, or a tag without proto/, skips: this repository has no proto
# on the wire yet. A tool error (any buf exit other than 0 or 100) stays red
# and cannot be waived.
#
# Usage: BASE=<sha> PR=<n> bash scripts/check-proto-breaking.sh
# Env: GITHUB_REPOSITORY (required to waive a reported break).
set -euo pipefail

fail() {
  printf '::error::%s\n' "$1" >&2
  exit 1
}

[[ -n "${BASE:-}" ]] || fail "BASE is unset; pass the pull request base SHA."

tag="$(git describe --tags --abbrev=0 --match 'v*' --exclude '*-*' "$BASE" 2>/dev/null || true)"
if [[ -z "$tag" ]]; then
  echo "::notice::No final v* tag yet; nothing to compare against."
  exit 0
fi
if ! git cat-file -e "${tag}:proto" 2>/dev/null; then
  echo "::notice::${tag} has no proto/ directory; nothing to compare against."
  exit 0
fi

rc=0
out=""
if [[ ! -d proto ]]; then
  rc=100
  out="proto/ directory was removed against ${tag}."
else
  command -v buf >/dev/null 2>&1 || fail "buf is not on PATH; install it before comparing proto/."
  out="$(buf breaking proto --against ".git#tag=${tag},subdir=proto" --error-format github-actions 2>&1)" || rc=$?
fi
printf '%s\n' "$out"
[[ $rc -eq 0 ]] && exit 0
# buf exits 100 for reported incompatibilities; anything else is a tool error.
if [[ $rc -ne 100 ]]; then
  echo "::error::buf breaking failed without reporting a break (exit ${rc}); see the log."
  exit "$rc"
fi

[[ -n "${PR:-}" ]] || fail "buf breaking found incompatible proto changes against ${tag}, and PR is unset so the break cannot be waived."
[[ -n "${GITHUB_REPOSITORY:-}" ]] || fail "GITHUB_REPOSITORY is unset; cannot read the pull request to waive a proto break."

# Read the live title, body, and labels so an edit plus a re-run is enough.
pr="$(gh pr view "$PR" --repo "$GITHUB_REPOSITORY" --json title,body,labels)"
title="$(jq -r .title <<<"$pr")"
body="$(jq -r .body <<<"$pr")"
bang='^[a-z]+(\([^)]*\))?!:'
marked=false
if [[ "$title" =~ $bang ]] || grep -qE '^(BREAKING[ -]CHANGE|#+ *(Breaking|Upgrade))' <<<"$body"; then
  marked=true
fi
labelled="$(jq '[.labels[].name] | index("risk:breaking") != null' <<<"$pr")"
if [[ "$marked" == true && "$labelled" == true ]]; then
  echo "::notice::Proto break against ${tag} accepted: the pull request is marked breaking and labelled risk:breaking."
  exit 0
fi
echo "::error::buf breaking found incompatible proto changes against ${tag}. Mark the pull request breaking (a 'type!:' title or a '## Breaking' section) and add the risk:breaking label, or keep the change compatible."
exit 1
