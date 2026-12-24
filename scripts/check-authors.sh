#!/usr/bin/env bash
# Checks commit author and committer emails against .github/allowed-authors.txt.
# Usage: scripts/check-authors.sh [<rev-range>]   (default: all of HEAD)
# Warn-only unless AUTHOR_ALLOWLIST_ENFORCE=1. Prints commit ids only, never identities.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
list=".github/allowed-authors.txt"
range="${1:-HEAD}"
bad=0
while IFS='|' read -r sha ae ce; do
  for e in "$ae" "$ce"; do
    if ! grep -vE '^\s*(#|$)' "$list" | grep -qxiF -- "$e"; then
      bad=$((bad + 1)); echo "  $sha"; break
    fi
  done
done < <(git log --format='%h|%ae|%ce' "$range")
if [[ $bad -gt 0 ]]; then
  echo "author check: $bad commit(s) in $range use an identity that is not on the allowlist"
  if [[ "${AUTHOR_ALLOWLIST_ENFORCE:-0}" == "1" ]]; then exit 1; fi
  echo "author check: warn-only (set AUTHOR_ALLOWLIST_ENFORCE=1 to enforce)"
else
  echo "author check: clean ($range)"
fi
