#!/usr/bin/env bash
# Local-only check for the maintainer's real identifiers.
# Patterns (one extended regex per line, '#' comments) live in the untracked,
# git-ignored file .identity-patterns so they are never committed.
# Usage: scripts/check-identity.sh [--staged]
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
patterns=".identity-patterns"
if [[ ! -s "$patterns" ]]; then
  echo "identity check: no $patterns file, skipped (create it locally to enable)"
  exit 0
fi
clean="$(mktemp)"; trap 'rm -f "$clean"' EXIT
grep -vE '^\s*(#|$)' "$patterns" > "$clean" || true
[[ -s "$clean" ]] || { echo "identity check: $patterns has no patterns, skipped"; exit 0; }

if [[ "${1:-}" == "--staged" ]]; then
  # Added lines only; print file names, never the matching text.
  hits="$(git diff --cached --name-only -z | while IFS= read -r -d '' f; do
    git diff --cached -U0 -- "$f" | grep -E '^\+' | grep -v '^+++ ' | grep -qiEf "$clean" && echo "$f"
  done || true)"
else
  hits="$(git grep -IilEf "$clean" -- . ':!package-lock.json' || true)"
fi
if [[ -n "$hits" ]]; then
  echo "identity check: personal identifiers found in:" >&2
  echo "$hits" | sed 's/^/  /' >&2
  exit 1
fi
echo "identity check: clean"
