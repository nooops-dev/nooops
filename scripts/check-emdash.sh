#!/usr/bin/env bash
# Blocks Unicode em-dash (U+2014) in tracked source and documentation files.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
EMDASH=$'\xe2\x80\x94'
if git grep -nF "$EMDASH" -- ':!ui/public/*' ':!package-lock.json'; then
  echo "em-dash check: forbidden Unicode em-dash (U+2014) found in tracked files." >&2
  exit 1
fi
echo "em-dash check: clean"
