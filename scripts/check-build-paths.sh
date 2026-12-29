#!/usr/bin/env bash
# Fails if published bundles embed absolute build paths from a developer machine.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
status=0
for f in ui/public/cli.mjs ui/public/nooopsd.mjs daemon/nooopsd.mjs daemon/launcher.mjs daemon/updater.mjs; do
  [[ -f "$f" ]] || continue
  # /home/<name>/, /Users/<name>/, C:\Users\<name>\ - placeholders in angle brackets are fine.
  if n="$(grep -cE '(/home/|/Users/|[A-Za-z]:\\\\?Users\\\\?)[A-Za-z][A-Za-z0-9._-]*[/\\]' "$f")" && [[ "$n" -gt 0 ]]; then
    echo "build path check: $f contains $n line(s) with a user directory path" >&2
    status=1
  fi
done
[[ $status -eq 0 ]] && echo "build path check: clean"
exit $status
