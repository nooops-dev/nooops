#!/usr/bin/env bash
# Strips embedded metadata from assets before they are published.
# Usage: scripts/strip-metadata.sh <file> [file...]
# Images, PDFs and office files need exiftool; audio and video need ffmpeg.
set -euo pipefail
[[ $# -gt 0 ]] || { echo "usage: $0 <file> [file...]" >&2; exit 2; }

TMP_FILES=()
cleanup() {
  if [[ ${#TMP_FILES[@]} -gt 0 ]]; then
    rm -f -- "${TMP_FILES[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

for f in "$@"; do
  [[ -f "$f" ]] || { echo "skip (not a file): $f" >&2; continue; }
  safe_f="$f"
  if [[ "$safe_f" == -* ]]; then
    safe_f="./$safe_f"
  fi
  case "${f,,}" in
    *.mp4|*.mov|*.m4v|*.webm|*.mkv|*.mp3|*.m4a|*.wav|*.ogg)
      command -v ffmpeg >/dev/null || { echo "ffmpeg is required for $f" >&2; exit 1; }
      ext="${f##*.}"
      tmp="$(mktemp "$(dirname -- "$safe_f")/.strip-XXXXXX.${ext}")"
      TMP_FILES+=("$tmp")
      ffmpeg -nostdin -loglevel error -y -i "$safe_f" -map 0 -map_metadata -1 -map_chapters -1 -c copy "$tmp"
      mv -f -- "$tmp" "$safe_f"
      ;;
    *)
      command -v exiftool >/dev/null || { echo "exiftool is required for $f" >&2; exit 1; }
      exiftool -q -all= -overwrite_original -- "$f"
      ;;
  esac
  echo "stripped: $f"
done
