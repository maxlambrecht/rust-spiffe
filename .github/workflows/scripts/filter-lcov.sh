#!/usr/bin/env bash
set -euo pipefail

# Keeps only the LCOV records whose source file is under */src/**.
#
# Usage: filter-lcov.sh [lcov_file]   (default: lcov.info)

input_file="${1:-lcov.info}"
tmp_file="${input_file}.tmp"

if [[ ! -f "$input_file" ]]; then
  echo "Error: LCOV file not found: $input_file" >&2
  exit 1
fi

keep=0

# A record starts with SF:<absolute-or-relative-path> and ends with end_of_record.
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" == SF:* ]]; then
    file="${line#SF:}"

    if [[ "$file" == */src/* ]]; then
      keep=1
      printf '%s\n' "$line"
    else
      keep=0
    fi

    continue
  fi

  if [[ $keep -eq 1 ]]; then
    printf '%s\n' "$line"
  fi

  if [[ "$line" == "end_of_record" ]]; then
    keep=0
  fi
done < "$input_file" > "$tmp_file"

mv "$tmp_file" "$input_file"
