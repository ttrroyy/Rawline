#!/bin/bash
# One file of a GitHub branch: raw.githubusercontent.com, then jsDelivr's copy of the same branch, then GitHub again for
# as long as five minutes. GitHub answers 429 to the shared Mac runners, and their curl calls that error 56, which a
# plain --retry does not repeat.
set -euo pipefail

OUT="${1:?usage: download_raw.sh <file> <raw.githubusercontent.com url>}"
URL="${2:?}"
[[ "$URL" =~ ^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$ ]] || { echo "not a raw GitHub address: $URL" >&2; exit 1; }
MIRROR="https://cdn.jsdelivr.net/gh/${BASH_REMATCH[1]}/${BASH_REMATCH[2]}@${BASH_REMATCH[3]}/${BASH_REMATCH[4]}"

curl -fLsS --connect-timeout 20 --retry 2 --retry-all-errors -o "$OUT" "$URL" ||
    curl -fLsS --connect-timeout 20 --retry 2 --retry-all-errors -o "$OUT" "$MIRROR" ||
    curl -fLsS --connect-timeout 20 --retry 8 --retry-all-errors --retry-max-time 300 -o "$OUT" "$URL"
[[ -s "$OUT" ]] || { echo "$URL is empty" >&2; exit 1; }
