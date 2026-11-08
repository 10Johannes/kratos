#!/usr/bin/env bash
# Fetch the curated wordlists into docker/wordlists/ (mounted at /opt/wordlists).
# Usage: ./scripts/fetch-wordlists.sh [--core]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/docker/wordlists"
mkdir -p "$DEST"
CORE=0; [[ "${1:-}" == "--core" ]] && CORE=1

BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master"
FILES=(
  "common.txt|$BASE/Discovery/Web-Content/common.txt|required"
  "passwords-500.txt|$BASE/Passwords/Common-Credentials/500-worst-passwords.txt|required"
  "raft-medium-directories.txt|$BASE/Discovery/Web-Content/raft-medium-directories.txt|optional"
  "raft-large-directories.txt|$BASE/Discovery/Web-Content/raft-large-directories.txt|optional"
  "subdomains-5000.txt|$BASE/Discovery/DNS/subdomains-top1million-5000.txt|optional"
  "usernames-shortlist.txt|$BASE/Usernames/top-usernames-shortlist.txt|optional"
)

missing=0
for entry in "${FILES[@]}"; do
  IFS='|' read -r name url kind <<< "$entry"
  [[ $CORE -eq 1 && "$kind" != "required" ]] && continue
  out="$DEST/$name"
  if [[ -s "$out" && $(wc -c < "$out") -gt 100 ]]; then
    echo "SKIP  $name (already present, $(wc -c < "$out") bytes)"
    continue
  fi
  if curl -fsSL --max-time 180 -o "$out" "$url" && [[ $(wc -c < "$out" 2>/dev/null || echo 0) -gt 100 ]]; then
    echo "PASS  $name ($(wc -c < "$out") bytes)"
  else
    rm -f "$out"
    if [[ "$kind" == "required" ]]; then echo "FAIL  $name (required)"; missing=$((missing+1));
    else echo "WARN  $name (optional)"; fi
  fi
done

echo
if [[ $missing -gt 0 ]]; then echo "WORDLISTS INCOMPLETE"; exit 1; fi
echo "WORDLISTS OK -> $DEST"
