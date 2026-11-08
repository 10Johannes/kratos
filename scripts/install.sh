#!/usr/bin/env bash
# Install the Kratos OpenCode plugin.
#   ./scripts/install.sh            # global: ~/.config/opencode
#   ./scripts/install.sh --project  # project: <toolkit>/.opencode
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCOPE="${1:-}"
if [[ "$SCOPE" == "--project" ]]; then
  TARGET="$ROOT/.opencode"
else
  TARGET="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
fi

mkdir -p "$TARGET/agent"
for f in "$ROOT"/adapters/opencode/agent/*.md; do
  sed "s#__KRATOS_ROOT__#$ROOT#g" "$f" > "$TARGET/agent/$(basename "$f")"
done
echo "PASS  agents -> $TARGET/agent"

CFG="$TARGET/opencode.json"
if [[ -f "$TARGET/opencode.jsonc" ]]; then CFG="$TARGET/opencode.jsonc"; fi
PLUGIN="${ROOT}/adapters/opencode"

if [[ -f "$CFG" ]]; then
  cp "$CFG" "$CFG.bak.$(date +%Y%m%d%H%M%S)"
  echo "PASS  backup created"
  if ! command -v jq >/dev/null 2>&1; then
    echo "FAIL  jq not found - add this to $CFG manually:"
    echo "        \"plugins\": [\"$PLUGIN\"]"
    exit 1
  fi
  TMP="$(mktemp)"
  sed -e 's://.*$::' -e '/\/\*/d' -e '/\*\//d' "$CFG" > "$TMP" 2>/dev/null || true
  if ! jq . "$TMP" >/dev/null 2>&1; then
    rm -f "$TMP"
    echo "FAIL  $CFG is not parseable - add manually:"
    echo "        \"plugins\": [\"$PLUGIN\"]"
    exit 1
  fi
  jq --arg p "$PLUGIN" '.plugins = ((.plugins // []) + [$p] | unique)' "$TMP" > "$CFG.tmp" && mv "$CFG.tmp" "$CFG"
  rm -f "$TMP"
else
  if command -v jq >/dev/null 2>&1; then
    jq -n --arg p "$PLUGIN" '{plugins: [$p]}' > "$CFG"
  else
    printf '{\n  "plugins": ["%s"]\n}\n' "$PLUGIN" > "$CFG"
  fi
fi
echo "PASS  plugin registered -> $CFG"

if [[ ! -f "$ROOT/pentest.json" ]]; then
  cp "$ROOT/pentest.example.json" "$ROOT/pentest.json"
  echo "PASS  pentest.json created from example"
else
  echo "SKIP  pentest.json already exists"
fi

echo
echo "Next steps:"
echo "  1. docker compose -f docker/compose.egress.yml up -d"
echo "  2. ./scripts/egress-check.sh"
echo "  3. Start OpenCode and run /pentest-scan"
