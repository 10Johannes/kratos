#!/usr/bin/env bash
# Sync the Kratos playbook library into a Cline and/or Freebuff workspace.
#   ./scripts/sync-playbooks.sh <target-dir> [all|cline|freebuff] [--force]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-.}"
HARNESS="${2:-all}"
FORCE=0; [[ "${3:-}" == "--force" ]] && FORCE=1

mkdir -p "$TARGET"
TARGET="$(cd "$TARGET" && pwd)"

DESTS=()
[[ "$HARNESS" == "all" || "$HARNESS" == "cline" ]] && DESTS+=("$TARGET/.cline/skills")
[[ "$HARNESS" == "all" || "$HARNESS" == "freebuff" ]] && DESTS+=("$TARGET/.agents/skills")
for d in "${DESTS[@]}"; do mkdir -p "$d"; done

count=0
for domain in "$ROOT"/playbooks/*/; do
  for pb in "$domain"*/; do
    [[ -f "${pb}SKILL.md" ]] || continue
    name="$(basename "$pb")"
    for destRoot in "${DESTS[@]}"; do
      mkdir -p "$destRoot/$name"
      cp -f "${pb}SKILL.md" "$destRoot/$name/SKILL.md"
      [[ -f "${pb}templates.md" ]] && cp -f "${pb}templates.md" "$destRoot/$name/templates.md"
      [[ -d "${pb}docs" ]] && cp -Rf "${pb}docs" "$destRoot/$name/"
    done
    count=$((count + 1))
  done
done
echo "PASS  synced $count playbooks to ${#DESTS[@]} skills director(y/ies)"

if [[ "$HARNESS" == "all" || "$HARNESS" == "cline" ]]; then
  mkdir -p "$TARGET/.clinerules"
  RULES="$TARGET/.clinerules/pentest.md"
  if [[ $FORCE -eq 1 || ! -f "$RULES" ]]; then
    cat > "$RULES" <<EOF
# Kratos pentest rules (always on)

Playbooks: $ROOT/playbooks (skills synced into .cline/skills/).

1. Read playbooks/_meta/engagement-start/SKILL.md and engagement-conventions/SKILL.md before any phase.
2. Follow playbooks/<domain>/<name>/SKILL.md phases in order.
3. EVERY target-touching command goes through: $ROOT/scripts/kx.sh "<command>" (enforces scope + egress, runs in kratos-tools). Never run tools on the host.
4. Only targets in the engagement scope; default to proof-first markers and continue as the finding and scope require; record blast radius and rollback before destructive actions. DoS/availability attacks are excluded by design.
5. Evidence under .pentest/engagement/<slug>/evidence/; findings in findings.md.
6. Check egress before active phases: $ROOT/scripts/egress-check.sh. If unhealthy, stop.
7. Authorized engagements only.

Note: Cline Skills is experimental - enable Settings -> Features -> Enable Skills.
EOF
    echo "PASS  Cline rules -> $RULES"
  else
    echo "SKIP  Cline rules already exist (pass --force to overwrite)"
  fi
fi

if [[ "$HARNESS" == "all" || "$HARNESS" == "freebuff" ]]; then
  AGENTS="$TARGET/AGENTS.md"
  # The managed block is read by every harness, so it needs both shell dialects with a
  # path that actually resolves in each one.
  WROOT="$ROOT"
  command -v cygpath >/dev/null 2>&1 && WROOT="$(cygpath -w "$ROOT")"
  BLOCK=$(cat <<EOF
<!-- kratos:begin -->
# Kratos engagement instructions

Toolkit: $ROOT - playbook library synced to .agents/skills/.

1. Read $ROOT/playbooks/_meta/engagement-start/SKILL.md and engagement-conventions/SKILL.md first.
2. Follow $ROOT/playbooks/<domain>/<name>/SKILL.md phases in order.
3. Run every target-touching command through the kx wrapper: "$ROOT/scripts/kx.sh" "<command>" (bash/Git Bash); "$WROOT\scripts\kx.ps1" "<command>" (PowerShell); powershell.exe -NoProfile -File "$WROOT\scripts\kx.ps1" "<command>" (Git Bash on Windows). It enforces scope + egress and runs the command inside kratos-tools. Never run tools on the host.
4. Only targets in the engagement scope; default to proof-first markers and continue as the finding and scope require; record blast radius and rollback before destructive actions. DoS/availability attacks are excluded by design.
5. Artifacts under .pentest/engagement/<slug>/; evidence in evidence/.
6. Check egress before active phases: $ROOT/scripts/egress-check.sh. If unhealthy, stop.
7. Authorized engagements only.
<!-- kratos:end -->
EOF
)
  if [[ -f "$AGENTS" ]] && grep -q "<!-- kratos:begin -->" "$AGENTS"; then
    awk -v block="$BLOCK" '
      /<!-- kratos:begin -->/ { print block; skip=1; next }
      /<!-- kratos:end -->/ { skip=0; next }
      !skip { print }
    ' "$AGENTS" > "$AGENTS.tmp" && mv "$AGENTS.tmp" "$AGENTS"
    echo "PASS  AGENTS.md kratos block updated"
  elif [[ -f "$AGENTS" ]]; then
    printf "\n\n%s\n" "$BLOCK" >> "$AGENTS"
    echo "PASS  AGENTS.md kratos block appended"
  else
    printf "%s\n" "$BLOCK" > "$AGENTS"
    echo "PASS  AGENTS.md created"
  fi
fi

# ---- Freebuff MCP config (generated; gitignored) -----------------------------
# Freebuff's CLI reads .agents/mcp.json (Desktop uses Settings -> MCP / Connectors instead).
# The file holds an absolute path, so it is generated per workspace and never committed.
if [[ "$HARNESS" == "all" || "$HARNESS" == "freebuff" ]]; then
  MCP_FILE="$TARGET/.agents/mcp.json"
  MCP_PATH="$ROOT/adapters/mcp/kratos_mcp.py"
  command -v cygpath >/dev/null 2>&1 && MCP_PATH="$(cygpath -m "$MCP_PATH")"
  MCP_PY="python"
  if ! command -v python >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then MCP_PY="python3"; fi
  # No engagement pin by default (1.4): an env pin baked into a long-lived config keeps writing
  # evidence into that engagement after the operator has moved on. Explicit only:
  # KRATOS_MCP_PIN=1 KRATOS_ENGAGEMENT=<slug> ./scripts/sync-playbooks.sh
  MCP_SLUG=""
  if [[ "${KRATOS_MCP_PIN:-0}" == "1" ]]; then MCP_SLUG="${KRATOS_ENGAGEMENT:-}"; fi
  if [[ -n "$MCP_SLUG" ]]; then
    printf '{\n  "mcpServers": {\n    "kratos": {\n      "command": "%s",\n      "args": ["%s"],\n      "env": { "KRATOS_ENGAGEMENT": "%s" }\n    }\n  }\n}\n' \
      "$MCP_PY" "$MCP_PATH" "$MCP_SLUG" > "$MCP_FILE"
    echo "PASS  MCP config -> $MCP_FILE (pinned to engagement: $MCP_SLUG)"
  else
    printf '{\n  "mcpServers": {\n    "kratos": {\n      "command": "%s",\n      "args": ["%s"]\n    }\n  }\n}\n' \
      "$MCP_PY" "$MCP_PATH" > "$MCP_FILE"
    echo "PASS  MCP config -> $MCP_FILE (no engagement pin)"
  fi
fi

echo
echo "Next:"
echo "  Cline:    enable Settings -> Features -> Enable Skills, then type / and pick a skill"
echo "  Freebuff: run 'freebuff' in the workspace (reads AGENTS.md + .agents/skills)"
