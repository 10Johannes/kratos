#!/usr/bin/env bash
# Kratos egress health check - detects a dead tunnel before an engagement does.
# Catches: expired subscription / revoked key / account change / blocked endpoint.
# Usage: ./scripts/egress-check.sh [max_handshake_seconds]   (default 300)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAX="${1:-300}"
fail=0; warn=0
pass() { echo "PASS  $1"; }
warn() { echo "WARN  $1"; warn=$((warn+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }

echo "Kratos egress check"
echo

if [[ -f "$ROOT/scripts/termux/runtime.sh" ]]; then
  # shellcheck disable=SC1091
  . "$ROOT/scripts/termux/runtime.sh"
  if termux_runtime_selected; then
    warn "runtime=termux: Docker WireGuard gateway is not used; egress is unmanaged (Android VPN / NetHunter)"
    ip="$(curl -s --max-time 12 https://ifconfig.me 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -n "$ip" ]]; then echo "INFO  public IP via host curl: $ip (informational only; no tunnel attestation)"; fi
    echo
    echo "EGRESS UNMANAGED (wrapper-only runtime; cannot verify tunnel/DNS leak protection)"
    exit 2
  fi
fi

EXPECTED_IP=""
[[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1 && \
  EXPECTED_IP="$(jq -r '.egress.expected_ip // empty' "$ROOT/pentest.json")"

running="$(docker inspect -f '{{.State.Running}}' kratos-vpn-gateway 2>/dev/null || echo false)"
if [[ "$running" != "true" ]]; then
  bad "gateway not running - docker compose -f docker/compose.egress.yml up -d"
  echo; echo "$fail failure(s), $warn warning(s)"; echo "EGRESS UNHEALTHY"; exit 1
fi
pass "gateway container running"

hs="$(docker exec kratos-vpn-gateway wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)"
now="$(date +%s)"
if [[ -z "${hs:-}" ]]; then
  bad "wg0 interface not up - tunnel failed (docker logs kratos-vpn-gateway)"
elif [[ "$hs" -eq 0 ]]; then
  bad "no WireGuard handshake yet - subscription/account invalid or endpoint unreachable"
else
  age=$((now - hs))
  if [[ $age -gt $MAX ]]; then
    bad "last handshake ${age}s ago (> ${MAX}s) - tunnel stale; subscription expired or config rotated?"
  elif [[ $age -gt 120 ]]; then
    warn "last handshake ${age}s ago (slightly stale)"
  else
    pass "WireGuard handshake fresh (${age}s)"
  fi
fi

ip="$(docker exec kratos-tools curl -s --max-time 12 https://ifconfig.me 2>/dev/null | tr -d '[:space:]')"
if [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  pass "egress IP: $ip"
  if [[ -n "$EXPECTED_IP" && "$ip" != "$EXPECTED_IP" ]]; then
    warn "egress IP differs from expected_ip ($EXPECTED_IP) - account/IP rotation?"
  fi
  mkdir -p "$ROOT/.pentest"
  baseline="$ROOT/.pentest/egress-baseline.json"
  if [[ -f "$baseline" ]] && command -v jq >/dev/null 2>&1; then
    prev="$(jq -r '.ip // empty' "$baseline")"
    [[ -n "$prev" && "$prev" != "$ip" ]] && warn "egress IP changed since baseline ($prev -> $ip)"
  fi
  printf '{"ip":"%s","checked":"%s"}\n' "$ip" "$(date -Iseconds)" > "$baseline"
else
  bad "egress request failed - tunnel down or blocked (fail-closed working; engagement cannot proceed)"
fi

if docker exec kratos-tools getent hosts ifconfig.me >/dev/null 2>&1; then
  pass "DNS resolution through tunnel works"
else
  bad "DNS resolution failed inside the container"
fi

echo
echo "$fail failure(s), $warn warning(s)"
if [[ $fail -gt 0 ]]; then echo "EGRESS UNHEALTHY"; exit 1; fi
echo "EGRESS HEALTHY"
