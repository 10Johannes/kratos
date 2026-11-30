#!/bin/bash
# Sync the engagement scope allowlist into the gateway's nftables sets.
# Usage (from host via kx):
#   docker exec kratos-vpn-gateway scope-sync /config/engagement/<slug>/scope.txt
set -uo pipefail

SCOPE=${1:-/config/scope.txt}
SERVICES=${2:-/config/services.txt}
log() { printf '[scope] %s\n' "$*"; }

if ! nft list set inet kratos allowed4 >/dev/null 2>&1; then
  log "kill-switch table not ready --- nothing to sync"
  exit 0
fi

# Resolve through the tunnel with a hard bound. The gateway's Docker resolver
# (127.0.0.11) forwards to the compose `dns:` servers outside this namespace, and
# an unbounded dig there stalls the whole entrypoint when the tunnel DNS is slow.
RESOLVER=${SCOPE_DNS:-1.1.1.1}
DIGOPT=(+time=2 +tries=1)

# SCOPE_FLUSH=0 lets a later sync add to the union instead of wiping earlier
# engagements' entries (the gateway serves every engagement at once).
if [[ "${SCOPE_FLUSH:-1}" == "1" ]]; then
  nft flush set inet kratos allowed4 2>/dev/null || true
  nft flush set inet kratos allowed6 2>/dev/null || true
  nft flush set inet kratos services4 2>/dev/null || true
fi

add4() { nft add element inet kratos allowed4 "{ $1 }" 2>/dev/null || true; }
add6() { nft add element inet kratos allowed6 "{ $1 }" 2>/dev/null || true; }
addsvc() { nft add element inet kratos services4 "{ $1 }" 2>/dev/null || true; }

# service allowlist: OSINT + egress-verification services (never targets)
if [[ -s "$SERVICES" ]]; then
  svc=0
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    h="${raw%%#*}"
    h="$(echo "$h" | xargs)"
    [[ -z "$h" ]] && continue
    for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$h" A 2>/dev/null | grep -E '^[0-9.]+$'); do
      addsvc "$ip"; svc=$((svc + 1))
    done
  done < "$SERVICES"
  log "service allowlist refreshed: $svc address(es) from $SERVICES"
fi

if [[ ! -s "$SCOPE" ]]; then
  log "no scope file at $SCOPE --- allowlist empty (deny all)"
  exit 0
fi

count=0
scount=0
while IFS= read -r raw || [[ -n "$raw" ]]; do
  line="${raw%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -z "$line" ]] && continue
  case "$line" in
    "!"*) continue ;;
    service:*)
      # Engagement-scoped service (decision 31): reachable, never a target.
      # Resolves into the services set only - never allowed4/allowed6.
      h="${line#service:}"
      for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$h" A 2>/dev/null | grep -E '^[0-9.]+$'); do
        addsvc "$ip"; scount=$((scount + 1))
      done
      ;;
    host:*)
      h="${line#host:}"
      for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$h" A 2>/dev/null | grep -E '^[0-9.]+$'); do
        add4 "$ip"; count=$((count + 1))
      done
      for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$h" AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$'); do
        add6 "$ip"
      done
      ;;
    ip:*)   add4 "${line#ip:}";  count=$((count + 1)) ;;
    cidr:*)
      c="${line#cidr:}"
      if [[ "$c" == *:* ]]; then add6 "$c"; else add4 "$c"; fi
      count=$((count + 1))
      ;;
    *) log "ignoring unrecognized scope line: $line" ;;
  esac
done < "$SCOPE"

log "allowlist synced: $count entr(y/ies) from $SCOPE"
[[ $scount -gt 0 ]] && log "engagement services added: $scount address(es)"
