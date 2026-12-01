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

# Exclusions are their own sets with a drop rule ahead of the allowlist. Subtracting from an interval
# set cannot express "this CIDR, minus that smaller CIDR", so deny-before-allow is the primitive: an
# include can never re-open an excluded address.
nft add set inet kratos blocked4 '{ type ipv4_addr; flags interval; }' 2>/dev/null || true
nft add set inet kratos blocked6 '{ type ipv6_addr; flags interval; }' 2>/dev/null || true
if ! nft list set inet kratos blocked4 >/dev/null 2>&1 || ! nft list set inet kratos blocked6 >/dev/null 2>&1; then
  log "FATAL: exclusion sets unavailable --- refusing to report a synced allowlist"
  exit 3
fi
if ! nft list chain inet kratos out 2>/dev/null | grep -q '@blocked4'; then
  nft insert rule inet kratos out oifname "wg0" ip daddr @blocked4 drop 2>/dev/null || true
fi
if ! nft list chain inet kratos out 2>/dev/null | grep -q '@blocked6'; then
  nft insert rule inet kratos out oifname "wg0" ip6 daddr @blocked6 drop 2>/dev/null || true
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
  nft flush set inet kratos blocked4 2>/dev/null || true
  nft flush set inet kratos blocked6 2>/dev/null || true
fi

add4() { nft add element inet kratos allowed4 "{ $1 }" 2>/dev/null || true; }
add6() { nft add element inet kratos allowed6 "{ $1 }" 2>/dev/null || true; }
addsvc() { nft add element inet kratos services4 "{ $1 }" 2>/dev/null || true; }
addblock4() { nft add element inet kratos blocked4 "{ $1 }" 2>/dev/null || true; }
addblock6() { nft add element inet kratos blocked6 "{ $1 }" 2>/dev/null || true; }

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
blk=0
while IFS= read -r raw || [[ -n "$raw" ]]; do
  line="${raw%%#*}"
  line="$(echo "$line" | xargs)"
  [[ -z "$line" ]] && continue
  case "$line" in
    "!"*)
      # Exclusion: deny wins over every include and service entry.
      body="$(echo "${line#!}" | xargs)"
      t="${body%%:*}"; v="${body#*:}"
      case "$t" in
        host)
          for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$v" A 2>/dev/null | grep -E '^[0-9.]+$'); do
            addblock4 "$ip"; blk=$((blk + 1))
          done
          for ip in $(dig @"$RESOLVER" "${DIGOPT[@]}" +short "$v" AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$'); do
            addblock6 "$ip"
          done
          ;;
        ip)   addblock4 "$v"; blk=$((blk + 1)) ;;
        cidr)
          if [[ "$v" == *:* ]]; then addblock6 "$v"; else addblock4 "$v"; fi
          blk=$((blk + 1))
          ;;
        *) log "ERROR: unrecognized exclusion NOT enforced: $line" ;;
      esac
      ;;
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
log "exclusions blocked: $blk entr(y/ies)"
[[ $scount -gt 0 ]] && log "engagement services added: $scount address(es)"

# That last test is false whenever an engagement adds no services, and as the final command it made
# the whole sync exit 1 -- callers that check the status reported a failure for a good sync.
exit 0
