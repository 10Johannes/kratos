#!/usr/bin/env bash
# Kratos host wrapper (kx) --- sanctioned entry point for target-touching commands.
# Validates scope, adapts SOCKS flags, syncs the gateway allowlist, runs in sandbox.
#
# Usage: ./scripts/kx.sh 'nmap -Pn -sV in-scope-host'
# Env:   KRATOS_ENGAGEMENT  slug override
#        KRATOS_DRY_RUN=1   validate only
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE_ALLOWLIST="crt.sh github.com raw.githubusercontent.com api.github.com objects.githubusercontent.com ifconfig.me ipinfo.io ip-api.com"

CMD="${1:-}"
if [[ -z "$CMD" ]]; then echo 'usage: kx "<command>"' >&2; exit 1; fi

# ------ config (jq if present, else defaults) ------------------------------------------------------------------------------------------------
SCOPE_ENFORCEMENT="strict"
EGRESS_PROFILE="wireguard"
if [[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1; then
  SCOPE_ENFORCEMENT="$(jq -r '.scope_enforcement // "strict"' "$ROOT/pentest.json")"
  EGRESS_PROFILE="$(jq -r '.egress.profile // "wireguard"' "$ROOT/pentest.json")"
fi

# ------ engagement ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
SLUG="${KRATOS_ENGAGEMENT:-}"
if [[ -z "$SLUG" ]]; then
  mapfile -t dirs < <(find "$ROOT/.pentest/engagement" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)
  if [[ ${#dirs[@]} -eq 1 ]]; then SLUG="$(basename "${dirs[0]}")"
  elif [[ ${#dirs[@]} -gt 1 ]]; then echo "Multiple engagements --- set KRATOS_ENGAGEMENT" >&2; exit 1
  else echo "No engagement found --- run engagement-start first" >&2; exit 1; fi
fi
SCOPE_FILE="$ROOT/.pentest/engagement/$SLUG/scope.txt"

# ------ helpers ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
is_service() { local h="${1,,}"; for s in $SERVICE_ALLOWLIST; do [[ "$h" == "$s" || "$h" == *".$s" ]] && return 0; done; return 1; }

in_cidr() { # ip cidr
  local ip="$1" cidr="$2"
  [[ "$cidr" != */* ]] && { [[ "$ip" == "$cidr" ]]; return; }
  local net="${cidr%/*}" bits="${cidr#*/}"
  awk -v ip="$ip" -v net="$net" -v bits="$bits" 'BEGIN{
    split(ip,a,"."); split(net,b,".");
    if (bits>32 || bits<0 || length(a)!=4 || length(b)!=4) exit 1;
    for(i=1;i<=4;i++){ if(a[i]<0||a[i]>255||b[i]<0||b[i]>255) exit 1 }
    v=(a[1]*16777216)+(a[2]*65536)+(a[3]*256)+a[4];
    n=(b[1]*16777216)+(b[2]*65536)+(b[3]*256)+b[4];
    div=2^(32-bits);
    exit !(int(v/div)==int(n/div));
  }'
}

in_scope() { # host
  local h="$1" t v
  [[ -f "$SCOPE_FILE" ]] || return 1
  while IFS= read -r raw; do
    line="${raw%%#*}"; line="$(echo "$line" | xargs)"
    [[ -z "$line" || "$line" == "!"* ]] && continue
    t="${line%%:*}"; v="${line#*:}"
    case "$t" in
      host) [[ "${h,,}" == "${v,,}" || "${h,,}" == *".${v,,}" ]] && return 0 ;;
      ip)   [[ "$h" == "$v" ]] && return 0 ;;
      cidr) in_cidr "$h" "$v" && return 0 ;;
    esac
  done < "$SCOPE_FILE"
  return 1
}

is_private() { [[ "$1" =~ ^(127\.|10\.|192\.168\.|169\.254\.|0\.) ]] || [[ "$1" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]]; }

# ------ adaptation ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
if [[ "$EGRESS_PROFILE" == "proxychains" ]]; then
  if [[ "$CMD" =~ (^|[[:space:]\;\&\|])masscan([[:space:]]|$) ]]; then
    echo "masscan cannot traverse SOCKS (raw sockets) --- use nmap -sT or wireguard egress." >&2
    exit 1
  fi
  CMD="${CMD// -sS/ -sT -Pn}"
  CMD="proxychains4 -q $CMD"
fi

# ------ scope validation ---------------------------------------------------------------------------------------------------------------------------------------------------------------
if [[ "$SCOPE_ENFORCEMENT" == "strict" && -s "$SCOPE_FILE" ]]; then
  blocked=0
  while read -r host; do
    [[ -z "$host" ]] && continue
    in_scope "$host" && continue
    is_service "$host" && continue
    [[ "$host" == "localhost" || "$host" == "127.0.0.1" ]] && continue
    echo "BLOCKED (out of scope): $host" >&2
    blocked=1
  done < <(grep -oE 'https?://[^/[:space:]"'"'"'<>]+' <<< "$CMD" | sed -E 's#https?://##; s#:[0-9]+$##' | sort -u)

  while read -r ip; do
    [[ -z "$ip" ]] && continue
    is_private "$ip" && continue
    in_scope "$ip" && continue
    echo "BLOCKED (out-of-scope IP): $ip" >&2
    blocked=1
  done < <(grep -oE '\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b' <<< "$CMD" | sort -u)

  [[ $blocked -eq 1 ]] && exit 2
fi

if [[ "${KRATOS_DRY_RUN:-0}" == "1" ]]; then
  echo "DRY RUN - would run inside kratos-tools: cd /workspace && $CMD"
  exit 0
fi

# egress health gate (fail closed): a dead tunnel must never fall back to the bare IP
EGRESS_ENFORCE="true"
if [[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1; then
  EGRESS_ENFORCE="$(jq -r '.egress.enforce // true' "$ROOT/pentest.json")"
fi
if [[ "$EGRESS_ENFORCE" != "false" && ( "$EGRESS_PROFILE" == "wireguard" || "$EGRESS_PROFILE" == "protonvpn" ) && "${KRATOS_EGRESS_OFFLINE:-0}" != "1" ]]; then
  running="$(docker inspect -f '{{.State.Running}}' kratos-vpn-gateway 2>/dev/null || echo false)"
  if [[ "$running" != "true" ]]; then
    echo "EGRESS DOWN: kratos-vpn-gateway is not running." >&2
    echo "  start: docker compose -f docker/compose.egress.yml up -d" >&2
    echo "  check: ./scripts/egress-check.sh" >&2
    exit 3
  fi
  hs="$(docker exec kratos-vpn-gateway wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)"
  now="$(date +%s)"
  if [[ -z "${hs:-}" || "$hs" -eq 0 || $((now - hs)) -gt 300 ]]; then
    echo "EGRESS UNHEALTHY: no recent WireGuard handshake." >&2
    echo "  likely causes: subscription expired, key revoked, account changed, endpoint blocked." >&2
    echo "  diagnose: ./scripts/egress-check.sh" >&2
    echo "  lab override (NOT for client work): KRATOS_EGRESS_OFFLINE=1" >&2
    exit 3
  fi
fi

docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/config/engagement/$SLUG/scope.txt" >/dev/null 2>&1 || true
docker exec kratos-tools ln -sfn "/engagements/$SLUG" /engagements/current >/dev/null
docker exec kratos-tools bash -lc "cd /workspace && $CMD"
