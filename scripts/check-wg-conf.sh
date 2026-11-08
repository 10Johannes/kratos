#!/usr/bin/env bash
# Validate a WireGuard config for the Kratos gateway WITHOUT printing keys.
# Usage: ./scripts/check-wg-conf.sh [path]   (default: docker/secrets/wg0.conf)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILE="${1:-$ROOT/docker/secrets/wg0.conf}"
fail=0; warn=0
pass() { echo "PASS  $1"; }
warn() { echo "WARN  $1"; warn=$((warn+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }

echo "Checking WireGuard config: $FILE"
echo
if [[ ! -s "$FILE" ]]; then bad "file missing or empty"; echo; echo "NOT READY"; exit 1; fi

get_section() { awk -v sec="[$1]" '
  $0 ~ "^[[:space:]]*"sec"[[:space:]]*$" {insec=1; next}
  /^[[:space:]]*\[/ {insec=0}
  insec && /=/ {split($0,kv,"="); k=tolower(kv[1]); gsub(/[[:space:]]/,"",k); v=kv[2]; gsub(/^[[:space:]]+|[[:space:]]+$/,"",v); print k"="v}
' "$FILE"; }

IFACE="$(get_section Interface)"
PEER="$(get_section Peer)"
val() { grep -m1 "^$1=" <<< "$2" | cut -d= -f2- || true; }

PK="$(val privatekey "$IFACE")"; ADDR="$(val address "$IFACE")"; DNS="$(val dns "$IFACE")"
PUB="$(val publickey "$PEER")"; EP="$(val endpoint "$PEER")"; AIPS="$(val allowedips "$PEER")"; KEEP="$(val persistentkeepalive "$PEER")"

[[ -n "$IFACE" ]] || bad "missing [Interface] section"
[[ -n "$PEER"  ]] || bad "missing [Peer] section"
[[ -n "$PK"   ]] && { [[ ${#PK} -eq 44 ]] && pass "Interface.PrivateKey present (44 chars)" || warn "Interface.PrivateKey length ${#PK} - expected 44"; } || bad "missing Interface.PrivateKey"
if [[ "$ADDR" =~ [0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2} ]] || [[ "$ADDR" =~ [0-9a-fA-F:]+/[0-9]{1,3} ]]; then
  pass "Interface.Address set (IPv4/IPv6 CIDR list)"
else
  bad "missing/invalid Interface.Address"
fi
[[ -n "$DNS" ]] && warn "Interface.DNS present - the gateway strips it (harmless)"
[[ -n "$PUB" ]] && { [[ ${#PUB} -eq 44 ]] && pass "Peer.PublicKey present (44 chars)" || warn "Peer.PublicKey length ${#PUB}"; } || bad "missing Peer.PublicKey"
[[ "$EP" =~ ^[^:[:space:]]+:[0-9]{1,5}$ ]] && pass "Peer.Endpoint set (host:port)" || bad "missing/invalid Peer.Endpoint"
if [[ "$AIPS" == *0.0.0.0/0* ]] || { [[ "$AIPS" == *0.0.0.0/1* ]] && [[ "$AIPS" == *128.0.0.0/1* ]]; }; then
  pass "Peer.AllowedIPs covers IPv4 default route"
else
  bad "Peer.AllowedIPs must include 0.0.0.0/0 (or split /1 routes)"
fi
[[ -z "$KEEP" ]] && warn "Peer.PersistentKeepalive missing - recommend 25"

echo
echo "$fail failure(s), $warn warning(s)"
if [[ $fail -gt 0 ]]; then echo "NOT READY"; exit 1; fi
echo "CONFIG OK - restart the stack: docker compose -f docker/compose.egress.yml up -d --force-recreate"
