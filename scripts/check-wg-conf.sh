#!/usr/bin/env bash
# Validate a WireGuard config for the Kratos gateway WITHOUT printing keys.
# Usage: ./scripts/check-wg-conf.sh [path]   (default: docker/secrets/wg0.conf)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILE="$ROOT/docker/secrets/wg0.conf"
ROTATION_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rotation-only) ROTATION_ONLY=1; shift ;;
    -*) echo "unknown option: $1" >&2; exit 1 ;;
    *) FILE="$1"; shift ;;
  esac
done
fail=0; warn=0
pass() { echo "PASS  $1"; }
warn() { echo "WARN  $1"; warn=$((warn+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }

# Rotation proof (W6.2): an old key file renamed to .bak/.fallback/.old is NOT proof of revocation.
# `wg0.revoked` may record "<sha256-of-old-private-key>  <provider revocation reference>" lines.
get_pk() {
  awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{sub(/^[^=]*=/,""); gsub(/^[[:space:]]+|[[:space:]]+$/,""); print; exit}' "$1" 2>/dev/null || true
}
key_hash() { printf '%s' "$1" | sha256sum 2>/dev/null | awk '{print $1}'; }
rotation_check() {
  local active active_hash dir f key h ref name
  dir="$(dirname "$FILE")"
  if [[ ! -s "$FILE" ]]; then
    bad "no active WireGuard config - cannot verify rotation proof"
    return 0
  fi
  active="$(get_pk "$FILE")"
  if [[ -z "$active" ]]; then
    bad "active WireGuard config has no PrivateKey - cannot verify rotation proof"
    return 0
  fi
  active_hash="$(key_hash "$active")"
  local found=0
  for f in "$dir"/*; do
    [[ -f "$f" ]] || continue
    [[ "$(basename "$f")" == "$(basename "$FILE")" ]] && continue
    case "$f" in *.example) continue ;; esac
    key="$(get_pk "$f")"
    [[ -n "$key" ]] || continue
    found=1
    name="$(basename "$f")"
    h="$(key_hash "$key")"
    ref=""
    if [[ -f "$dir/wg0.revoked" ]]; then
      ref="$(awk -v h="$h" 'BEGIN{IGNORECASE=1} $1==h && NF>=2 { $1=""; sub(/^[ \t]+/,""); print; exit }' "$dir/wg0.revoked" 2>/dev/null || true)"
    fi
    if [[ "$h" == "$active_hash" ]]; then
      bad "WireGuard rotation NOT proven: $name carries the ACTIVE private key (still-active, not rotated)"
    elif [[ -n "$ref" ]]; then
      warn "old WireGuard key in $name is recorded as revoked (ref: $ref); remove the old file"
    else
      bad "WireGuard rotation NOT proven: old WireGuard key still-active/unrevoked in renamed file $name (a renamed file is not revocation; record it in wg0.revoked and remove it)"
    fi
  done
  if [[ $found -eq 0 ]]; then
    pass "WireGuard rotation proof: no old private-key material in $(basename "$dir")/"
  fi
}

if [[ $ROTATION_ONLY -eq 1 ]]; then
  rotation_check
  if [[ $fail -gt 0 ]]; then exit 1; fi
  exit 0
fi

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
rotation_check

echo
echo "$fail failure(s), $warn warning(s)"
if [[ $fail -gt 0 ]]; then echo "NOT READY"; exit 1; fi
echo "CONFIG OK - restart the stack: docker compose -f docker/compose.egress.yml up -d --force-recreate"
