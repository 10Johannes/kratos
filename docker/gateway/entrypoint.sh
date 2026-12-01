#!/bin/bash
# Kratos egress gateway entrypoint.
# Fail-closed by design: the kill-switch is applied BEFORE the tunnel comes up.
# If the WireGuard config is missing or the tunnel fails, egress stays blocked.
set -euo pipefail

CONF=/etc/wireguard/wg0.conf
RUN_CONF=/run/wg0.conf

log() { printf '[kratos-gateway] %s\n' "$*"; }

apply_killswitch() {
  local ep_ip="${1:-}" ep_port="${2:-}" allow_endpoint=""
  # Only punch the endpoint hole when there is an endpoint to punch it for. Interpolating empty
  # values produced `ip daddr 0.0.0.0 udp dport 0 accept` in the fail-closed ruleset -- a rule that
  # matches nothing, in the one place where a rule that matches something would be a hole.
  if [[ -n "$ep_ip" && -n "$ep_port" && "$ep_port" != "0" ]]; then
    allow_endpoint="    ip daddr ${ep_ip} udp dport ${ep_port} accept
    ip daddr ${ep_ip} tcp dport ${ep_port} accept"
  fi
  nft -f - <<RULES
table inet kratos {
  set allowed4 { type ipv4_addr; flags interval; }
  set allowed6 { type ipv6_addr; flags interval; }
  set services4 { type ipv4_addr; flags interval; }
  chain out {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state established,related accept
${allow_endpoint}
    oifname "wg0" udp dport 53 accept
    oifname "wg0" tcp dport 53 accept
    oifname "wg0" ip daddr @allowed4 accept
    oifname "wg0" ip6 daddr @allowed6 accept
    oifname "wg0" ip daddr @services4 tcp dport { 80, 443 } accept
  }
}
RULES
}

if [[ ! -s "$CONF" ]]; then
  log "FATAL: $CONF missing or empty --- applying fail-closed kill-switch (no egress)."
  log "Drop your WireGuard config at docker/secrets/wg0.conf and restart the stack."
  apply_killswitch "" ""
  exec sleep infinity
fi

# Parse the peer endpoint so the tunnel itself can reach it before wg0 exists.
ENDPOINT=$(awk -F'=' '/^[[:space:]]*Endpoint/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$CONF")
EP_IP=${ENDPOINT%:*}
EP_PORT=${ENDPOINT##*:}
if [[ -z "$EP_IP" || -z "$EP_PORT" ]]; then
  log "FATAL: no usable Endpoint in wg0.conf --- failing closed."
  apply_killswitch "" ""
  exec sleep infinity
fi

log "applying kill-switch (tunnel endpoint ${EP_IP}:${EP_PORT}, everything else denied)"
apply_killswitch "$EP_IP" "$EP_PORT"

# Strip DNS = lines: resolvconf is not present in the container; DNS is set
# on the tools container via compose and forced through the tunnel by the
# "udp/tcp 53 via wg0" rules above.
grep -v '^[[:space:]]*DNS[[:space:]]*=' "$CONF" > "$RUN_CONF"
chmod 600 "$RUN_CONF"

log "bringing up the tunnel"
if ! wg-quick up "$RUN_CONF" 2>/tmp/wg.err; then
  log "kernel WireGuard failed, trying userspace implementation"
  if ! WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go wg-quick up "$RUN_CONF" 2>>/tmp/wg.err; then
    cat /tmp/wg.err >&2 || true
    log "FATAL: tunnel could not be established --- egress remains blocked (fail-closed)."
    exec sleep infinity
  fi
fi

log "tunnel up"
# Sync every engagement's scope into one union allowlist. The glob test must not be
# written as [[ -f dir/*/file ]]: with two or more engagements that test fails, the
# fallback below flushes the sets the loop just filled, and egress goes dark while
# kx still reports a healthy tunnel. Only the first sync flushes; the rest add to it.
shopt -s nullglob
scope_files=(/config/engagement/*/scope.txt)
shopt -u nullglob
if (( ${#scope_files[@]} == 0 )); then
  # no engagement scope yet: build the service allowlist so OSINT + egress checks work
  /usr/local/bin/scope-sync.sh /config/scope.txt || true
else
  first=1
  for f in "${scope_files[@]}"; do
    if (( first )); then
      /usr/local/bin/scope-sync.sh "$f" || true
      first=0
    else
      SCOPE_FLUSH=0 /usr/local/bin/scope-sync.sh "$f" || true
    fi
  done
fi
log "ready --- egress is tunnel-only, deny-by-default, scope allowlist enforced"
exec sleep infinity
