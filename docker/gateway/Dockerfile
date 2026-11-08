# Kratos egress gateway — WireGuard + fail-closed kill-switch + scope allowlist
FROM alpine:3.20

RUN apk add --no-cache \
      wireguard-tools \
      nftables \
      bash \
      bind-tools \
      iproute2 \
      jq \
      curl \
 && (apk add --no-cache wireguard-go || true)

# Docker Desktop mounts /proc/sys read-only. wg-quick writes
# net.ipv4.conf.all.src_valid_mark=1 at runtime; the value is already applied
# by the compose sysctls, so the write is redundant. Shim only that key.
RUN printf '%s\n' \
      '#!/bin/sh' \
      'case "$*" in' \
      '  *net.ipv4.conf.all.src_valid_mark*) exit 0 ;;' \
      '  *) exec /sbin/sysctl "$@" ;;' \
      'esac' > /usr/local/bin/sysctl \
 && chmod +x /usr/local/bin/sysctl

COPY entrypoint.sh  /usr/local/bin/entrypoint.sh
COPY scope-sync.sh  /usr/local/bin/scope-sync.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/scope-sync.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
