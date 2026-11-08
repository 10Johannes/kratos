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

COPY entrypoint.sh  /usr/local/bin/entrypoint.sh
COPY scope-sync.sh  /usr/local/bin/scope-sync.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/scope-sync.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
