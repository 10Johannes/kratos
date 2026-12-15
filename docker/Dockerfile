# Kratos sandbox — Kali rolling base, tools from tools.yml
FROM kalilinux/kali-rolling:latest

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive

# bootstrap: python + yaml so the manifest installer can run
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl python3 python3-yaml \
 && rm -rf /var/lib/apt/lists/*

COPY tools.yml        /opt/kratos/tools.yml
COPY install-tools.py /opt/kratos/install-tools.py

ARG PROFILE=core
# Everything installed in one layer, then the build-only toolchain and caches are
# removed in the same layer. Deleting them in a later RUN would not reclaim space:
# the bytes are already committed to this layer.
RUN python3 /opt/kratos/install-tools.py --tools /opt/kratos/tools.yml --profile ${PROFILE} \
 && (apt-get purge -y --auto-remove golang >/dev/null 2>&1 || true) \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache/go-build /root/go/pkg/mod /root/.cache/pip /tmp/*

# /workspace is a symlink to the current engagement:
#   docker exec kratos-tools ln -sfn /engagements/<slug> /engagements/current
# so every playbook can keep using absolute /workspace/... paths.
RUN mkdir -p /engagements && ln -sfn /engagements/current /workspace

ENV KRATOS_PROFILE=${PROFILE}
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
ENV GHIDRA_INSTALL_DIR=/opt/ghidra

CMD ["sleep", "infinity"]
