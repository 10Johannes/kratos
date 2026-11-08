#!/usr/bin/env bash
# Build the Kratos sandbox images. Usage: ./scripts/build-image.sh [core|full]
set -euo pipefail

PROFILE="${1:-core}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[build] kratos-tools:${PROFILE}-v1 (this can take 30-60+ min on first run)"
docker build -t "kratos-tools:${PROFILE}-v1" --build-arg "PROFILE=${PROFILE}" docker

echo "[build] kratos-vpn-gateway:v1"
docker build -t "kratos-vpn-gateway:v1" docker/gateway

echo "[build] OK: kratos-tools:${PROFILE}-v1 + kratos-vpn-gateway:v1"
