#!/usr/bin/env bash
set -euo pipefail

# Enforce typed fault/grant classification inside reconciler & translator
# packages: string-sniffing `"not granted"` from condition/compilation
# messages is forbidden outside condition-only observability telemetry.
search_dirs=(
  internal/controller
  internal/gatewayapi
  internal/cloudflare
  internal/cloudflared
  internal/xds
)

violations="$(grep -rnE --include='*.go' --exclude='*_test.go' 'strings\.(Contains|HasPrefix|HasSuffix|EqualFold)\([^)]*"not granted"' "${search_dirs[@]}" || true)"

if [[ -n "${violations}" ]]; then
  echo "ERROR: untyped \"not granted\" string matching found in production code:" >&2
  echo "${violations}" >&2
  exit 1
fi
