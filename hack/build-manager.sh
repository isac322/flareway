#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 <output-path>" >&2
  exit 1
fi

output="$1"
target_os="${TARGETOS:-linux}"
target_arch="${TARGETARCH:-}"
target_variant="${TARGETVARIANT:-}"

if [ -n "${TARGETPLATFORM:-}" ]; then
  case "${TARGETPLATFORM}" in
    */*/*/*)
      echo "invalid TARGETPLATFORM: ${TARGETPLATFORM}" >&2
      exit 1
      ;;
  esac
  IFS='/' read -r plat_os plat_arch plat_variant <<EOF
${TARGETPLATFORM}
EOF
  if [ -z "${plat_os}" ] || [ -z "${plat_arch}" ]; then
    echo "invalid TARGETPLATFORM: ${TARGETPLATFORM}" >&2
    exit 1
  fi
  case "${TARGETPLATFORM}" in
    */*/*)
      if [ -z "${plat_variant}" ]; then
        echo "invalid TARGETPLATFORM: ${TARGETPLATFORM}" >&2
        exit 1
      fi
      ;;
  esac
  target_os="${plat_os}"
  target_arch="${plat_arch}"
  target_variant="${plat_variant:-}"
elif [ -z "${target_arch}" ]; then
  target_arch="$(go env GOARCH)"
fi

if [ -z "${target_os}" ] || [ -z "${target_arch}" ]; then
  echo "invalid target platform: TARGETPLATFORM=${TARGETPLATFORM:-} TARGETOS=${target_os} TARGETARCH=${target_arch}" >&2
  exit 1
fi

if [ "${output}" != "/dev/null" ]; then
  mkdir -p "$(dirname "${output}")"
fi

if [ "${target_arch}" = "arm" ] && [ -n "${target_variant}" ]; then
  goarm="${target_variant#v}"
  case "${goarm}" in
    ""|*[!0-9]*)
      echo "invalid ARM variant: ${target_variant}" >&2
      exit 1
      ;;
  esac
  export GOARM="${goarm}"
fi

CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" \
  go build \
    -mod=readonly \
    -trimpath \
    -buildvcs=false \
    -tags=netgo,osusergo \
    -ldflags="-s -w -buildid=" \
    -o "${output}" \
    ./cmd
