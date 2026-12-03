#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if ! command -v go >/dev/null 2>&1; then
  echo "go is required" >&2
  exit 1
fi

if [[ -n "${KUBEBUILDER_ASSETS:-}" && "${KUBEBUILDER_ASSETS}" != /* ]]; then
  KUBEBUILDER_ASSETS="$(cd "${KUBEBUILDER_ASSETS}" && pwd)"
  export KUBEBUILDER_ASSETS
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/flareway-controller-shards.XXXXXX")"
SHARD_PIDS=()

stop_shards() {
  local pid
  for pid in "${SHARD_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  for pid in "${SHARD_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]]; then
      wait "${pid}" 2>/dev/null || true
    fi
  done
}

cleanup() {
  local status=$?
  stop_shards
  rm -rf "${TMP_DIR}"
  exit "${status}"
}
on_signal() {
  local sig="$1"
  stop_shards
  rm -rf "${TMP_DIR}"
  case "${sig}" in
    INT) exit 130 ;;
    TERM) exit 143 ;;
    *) exit 1 ;;
  esac
}
trap cleanup EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

BINARY="${TMP_DIR}/controller.test"
go test -c -o "${BINARY}" ./internal/controller

SHARD1_RE='(accessapplication_controller_test|accessstandaloneapplication_controller_test|access_resources_controller_test|accessinfrastructuretarget_controller_test|accessapplication_account_recovery_test|pr4_lean_envtest_test)\.go'
SHARD2_RE='(cloudflaretunnel_controller_test|private_network_controller_test|deviceprofile_controller_test|tunnel_conditions_test|tunnel_identity_checkpoint_test|devicepostureintegration_controller_test)\.go'
SHARD3_RE='(gateway_controller_test|gateway_status_consistency_test|gateway_cloudflare_envtest_test|gateway_private_envtest_test)\.go'
GINKGO_SKIP_RE="(${SHARD1_RE}|${SHARD2_RE}|${SHARD3_RE})"

SHARD_GOMAXPROCS="${CONTROLLER_SHARD_GOMAXPROCS:-1}"
TIMEOUT="${CONTROLLER_TEST_TIMEOUT:-20m}"

run_shard() {
  local idx="$1"
  local label="$2"
  shift 2
  local log="${TMP_DIR}/shard-${idx}.log"
  local rc=0
  local t0 t1
  t0=$(date +%s)
  (
    cd "${ROOT_DIR}/internal/controller"
    GOMAXPROCS="${SHARD_GOMAXPROCS}" "${BINARY}" -test.timeout="${TIMEOUT}" "$@"
  ) > "${log}" 2>&1 || rc=$?
  t1=$(date +%s)
  printf '%s %s\n' "${rc}" "$((t1 - t0))" > "${TMP_DIR}/shard-${idx}.meta"
  echo "[controller-shard-${idx} (${label})] exit=${rc} elapsed=$((t1 - t0))s"
}

run_shard 1 "ginkgo-access" -test.run '^TestControllers$' -ginkgo.focus-file="${SHARD1_RE}" &
SHARD_PIDS+=("$!")
run_shard 2 "ginkgo-tunnel-network" -test.run '^TestControllers$' -ginkgo.focus-file="${SHARD2_RE}" &
SHARD_PIDS+=("$!")
run_shard 3 "ginkgo-gateway" -test.run '^TestControllers$' -ginkgo.focus-file="${SHARD3_RE}" &
SHARD_PIDS+=("$!")
run_shard 4 "ginkgo-rest" -test.run '^TestControllers$' -ginkgo.skip-file="${GINKGO_SKIP_RE}" &
SHARD_PIDS+=("$!")
run_shard 5 "non-ginkgo" -test.skip '^TestControllers$' &
SHARD_PIDS+=("$!")

for pid in "${SHARD_PIDS[@]}"; do
  wait "${pid}" || true
done

failed=0
total_ran=0
expected_total=""
for idx in 1 2 3 4 5; do
  read -r rc elapsed < "${TMP_DIR}/shard-${idx}.meta"
  log="${TMP_DIR}/shard-${idx}.log"
  if [[ "${rc}" != "0" ]]; then
    echo "::error::controller shard ${idx} failed (exit=${rc}, elapsed=${elapsed}s)" >&2
    cat "${log}" >&2
    failed=1
  fi
  if (( idx <= 4 )); then
    summary="$(grep -E 'Ran [0-9]+ of [0-9]+ Specs' "${log}" | tail -n 1 || true)"
    if [[ "${summary}" =~ Ran\ ([0-9]+)\ of\ ([0-9]+)\ Specs ]]; then
      ran="${BASH_REMATCH[1]}"
      total="${BASH_REMATCH[2]}"
      total_ran=$((total_ran + ran))
      if [[ -z "${expected_total}" ]]; then
        expected_total="${total}"
      elif [[ "${expected_total}" != "${total}" ]]; then
        echo "::error::Ginkgo spec total mismatch across shards: ${expected_total} vs ${total}" >&2
        failed=1
      fi
    else
      echo "::error::controller shard ${idx} produced no Ginkgo spec summary" >&2
      cat "${log}" >&2
      failed=1
    fi
  fi
done

if [[ -n "${expected_total}" && "${total_ran}" != "${expected_total}" ]]; then
  echo "::error::controller shards ran ${total_ran} Ginkgo specs, expected ${expected_total}" >&2
  failed=1
fi

echo "Controller 5-shard verification: ran ${total_ran}/${expected_total:-unknown} Ginkgo specs + non-Ginkgo suite (GOMAXPROCS=${SHARD_GOMAXPROCS}/shard)."
exit "${failed}"
