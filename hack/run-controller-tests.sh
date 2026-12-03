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

list_descendants() {
  local parent="$1"
  local ps_table="${2:-$(ps -eo pid=,ppid= 2>/dev/null || true)}"
  local pid ppid
  while read -r pid ppid; do
    [[ -n "${pid}" && -n "${ppid}" ]] || continue
    if [[ "${ppid}" == "${parent}" ]]; then
      list_descendants "${pid}" "${ps_table}"
      printf '%s\n' "${pid}"
    fi
  done <<< "${ps_table}"
}

signal_pid_tree() {
  local root="$1"
  local sig="$2"
  local ps_table desc
  ps_table="$(ps -eo pid=,ppid= 2>/dev/null || true)"
  for desc in $(list_descendants "${root}" "${ps_table}"); do
    kill -"${sig}" "${desc}" 2>/dev/null || true
  done
  if kill -0 "${root}" 2>/dev/null; then
    kill -"${sig}" "${root}" 2>/dev/null || true
  fi
}

stop_shards() {
  local pid desc tpid deadline ps_table still_alive
  local tracked=()
  ps_table="$(ps -eo pid=,ppid= 2>/dev/null || true)"
  for pid in "${SHARD_PIDS[@]:-}"; do
    [[ -n "${pid}" ]] || continue
    for desc in $(list_descendants "${pid}" "${ps_table}"); do
      tracked+=("${desc}")
    done
    tracked+=("${pid}")
  done
  for pid in "${SHARD_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  deadline=$((SECONDS + 45))
  while (( SECONDS < deadline )); do
    still_alive=0
    for tpid in "${tracked[@]:-}"; do
      if [[ -n "${tpid}" ]] && kill -0 "${tpid}" 2>/dev/null; then
        still_alive=1
        break
      fi
    done
    (( still_alive == 0 )) && break
    sleep 0.1
  done
  for pid in "${SHARD_PIDS[@]:-}"; do
    [[ -n "${pid}" ]] || continue
    for desc in $(list_descendants "${pid}"); do
      tracked+=("${desc}")
    done
  done
  for tpid in "${tracked[@]:-}"; do
    if [[ -n "${tpid}" ]] && kill -0 "${tpid}" 2>/dev/null; then
      kill -KILL "${tpid}" 2>/dev/null || true
    fi
  done
  for pid in "${SHARD_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]]; then
      wait "${pid}" 2>/dev/null || true
    fi
  done
}

LAUNCHING=0
PENDING_SIGNAL=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_shards
  rm -rf "${TMP_DIR}"
  exit "${status}"
}
on_signal() {
  local sig="$1"
  if (( LAUNCHING == 1 )); then
    PENDING_SIGNAL="${sig}"
    return 0
  fi
  trap - EXIT INT TERM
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

TIMEOUT="${CONTROLLER_TEST_TIMEOUT:-20m}"
if [[ "${USE_EXISTING_CLUSTER:-}" =~ ^[Tt][Rr][Uu][Ee]$ ]]; then
  echo "USE_EXISTING_CLUSTER=${USE_EXISTING_CLUSTER}: running controller suite serially against existing cluster."
  LAUNCHING=1
  (
    cd "${ROOT_DIR}/internal/controller" &&
    exec "${BINARY}" -test.timeout="${TIMEOUT}"
  ) &
  SHARD_PIDS+=("$!")
  LAUNCHING=0
  if [[ -n "${PENDING_SIGNAL}" ]]; then
    on_signal "${PENDING_SIGNAL}"
  fi
  rc=0
  wait "${SHARD_PIDS[0]}" || rc=$?
  SHARD_PIDS=()
  exit "${rc}"
fi

SHARD1_RE='(accessapplication_controller_test|accessstandaloneapplication_controller_test|access_resources_controller_test|accessinfrastructuretarget_controller_test|accessapplication_account_recovery_test|pr4_lean_envtest_test)\.go'
SHARD2_RE='(cloudflaretunnel_controller_test|private_network_controller_test|deviceprofile_controller_test|tunnel_conditions_test|tunnel_identity_checkpoint_test|devicepostureintegration_controller_test)\.go'
SHARD3_RE='(gateway_controller_test|gateway_status_consistency_test|gateway_cloudflare_envtest_test|gateway_private_envtest_test)\.go'
GINKGO_SKIP_RE="(${SHARD1_RE}|${SHARD2_RE}|${SHARD3_RE})"

SHARD_GOMAXPROCS="${CONTROLLER_SHARD_GOMAXPROCS:-1}"

run_shard() {
  local idx="$1"
  local label="$2"
  shift 2
  local log="${TMP_DIR}/shard-${idx}.log"
  local rc=0
  local t0 t1 child_pid="" launching=1 pending_sig=""
  t0=$(date +%s)
  trap 'if (( launching == 1 )); then pending_sig=TERM; else if [[ -n "${child_pid}" ]] && kill -0 "${child_pid}" 2>/dev/null; then kill -TERM "${child_pid}" 2>/dev/null || true; wait "${child_pid}" 2>/dev/null || true; fi; trap - TERM INT; exit 143; fi' TERM INT
  (
    cd "${ROOT_DIR}/internal/controller" &&
    exec env GOMAXPROCS="${SHARD_GOMAXPROCS}" "${BINARY}" -test.timeout="${TIMEOUT}" "$@"
  ) > "${log}" 2>&1 &
  child_pid=$!
  launching=0
  if [[ -n "${pending_sig}" ]]; then
    if [[ -n "${child_pid}" ]] && kill -0 "${child_pid}" 2>/dev/null; then
      kill -TERM "${child_pid}" 2>/dev/null || true
      wait "${child_pid}" 2>/dev/null || true
    fi
    trap - TERM INT
    exit 143
  fi
  wait "${child_pid}" || rc=$?
  trap - TERM INT
  t1=$(date +%s)
  printf '%s %s\n' "${rc}" "$((t1 - t0))" > "${TMP_DIR}/shard-${idx}.meta"
  echo "[controller-shard-${idx} (${label})] exit=${rc} elapsed=$((t1 - t0))s"
}

LAUNCHING=1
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
LAUNCHING=0
if [[ -n "${PENDING_SIGNAL}" ]]; then
  on_signal "${PENDING_SIGNAL}"
fi

for i in "${!SHARD_PIDS[@]}"; do
  wait "${SHARD_PIDS[$i]}" || true
  SHARD_PIDS[i]=""
done
SHARD_PIDS=()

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
