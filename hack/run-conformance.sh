#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

BIN_DIR="${LOCALBIN:-${ROOT_DIR}/bin}"
KIND_BIN="${KIND_LOCAL:-${BIN_DIR}/kind}"
KUSTOMIZE_BIN="${KUSTOMIZE:-${BIN_DIR}/kustomize}"
CLOUD_PROVIDER_KIND_BIN="${CLOUD_PROVIDER_KIND:-${BIN_DIR}/cloud-provider-kind}"

KIND_VERSION="${KIND_VERSION:-v0.33.0}"
KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-flareway-conf}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.37.0}"
GATEWAY_API_VERSION="${GATEWAY_API_VERSION:-v1.7.0}"
KUSTOMIZE_VERSION="${KUSTOMIZE_VERSION:-v5.8.3}"
CLOUD_PROVIDER_KIND_VERSION="${CLOUD_PROVIDER_KIND_VERSION:-v0.12.0}"
TARGET_ARCH="${TARGET_ARCH:-$(go env GOARCH)}"
VERSION="${VERSION:-}"
RUN_TEST="${CONFORMANCE_RUN_TEST:-}"
CONFORMANCE_RUN_MODE="${CONFORMANCE_RUN_MODE:-auto}"

case "${CONFORMANCE_RUN_MODE}" in
  auto|host|in-cluster) ;;
  *)
    echo "invalid CONFORMANCE_RUN_MODE=${CONFORMANCE_RUN_MODE} (expected auto, host, or in-cluster)" >&2
    exit 1
    ;;
esac

if [[ -z "${VERSION}" ]]; then
  VERSION="$(git rev-parse --short=12 HEAD 2>/dev/null || true)"
  VERSION="${VERSION:-dev}"
fi
SAFE_VERSION="${VERSION//[^a-zA-Z0-9_.-]/-}"
TAG_VERSION_PREFIX="${SAFE_VERSION:0:115}"
while [[ "${TAG_VERSION_PREFIX}" == *[-.] ]]; do
  TAG_VERSION_PREFIX="${TAG_VERSION_PREFIX%[-.]}"
done
TAG_VERSION_PREFIX="${TAG_VERSION_PREFIX:-dev}"
JOB_VERSION="$(printf '%s' "${VERSION}" | tr '[:upper:]_' '[:lower:]-' | sed -E 's/[^a-z0-9-]+/-/g; s/^-+//; s/-+$//')"
JOB_VERSION="${JOB_VERSION:-dev}"

REPORT_OUTPUT="${REPORT_OUTPUT:-docs/conformance/${GATEWAY_API_VERSION}/flareway/standard-${VERSION}-default-report.yaml}"
if [[ "${REPORT_OUTPUT}" != /* ]]; then
  REPORT_OUTPUT="${ROOT_DIR}/${REPORT_OUTPUT}"
fi

ARTIFACT_DIR="${CONFORMANCE_ARTIFACT_DIR:-${ROOT_DIR}/artifacts/conformance}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/flareway-conformance.XXXXXX")"
KUBECONFIG_FILE="${CONFORMANCE_KUBECONFIG:-${TMP_DIR}/kubeconfig}"
export KUBECONFIG="${KUBECONFIG_FILE}"
PROVIDER_PID=""
BG_PIDS=()
CLUSTER_READY=false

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

signal_worker() {
  local pgid="$1"
  local sig="$2"
  local sup_pgid="$3"
  if [[ -n "${pgid}" && "${pgid}" != "${sup_pgid}" ]]; then
    kill -"${sig}" -- "-${pgid}" 2>/dev/null || true
  fi
  signal_pid_tree "${pgid}" "${sig}"
}

worker_alive() {
  local pgid="$1"
  local sup_pgid="$2"
  if [[ -n "${pgid}" && "${pgid}" != "${sup_pgid}" ]] && kill -0 -- "-${pgid}" 2>/dev/null; then
    return 0
  fi
  if kill -0 "${pgid}" 2>/dev/null; then
    return 0
  fi
  [[ -n "$(list_descendants "${pgid}")" ]]
}

stop_background() {
  local pid desc tpid deadline ps_table still_alive sup_pgid drain_deadline
  local tracked=()
  sup_pgid="$(ps -o pgid= -p $$ 2>/dev/null | tr -d ' ' || true)"
  ps_table="$(ps -eo pid=,ppid= 2>/dev/null || true)"
  for pid in "${BG_PIDS[@]:-}"; do
    [[ -n "${pid}" ]] || continue
    for desc in $(list_descendants "${pid}" "${ps_table}"); do
      tracked+=("${desc}")
    done
    tracked+=("${pid}")
    signal_worker "${pid}" TERM "${sup_pgid}"
  done
  deadline=$((SECONDS + 10))
  while (( SECONDS < deadline )); do
    still_alive=0
    for pid in "${BG_PIDS[@]:-}"; do
      if [[ -n "${pid}" ]] && worker_alive "${pid}" "${sup_pgid}"; then
        still_alive=1
        break
      fi
    done
    if (( still_alive == 0 )); then
      for tpid in "${tracked[@]:-}"; do
        if [[ -n "${tpid}" ]] && kill -0 "${tpid}" 2>/dev/null; then
          still_alive=1
          break
        fi
      done
    fi
    (( still_alive == 0 )) && break
    sleep 0.1
  done
  for pid in "${BG_PIDS[@]:-}"; do
    [[ -n "${pid}" ]] || continue
    signal_worker "${pid}" KILL "${sup_pgid}"
  done
  for tpid in "${tracked[@]:-}"; do
    if [[ -n "${tpid}" ]] && kill -0 "${tpid}" 2>/dev/null; then
      kill -KILL "${tpid}" 2>/dev/null || true
    fi
  done
  for pid in "${BG_PIDS[@]:-}"; do
    if [[ -n "${pid}" ]]; then
      wait "${pid}" 2>/dev/null || true
    fi
  done
  drain_deadline=$((SECONDS + 2))
  while (( SECONDS < drain_deadline )); do
    still_alive=0
    for pid in "${BG_PIDS[@]:-}"; do
      if [[ -n "${pid}" && "${pid}" != "${sup_pgid}" ]] && kill -0 -- "-${pid}" 2>/dev/null; then
        still_alive=1
        break
      fi
    done
    (( still_alive == 0 )) && break
    sleep 0.1
  done
}

LAUNCHING=0
PENDING_SIGNAL=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_background
  if [[ -n "${PROVIDER_PID}" ]] && kill -0 "${PROVIDER_PID}" 2>/dev/null; then
    kill "${PROVIDER_PID}" 2>/dev/null || true
    wait "${PROVIDER_PID}" 2>/dev/null || true
  fi
  if [[ "${CLUSTER_READY}" == true ]]; then
    mkdir -p "${ARTIFACT_DIR}"
    kubectl -n flareway-system logs deployment/flareway-controller-manager \
      --all-containers --ignore-errors > "${ARTIFACT_DIR}/controller.log" 2>&1 || true
    kubectl -n flareway-system describe deployment/flareway-controller-manager \
      > "${ARTIFACT_DIR}/controller-deployment.txt" 2>&1 || true
    kubectl get gatewayclasses,gateways,httproutes,referencegrants,backendtlspolicies \
      -A -o yaml > "${ARTIFACT_DIR}/gateway-api-resources.yaml" 2>&1 || true
    kubectl get deployments,services,pods,endpointslices \
      -A -o wide > "${ARTIFACT_DIR}/kubernetes-resources.txt" 2>&1 || true
    kubectl get events -A --sort-by=.lastTimestamp \
      > "${ARTIFACT_DIR}/events.txt" 2>&1 || true
  fi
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
  stop_background
  if [[ -n "${PROVIDER_PID}" ]] && kill -0 "${PROVIDER_PID}" 2>/dev/null; then
    kill "${PROVIDER_PID}" 2>/dev/null || true
    wait "${PROVIDER_PID}" 2>/dev/null || true
  fi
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

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "required command not found: $1" >&2
    exit 1
  fi
}

file_hash12() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print substr($1, 1, 12)}'
  else
    shasum -a 256 "$1" | awk '{print substr($1, 1, 12)}'
  fi
}

image_tag_with_hash() {
  local repo="$1"
  local hash="$2"
  printf '%s:%s-%s\n' "${repo}" "${TAG_VERSION_PREFIX}" "${hash}"
}

install_tool() {
  local output=$1
  local module=$2
  local version=$3
  if [[ ! -x "${output}" ]]; then
    mkdir -p "$(dirname "${output}")"
    echo "Installing ${module}@${version}"
    GOBIN="$(dirname "${output}")" go install "${module}@${version}"
  fi
}

require_command docker
require_command go
require_command kubectl
require_command git

install_tool "${KIND_BIN}" sigs.k8s.io/kind "${KIND_VERSION}"
install_tool "${KUSTOMIZE_BIN}" sigs.k8s.io/kustomize/kustomize/v5 "${KUSTOMIZE_VERSION}"

# Build controller (and runner when in-cluster is selected up front) sequentially
# in one process-group-isolated background worker so they reuse Go compile
# cache without fighting over CPU/disk while Kind creates the cluster in
# parallel, and so cancellation can terminate the whole worker group cleanly.
LAUNCHING=1
set -m
(
  CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" \
    go build -o "${TMP_DIR}/manager" ./cmd
  ctrl_hash="$(file_hash12 "${TMP_DIR}/manager")"
  image_tag_with_hash "flareway-controller" "${ctrl_hash}" > "${TMP_DIR}/controller.tag"
  cat > "${TMP_DIR}/ControllerDockerfile" <<'EOF'
FROM cgr.dev/chainguard/static:latest@sha256:17367e4d3ae2b46c3290858e483fac09be085c92b372360fe3bf6a6150848fde
COPY manager /manager
USER 65532:65532
ENTRYPOINT ["/manager"]
EOF
  docker build --platform="linux/${TARGET_ARCH}" \
    -f "${TMP_DIR}/ControllerDockerfile" -t "$(cat "${TMP_DIR}/controller.tag")" "${TMP_DIR}"

  if [[ "${CONFORMANCE_RUN_MODE}" == in-cluster ]]; then
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" \
      go test -c -tags conformance \
      -ldflags "-X github.com/isac322/flareway/test/conformance.version=${VERSION}" \
      -o "${TMP_DIR}/conformance.test" ./test/conformance
    runner_hash="$(file_hash12 "${TMP_DIR}/conformance.test")"
    image_tag_with_hash "flareway-conformance-runner" "${runner_hash}" > "${TMP_DIR}/runner.tag"
    cat > "${TMP_DIR}/runner-entrypoint.sh" <<'EOF'
#!/bin/sh
set +e
/usr/local/bin/conformance.test "$@"
status=$?
if [ -f /reports/report.yaml ]; then
  echo "__FLAREWAY_CONFORMANCE_REPORT_BEGIN__"
  base64 /reports/report.yaml
  echo "__FLAREWAY_CONFORMANCE_REPORT_END__"
fi
exit "${status}"
EOF
    cat > "${TMP_DIR}/RunnerDockerfile" <<'EOF'
FROM alpine:3.24@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
COPY conformance.test /usr/local/bin/conformance.test
COPY runner-entrypoint.sh /usr/local/bin/runner-entrypoint.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/runner-entrypoint.sh"]
EOF
    docker build --platform="linux/${TARGET_ARCH}" \
      -f "${TMP_DIR}/RunnerDockerfile" -t "$(cat "${TMP_DIR}/runner.tag")" "${TMP_DIR}"
  fi
) </dev/null &
pid_builds=$!
set +m
BG_PIDS+=("${pid_builds}")
LAUNCHING=0
if [[ -n "${PENDING_SIGNAL}" ]]; then
  on_signal "${PENDING_SIGNAL}"
fi

LAUNCHING=1
set -m
(
  if ! "${KIND_BIN}" get clusters | grep -Fxq "${KIND_CLUSTER_NAME}"; then
    node_args=()
    if docker image inspect "${KIND_NODE_IMAGE}" >/dev/null 2>&1 || \
       docker manifest inspect "${KIND_NODE_IMAGE}" >/dev/null 2>&1; then
      node_args=(--image "${KIND_NODE_IMAGE}")
      echo "Using requested kind node image: ${KIND_NODE_IMAGE}"
    else
      echo "Warning: ${KIND_NODE_IMAGE} is unavailable; using the kind ${KIND_VERSION} default node image" >&2
    fi
    "${KIND_BIN}" create cluster \
      --name "${KIND_CLUSTER_NAME}" \
      --config hack/kind-config.yaml \
      --kubeconfig "${KUBECONFIG_FILE}" \
      "${node_args[@]}"
  else
    echo "Reusing kind cluster ${KIND_CLUSTER_NAME}"
    "${KIND_BIN}" export kubeconfig \
      --name "${KIND_CLUSTER_NAME}" \
      --kubeconfig "${KUBECONFIG_FILE}"
  fi
) </dev/null &
pid_kind=$!
set +m
BG_PIDS+=("${pid_kind}")
LAUNCHING=0
if [[ -n "${PENDING_SIGNAL}" ]]; then
  on_signal "${PENDING_SIGNAL}"
fi

kind_rc=0
wait "${pid_kind}" || kind_rc=$?
if (( kind_rc != 0 )); then
  # Drain the build worker before EXIT cleanup deletes TMP_DIR.
  wait "${pid_builds}" 2>/dev/null || true
  BG_PIDS=()
  exit "${kind_rc}"
fi
wait "${pid_builds}"
BG_PIDS=()

controller_tag="$(cat "${TMP_DIR}/controller.tag")"

kubectl config use-context "kind-${KIND_CLUSTER_NAME}" >/dev/null
CLUSTER_READY=true
kubectl get nodes -o wide

# Load built images before applying CRDs so containerd unpacking never competes
# with etcd fsync during server-side CRD apply or conformance setup.
load_images=("${controller_tag}")
if [[ "${CONFORMANCE_RUN_MODE}" == in-cluster ]]; then
  runner_tag="$(cat "${TMP_DIR}/runner.tag")"
  load_images+=("${runner_tag}")
fi
"${KIND_BIN}" load docker-image --name "${KIND_CLUSTER_NAME}" "${load_images[@]}"

kubectl apply --server-side -f \
  "https://github.com/kubernetes-sigs/gateway-api/releases/download/${GATEWAY_API_VERSION}/standard-install.yaml"
kubectl apply --server-side -k config/crd
kubectl wait --for=condition=Established --timeout=2m \
  customresourcedefinition/gatewayclasses.gateway.networking.k8s.io \
  customresourcedefinition/gateways.gateway.networking.k8s.io \
  customresourcedefinition/httproutes.gateway.networking.k8s.io \
  customresourcedefinition/referencegrants.gateway.networking.k8s.io \
  customresourcedefinition/backendtlspolicies.gateway.networking.k8s.io

"${KUSTOMIZE_BIN}" build config/default | \
  sed "s|image: controller:latest|image: ${controller_tag}|" | \
  kubectl apply -f -
kubectl -n flareway-system rollout status \
  deployment/flareway-controller-manager --timeout=5m

mkdir -p "$(dirname "${REPORT_OUTPUT}")" "${ARTIFACT_DIR}"

run_mode=in-cluster
if [[ "${CONFORMANCE_RUN_MODE}" == host ]]; then
  run_mode=host
elif [[ "${CONFORMANCE_RUN_MODE}" == in-cluster ]]; then
  run_mode=in-cluster
elif [[ "$(uname -s)" == Linux ]]; then
  install_tool "${CLOUD_PROVIDER_KIND_BIN}" sigs.k8s.io/cloud-provider-kind "${CLOUD_PROVIDER_KIND_VERSION}"
  "${CLOUD_PROVIDER_KIND_BIN}" > "${ARTIFACT_DIR}/cloud-provider-kind.log" 2>&1 &
  PROVIDER_PID=$!

  kubectl create namespace flareway-conformance-lb-probe --dry-run=client -o yaml | kubectl apply -f -
  cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Service
metadata:
  name: load-balancer
  namespace: flareway-conformance-lb-probe
spec:
  type: LoadBalancer
  selector:
    app: no-pods-required
  ports:
    - name: http
      port: 18080
      targetPort: 18080
EOF

  provider_ready=false
  for _ in $(seq 1 30); do
    if ! kill -0 "${PROVIDER_PID}" 2>/dev/null; then
      break
    fi
    address="$(kubectl -n flareway-conformance-lb-probe get service load-balancer \
      -o jsonpath='{.status.loadBalancer.ingress[0].ip}{.status.loadBalancer.ingress[0].hostname}' 2>/dev/null || true)"
    if [[ -n "${address}" ]]; then
      provider_ready=true
      break
    fi
    sleep 2
  done
  kubectl delete namespace flareway-conformance-lb-probe --wait=false >/dev/null 2>&1 || true

  if [[ "${provider_ready}" == true ]]; then
    run_mode=host
    echo "cloud-provider-kind assigned a LoadBalancer address; running the suite from the host"
  else
    echo "cloud-provider-kind did not assign a LoadBalancer address; using the ClusterIP in-cluster runner" >&2
    if kill -0 "${PROVIDER_PID}" 2>/dev/null; then
      kill "${PROVIDER_PID}" 2>/dev/null || true
      wait "${PROVIDER_PID}" 2>/dev/null || true
    fi
    PROVIDER_PID=""
  fi
else
  echo "$(uname -s) does not support unprivileged cloud-provider-kind; using the ClusterIP in-cluster runner"
fi

if [[ "${run_mode}" == host ]]; then
  kubectl apply -f test/conformance/manifests/gatewayclassconfig-conformance.yaml
else
  kubectl apply -f test/conformance/manifests/gatewayclassconfig-conformance-clusterip.yaml
fi
kubectl apply -f test/conformance/manifests/gatewayclass.yaml
kubectl wait --for=condition=Accepted gatewayclass/flareway --timeout=2m

suite_args=(-report-output="${REPORT_OUTPUT}")
if [[ -n "${RUN_TEST}" ]]; then
  suite_args+=(-run-test="${RUN_TEST}")
  echo "Running only conformance test ${RUN_TEST}"
fi

if [[ "${run_mode}" == host ]]; then
  go test -tags conformance -timeout 60m -count=1 -v \
    -ldflags "-X github.com/isac322/flareway/test/conformance.version=${VERSION}" \
    ./test/conformance/... -run TestConformance -args \
    "${suite_args[@]}"
  exit 0
fi

if [[ "${CONFORMANCE_RUN_MODE}" != in-cluster ]]; then
  CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" \
    go test -c -tags conformance \
    -ldflags "-X github.com/isac322/flareway/test/conformance.version=${VERSION}" \
    -o "${TMP_DIR}/conformance.test" ./test/conformance
  runner_hash="$(file_hash12 "${TMP_DIR}/conformance.test")"
  runner_tag="$(image_tag_with_hash "flareway-conformance-runner" "${runner_hash}")"
  cat > "${TMP_DIR}/runner-entrypoint.sh" <<'EOF'
#!/bin/sh
set +e
/usr/local/bin/conformance.test "$@"
status=$?
if [ -f /reports/report.yaml ]; then
  echo "__FLAREWAY_CONFORMANCE_REPORT_BEGIN__"
  base64 /reports/report.yaml
  echo "__FLAREWAY_CONFORMANCE_REPORT_END__"
fi
exit "${status}"
EOF
  cat > "${TMP_DIR}/RunnerDockerfile" <<'EOF'
FROM alpine:3.24@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
COPY conformance.test /usr/local/bin/conformance.test
COPY runner-entrypoint.sh /usr/local/bin/runner-entrypoint.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/runner-entrypoint.sh"]
EOF
  docker build --platform="linux/${TARGET_ARCH}" \
    -f "${TMP_DIR}/RunnerDockerfile" -t "${runner_tag}" "${TMP_DIR}"
  "${KIND_BIN}" load docker-image --name "${KIND_CLUSTER_NAME}" "${runner_tag}"
fi

kubectl apply -f test/conformance/manifests/runner-rbac.yaml
job_name="flareway-conformance-${JOB_VERSION}"
job_name="${job_name:0:63}"
while [[ "${job_name}" == *- ]]; do
  job_name="${job_name%-}"
done
kubectl -n flareway-conformance-runner delete job "${job_name}" --ignore-not-found >/dev/null
run_test_yaml=""
if [[ -n "${RUN_TEST}" ]]; then
  run_test_yaml="            - -run-test=${RUN_TEST}"
fi
cat > "${TMP_DIR}/runner-job.yaml" <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: ${job_name}
  namespace: flareway-conformance-runner
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 3900
  template:
    metadata:
      labels:
        app.kubernetes.io/name: flareway-conformance-runner
    spec:
      restartPolicy: Never
      serviceAccountName: runner
      containers:
        - name: runner
          image: ${runner_tag}
          imagePullPolicy: Never
          env:
            - name: CONFORMANCE_CLEANUP_BASE_RESOURCES
              value: "${CONFORMANCE_CLEANUP_BASE_RESOURCES:-true}"
          args:
            - -test.v
            - -test.timeout=60m
            - -test.run=TestConformance
            - -report-output=/reports/report.yaml
${run_test_yaml}
          volumeMounts:
            - name: reports
              mountPath: /reports
      volumes:
        - name: reports
          emptyDir: {}
EOF
kubectl apply -f "${TMP_DIR}/runner-job.yaml"

pod_name=""
for _ in $(seq 1 60); do
  pod_name="$(kubectl -n flareway-conformance-runner get pods \
    -l "job-name=${job_name}" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  [[ -n "${pod_name}" ]] && break
  sleep 1
done
if [[ -z "${pod_name}" ]]; then
  echo "conformance runner Pod was not created" >&2
  exit 1
fi

phase=""
for _ in $(seq 1 3960); do
  phase="$(kubectl -n flareway-conformance-runner get pod "${pod_name}" \
    -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  case "${phase}" in
    Succeeded|Failed)
      break
      ;;
  esac
  sleep 1
done

runner_log="${ARTIFACT_DIR}/conformance-runner.log"
kubectl -n flareway-conformance-runner logs "${pod_name}" > "${runner_log}" 2>&1 || true
awk '
  /__FLAREWAY_CONFORMANCE_REPORT_BEGIN__/ { copying = 1; next }
  /__FLAREWAY_CONFORMANCE_REPORT_END__/ { copying = 0 }
  copying { print }
' "${runner_log}" > "${TMP_DIR}/report.b64"
if [[ -s "${TMP_DIR}/report.b64" ]]; then
  if ! base64 --decode < "${TMP_DIR}/report.b64" > "${REPORT_OUTPUT}" 2>/dev/null; then
    base64 -D < "${TMP_DIR}/report.b64" > "${REPORT_OUTPUT}"
  fi
else
  echo "the in-cluster runner did not emit a conformance report" >&2
  tail -n 100 "${runner_log}" >&2
  exit 1
fi

if [[ "${phase}" != Succeeded ]]; then
  echo "the in-cluster conformance runner finished with Pod phase ${phase:-unknown}" >&2
  tail -n 100 "${runner_log}" >&2
  exit 1
fi

echo "Conformance report written to ${REPORT_OUTPUT}"
