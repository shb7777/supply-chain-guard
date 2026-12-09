#!/usr/bin/env bash
# Demo scenarios for the presentation.
# Usage: ./demo/run-demo.sh <official|untrusted|latest|tampered|all>
set -uo pipefail
cd "$(dirname "$0")/.."

IMAGE="$(grep -m1 'image:' k8s/deployment.yaml | awk '{print $2}' | sed 's/:stable$//')"
GREEN='\033[0;32m'; RED='\033[0;31m'; BLUE='\033[0;34m'; NC='\033[0m'

title() { echo -e "\n${BLUE}==================== $1 ====================${NC}"; }

# Write each decision to the dashboard log so it appears live on the dashboard
log_event() {   # $1 scenario, $2 image, $3 exit code, $4 output
  python3 - "$1" "$2" "$3" "$4" <<'PY' 2>/dev/null || true
import json, sys, time, uuid, pathlib
sc, img, rc, out = sys.argv[1:5]
dec = "blocked" if "denied the request" in out else ("allowed" if rc == "0" else "error")
p = pathlib.Path("dashboard/.events.jsonl")
with p.open("a", encoding="utf-8") as f:
    f.write(json.dumps({"id": uuid.uuid4().hex[:10], "ts": time.time(), "source": "terminal",
                        "scenario": sc, "image": img, "decision": dec, "output": out[-4000:]},
                       ensure_ascii=False) + "\n")
PY
}

try_run() {   # $1 = scenario, $2 = image
  local pod="$1-image"
  kubectl -n demo delete pod "$pod" --ignore-not-found >/dev/null 2>&1
  OUT=$(kubectl -n demo run "$pod" --image="$2" --restart=Never 2>&1); RC=$?
  log_event "$1" "$2" "$RC" "$OUT"
  if [[ $RC -eq 0 ]]; then
    echo -e "${GREEN}ALLOWED ✅${NC}  $OUT"
    kubectl -n demo delete pod "$pod" --ignore-not-found --wait=false >/dev/null 2>&1
  else
    echo -e "${RED}BLOCKED ❌${NC}"
    echo "$OUT" | sed 's/^/   /'
  fi
}

official() {
  title "Scenario 1: official signed image"
  OUT=$( { kubectl apply -f k8s/deployment.yaml && \
           kubectl -n demo rollout restart deploy/secure-app && \
           kubectl -n demo rollout status deploy/secure-app --timeout=120s; } 2>&1 ); RC=$?
  echo "$OUT"
  log_event official "${IMAGE}:stable" "$RC" "$OUT"
  [[ $RC -eq 0 ]] && echo -e "${GREEN}ALLOWED ✅  official image is running${NC}"
  echo "Image actually running (tag was replaced by the verified digest):"
  kubectl -n demo get pods -l app=secure-app -o jsonpath='{.items[0].spec.containers[0].image}'; echo
  echo "Try it:  kubectl -n demo port-forward deploy/secure-app 8080:8080  then open http://localhost:8080"
}

untrusted() {
  title "Scenario 2: image from an untrusted registry"
  try_run untrusted docker.io/library/nginx:1.27
}

latest() {
  title "Scenario 3: mutable 'latest' tag"
  # blocked by BOTH the registry rule and the latest-tag rule
  try_run latest docker.io/library/nginx:latest
}

tampered() {
  title "Scenario 4: tampered image pushed by an attacker (same tag!)"
  try_run tampered "${IMAGE}:stable"
}

case "${1:-all}" in
  official)  official ;;
  untrusted) untrusted ;;
  latest)    latest ;;
  tampered)  tampered ;;
  all)       official; untrusted; latest ;;
  *) echo "Usage: $0 <official|untrusted|latest|tampered|all>"; exit 1 ;;
esac
