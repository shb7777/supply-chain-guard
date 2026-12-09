#!/usr/bin/env bash
# Applies the gatekeeper policies and waits until they are ready.
set -euo pipefail
cd "$(dirname "$0")/.."

if grep -q "__IMAGE_REPO__\|__GH_REPO__" policies/*.yaml k8s/*.yaml; then
  echo "Placeholders not replaced. Run: ./scripts/configure.sh <owner>/<repo>"
  exit 1
fi

kubectl apply -f policies/
echo "Waiting for policies to become ready..."
kubectl wait --for=condition=Ready clusterpolicy --all --timeout=120s
kubectl get clusterpolicy
