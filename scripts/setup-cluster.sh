#!/usr/bin/env bash
# Creates a local Kubernetes cluster (kind) and installs Kyverno (the gatekeeper).
set -euo pipefail

CLUSTER="supplychain"

for tool in docker kind kubectl helm; do
  command -v "$tool" >/dev/null || { echo "Missing tool: $tool"; exit 1; }
done

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "Cluster '$CLUSTER' already exists, skipping creation."
else
  kind create cluster --name "$CLUSTER"
fi

helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno \
  --namespace kyverno --create-namespace --wait --timeout 5m

kubectl get namespace demo >/dev/null 2>&1 || kubectl create namespace demo

echo
echo "Kyverno version:"
kubectl -n kyverno get deploy -o jsonpath='{.items[0].spec.template.spec.containers[0].image}'; echo
echo "Cluster ready. Next: ./scripts/apply-policies.sh"
