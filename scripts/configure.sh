#!/usr/bin/env bash
# Usage: ./scripts/configure.sh <github-owner>/<repo>
# Example: ./scripts/configure.sh Ahmed-Ali/supply-chain-guard
# Replaces placeholders in policies and Kubernetes files with your repo.
set -euo pipefail

if [[ $# -ne 1 || "$1" != */* ]]; then
  echo "Usage: $0 <github-owner>/<repo>   (exactly as shown on GitHub)"
  exit 1
fi

GH_REPO="$1"                                              # original case (used in signing identity)
IMAGE_REPO="$(echo "$GH_REPO" | tr '[:upper:]' '[:lower:]')"  # image names must be lowercase

cd "$(dirname "$0")/.."
for f in policies/*.yaml k8s/*.yaml; do
  sed -i.bak -e "s|__GH_REPO__|${GH_REPO}|g" -e "s|__IMAGE_REPO__|${IMAGE_REPO}|g" "$f"
  rm -f "$f.bak"
done

echo "Configured:"
echo "  signing identity repo : ${GH_REPO}"
echo "  image                 : ghcr.io/${IMAGE_REPO}"
