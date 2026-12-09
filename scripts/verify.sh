#!/usr/bin/env bash
# Manually verify the signature and SBOM of the published image (needs cosign + jq).
# Usage: ./scripts/verify.sh <github-owner>/<repo> [tag]
set -euo pipefail

GH_REPO="$1"
TAG="${2:-stable}"
IMAGE="ghcr.io/$(echo "$GH_REPO" | tr '[:upper:]' '[:lower:]'):${TAG}"
IDENTITY="https://github.com/${GH_REPO}/.github/workflows/secure-build.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"

echo "== 1) Verifying signature of $IMAGE"
cosign verify "$IMAGE" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" | jq -r '.[0].critical.image."docker-manifest-digest"' \
  | sed 's/^/   signed digest: /'

echo
echo "== 2) Verifying SBOM attestation"
cosign verify-attestation "$IMAGE" --type spdxjson \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  | jq -r '.payload' | head -n1 | base64 -d \
  | jq -r '"   SBOM format: \(.predicate.spdxVersion)\n   packages listed: \(.predicate.packages | length)"'

echo
echo "All checks passed ✅"
