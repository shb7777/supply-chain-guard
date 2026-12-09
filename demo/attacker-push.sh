#!/usr/bin/env bash
# DEMO: simulate an attacker who stole registry push credentials.
# He builds a modified image and overwrites the trusted ":stable" tag.
# He CAN push it, but he CANNOT sign it with our pipeline's identity.
#
# Before running:  echo <YOUR_GITHUB_PAT> | docker login ghcr.io -u <USER> --password-stdin
# (PAT needs the write:packages scope)
# Usage: ./demo/attacker-push.sh <github-owner>/<repo>
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="ghcr.io/$(echo "$1" | tr '[:upper:]' '[:lower:]')"

echo "😈 Attacker: building a tampered image (build=HACKED)..."
docker build --build-arg VERSION=HACKED -t "$IMAGE:stable" .

echo "😈 Attacker: overwriting the trusted tag $IMAGE:stable ..."
docker push "$IMAGE:stable"

echo
echo "Tampered image pushed. Now run:  ./demo/run-demo.sh tampered"
echo "To restore the official image afterwards: re-run the GitHub workflow."
