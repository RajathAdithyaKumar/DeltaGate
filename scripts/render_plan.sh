#!/usr/bin/env bash
# Credential-free demonstration plan generation. A trusted secure plan producer
# must bind artifact and commit SHA in any production deployment pipeline.
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo "Usage: $0 TERRAFORM_DIRECTORY PLAN_JSON_OUTPUT" >&2
  exit 2
fi
folder="$1"
output="$(realpath -m "$2")"
test -d "$folder"
command -v terraform >/dev/null || { echo 'terraform CLI is required' >&2; exit 2; }
mkdir -p "$(dirname "$output")"
planfile="$(mktemp -t deltagate-XXXXXXXX.tfplan)"
trap 'rm -f "$planfile"' EXIT
# Never rely on tokens supplied by an untrusted PR for this action.
terraform -chdir="$folder" init -input=false -backend="${DELTAGATE_TERRAFORM_BACKEND:-true}"
terraform -chdir="$folder" plan -input=false -refresh="${DELTAGATE_TERRAFORM_REFRESH:-true}" -lock=true -out="$planfile"
terraform -chdir="$folder" show -json "$planfile" > "$output"
python -m json.tool "$output" >/dev/null
