#!/usr/bin/env bash
# Reads one secret from Vaultic (signing in with the job's GitHub OIDC token, no stored secret),
# masks it, and exports it to later steps as an environment variable of the same name.
#
#   vaultic-secret.sh NPM_TOKEN
#
# Needs: permissions id-token: write, and env VAULTIC_WORKLOAD_PROVIDER, VAULTIC_WORKSPACE,
# VAULTIC_PROJECT, VAULTIC_ENVIRONMENT.
set -euo pipefail
key="${1:?secret name required}"
for v in VAULTIC_WORKLOAD_PROVIDER VAULTIC_WORKSPACE VAULTIC_PROJECT VAULTIC_ENVIRONMENT; do
  [[ "${!v:-}" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] || { echo "::error::$v is missing or invalid"; exit 1; }
done
[[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || { echo "::error::invalid secret name: $key"; exit 1; }

npm install -g --silent "@vaultic-dev/cli@${VAULTIC_CLI_VERSION:-0.1.12}"
dir="$(mktemp -d)"
printf 'version: 1\nworkspace: %s\nproject: %s\ndefault_environment: %s\n' \
  "$VAULTIC_WORKSPACE" "$VAULTIC_PROJECT" "$VAULTIC_ENVIRONMENT" > "$dir/.vaultic.yaml"
json="$(cd "$dir" && vaultic export --env "$VAULTIC_ENVIRONMENT" --format json)"
rm -rf "$dir"

value="$(jq -r --arg k "$key" '.[$k] // empty' <<<"$json")"
[ -n "$value" ] || { echo "::error::$key is not in $VAULTIC_WORKSPACE/$VAULTIC_PROJECT/$VAULTIC_ENVIRONMENT"; exit 1; }
echo "::add-mask::$value"
echo "$key=$value" >> "$GITHUB_ENV"
