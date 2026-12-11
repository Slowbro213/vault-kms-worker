#!/usr/bin/env bash
# Runs the Go suite (Vault's own awskms wrapper + raw SigV4 checks) against `wrangler dev`.
# Usage: scripts/integration-test.sh            # local, uses .dev.vars.example credentials
#        KMS_ENDPOINT=https://... KMS_ACCESS_KEY_ID=... KMS_SECRET_ACCESS_KEY=... scripts/integration-test.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export KMS_KEY_ID="${KMS_KEY_ID:-$(sed -n 's/.*"KEY_ID": "\(.*\)".*/\1/p' wrangler.jsonc)}"
export KMS_REGION="${KMS_REGION:-$(sed -n 's/.*"REGION": "\(.*\)".*/\1/p' wrangler.jsonc)}"

if [[ -z "${KMS_ENDPOINT:-}" ]]; then
  port="${PORT:-8787}"
  vars_file="$(mktemp)"
  log_file="$(mktemp)"
  trap 'kill "${dev_pid:-}" 2>/dev/null || true; rm -f "$vars_file" "$log_file"' EXIT
  cp .dev.vars.example "$vars_file"
  npx wrangler dev --infer-origin-from-routes=false --port "$port" --env-file "$vars_file" >"$log_file" 2>&1 &
  dev_pid=$!
  for _ in $(seq 1 60); do
    [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" == 404 ]] && break
    sleep 1
  done
  export KMS_ENDPOINT="http://127.0.0.1:$port"
  # shellcheck disable=SC1090
  set -a; source .dev.vars.example; set +a
  export KMS_ACCESS_KEY_ID="$ACCESS_KEY_ID" KMS_SECRET_ACCESS_KEY="$SECRET_ACCESS_KEY"
fi

(cd test && go test -count=1 -v ./...)
