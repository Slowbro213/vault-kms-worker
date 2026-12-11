#!/usr/bin/env bash
# Rehearses the production migration on a throwaway 2-node raft cluster against `wrangler dev`:
# Shamir init -> migrate standby -> step down active -> migrate old active -> cold restart.
# Usage: scripts/rehearse-seal-migration.sh /path/to/vault   (same version as the cluster)
set -euo pipefail
V="$(realpath "$1")"
W="$(cd "$(dirname "$0")/.." && pwd)"
R="$(mktemp -d)"
mkdir -p "$R/n1" "$R/n2"
cd "$R"
export VAULT_SKIP_VERIFY=true
STATUS_PY='import json,sys
d=json.load(sys.stdin)
print(" ".join(f"{k}={d.get(k)}" for k in ("type","sealed","recovery_seal","migration")))'
log() { echo "=== $*"; }
mkcfg() { # node port seal(shamir|awskms)
  local n=$1 p=$2 seal=$3
  cat > $R/$n.hcl <<HCL
disable_mlock = true
ui = false
storage "raft" { path = "$R/$n" node_id = "$n" }
listener "tcp" { address = "127.0.0.1:$p" cluster_address = "127.0.0.1:$((p+1))" tls_disable = 1 }
api_addr = "http://127.0.0.1:$p"
cluster_addr = "http://127.0.0.1:$((p+1))"
HCL
  if [[ $seal == awskms ]]; then
    cat >> $R/$n.hcl <<HCL
seal "awskms" {
  region = "us-east-1"
  kms_key_id = "018bba0f-dea2-4258-9515-f3b5b71e0519"
  endpoint = "http://127.0.0.1:8787"
}
HCL
  fi
}
start() { local n=$1; AWS_ACCESS_KEY_ID=AKIALOCALTESTONLY000 AWS_SECRET_ACCESS_KEY=local-test-secret-not-for-production "$V" server -config=$R/$n.hcl >>$R/$n.log 2>&1 & echo $! > $R/$n.pid; sleep 3; }
stop() { kill "$(cat $R/$1.pid)"; while kill -0 "$(cat $R/$1.pid)" 2>/dev/null; do sleep 0.5; done; }
v1() { VAULT_ADDR=http://127.0.0.1:8200 "$V" "$@"; }
v2() { VAULT_ADDR=http://127.0.0.1:8210 "$V" "$@"; }
st() { VAULT_ADDR=http://127.0.0.1:$1 "$V" status -format=json | python3 -c "$STATUS_PY" || true; }

(cd "$W" && npx wrangler dev --infer-origin-from-routes=false --port 8787 --env-file .dev.vars.example >$R/wrangler.log 2>&1 & echo $! > $R/wrangler.pid)
trap 'for f in n1 n2; do [[ -f $R/$f.pid ]] && kill $(cat $R/$f.pid) 2>/dev/null; done; pkill -P $(cat $R/wrangler.pid) 2>/dev/null; kill $(cat $R/wrangler.pid) 2>/dev/null; rm -rf "$R"; true' EXIT
for _ in $(seq 60); do [[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/)" == 404 ]] && break; sleep 1; done

log "Shamir cluster: init n1, join n2"
mkcfg n1 8200 shamir; mkcfg n2 8210 shamir; start n1; start n2
v1 operator init -key-shares=5 -key-threshold=3 -format=json > $R/init.json
K=($(python3 -c 'import json; print(" ".join(json.load(open("'$R'/init.json"))["unseal_keys_b64"]))'))
export VAULT_TOKEN=$(python3 -c 'import json; print(json.load(open("'$R'/init.json"))["root_token"])')
for i in 0 1 2; do v1 operator unseal "${K[$i]}" >/dev/null; done; sleep 5
v2 operator raft join http://127.0.0.1:8200 >/dev/null
for i in 0 1 2; do v2 operator unseal "${K[$i]}" >/dev/null; done; sleep 20
v1 secrets enable -path=secret kv-v2 >/dev/null; v1 kv put secret/canary value=survived >/dev/null
v1 operator raft list-peers; st 8200; st 8210

log "Step 1: standby n2 -> awskms config, unseal -migrate"
stop n2; mkcfg n2 8210 awskms; start n2; st 8210
for i in 0 1 2; do v2 operator unseal -migrate "${K[$i]}" >/dev/null; done; sleep 5; st 8210

log "Step 2: wait for n1 to regain leadership (2 voters: quorum needs n2 back), then step down"
for _ in $(seq 60); do v1 read -field=is_self sys/leader 2>/dev/null | grep -q true && break; sleep 1; done
v1 operator step-down
for _ in $(seq 60); do grep -q "seal migration complete" $R/n2.log && break; sleep 1; done
grep "seal migration complete" $R/n2.log
st 8210

log "Step 3: n1 -> awskms config, restart (should auto-unseal)"
stop n1; mkcfg n1 8200 awskms; start n1; sleep 5; st 8200

log "Step 4: cold restart both -> auto-unseal, canary readable"
stop n1; stop n2; start n1; start n2; st 8200; st 8210
for _ in $(seq 60); do v1 operator raft list-peers >/dev/null 2>&1 && break; sleep 1; done
v1 operator raft list-peers
v1 kv get -field=value secret/canary || v2 kv get -field=value secret/canary

log "Step 5: generate-root still works with old shares (now recovery keys)"
VAULT_ADDR=http://127.0.0.1:8200 "$V" operator generate-root -init -format=json > $R/gr.json
NONCE=$(python3 -c 'import json; print(json.load(open("'$R'/gr.json"))["nonce"])')
for i in 0 1 2; do VAULT_ADDR=http://127.0.0.1:8200 "$V" operator generate-root -nonce=$NONCE -format=json "${K[$i]}" > $R/gr2.json; done
python3 -c 'import json; d=json.load(open("'$R'/gr2.json")); print("generate-root complete:", d["complete"])'
VAULT_ADDR=http://127.0.0.1:8200 "$V" operator generate-root -cancel >/dev/null 2>&1 || true

log "Worker log (operations seen)"
grep -o '"operation":"[A-Za-z]*","ok":[a-z]*' $R/wrangler.log | sort | uniq -c
