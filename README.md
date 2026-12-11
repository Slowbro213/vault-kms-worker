# vault-kms-worker

A Cloudflare Worker that implements the slice of the AWS KMS API that HashiCorp Vault's
`awskms` seal uses (`DescribeKey`, `Encrypt`, `Decrypt`). Vault auto-unseals against it on the
Workers free plan.

Vault talks to it with its stock AWS client: requests are SigV4-signed with a static access
key pair, the Worker verifies the signature, and wraps or unwraps Vault's 32-byte data key with
AES-256-GCM under a master key held only in Worker secrets.

## Threat model

What it gives you, compared with Shamir unseal keys typed in by hand:

- The key that unwraps Vault's root key lives off-cluster. Stealing Vault's raft data alone is
  not enough; the attacker must also be able to call the Worker.
- **Kill switch.** Deleting the Worker, or rotating `ACCESS_KEY_ID`/`SECRET_ACCESS_KEY`, stops
  every future unseal immediately. A stolen copy of the cluster's disks becomes useless.
- **Audit trail.** Every request is logged to Workers Logs as structured JSON: operation,
  outcome, caller IP and country. Failed signatures that present the right access key ID are
  flagged `knownAccessKey: true`. Decrypts happen only when a Vault pod starts, so an unexpected
  one means something is wrong.

- **Edge filter.** The Worker serves only on a custom domain (`kms.thanaspapa.com`) with
  `workers.dev` disabled, so the zone's WAF sees every request. See [Edge rules](#edge-rules).

What it does not protect against:

- Someone with root on a node at the same time as the Worker is live. They hold the access key
  (it has to be on the cluster for auto-unseal to work) and the raft data, and can unseal a copy.
  The same is true of real AWS KMS with static credentials.
- Your Cloudflare account. Anyone who can deploy to it can ship code that leaks `MASTER_KEYS`.
  Protect it with hardware-key 2FA.

## Availability, and why the master key must be backed up

After migrating to an auto-unseal seal, the old Shamir shares become **recovery keys**. They
authorise `generate-root` and similar operations, but **cannot unseal Vault**. If the Worker's
`MASTER_KEYS` is lost, Vault's data is unrecoverable, even from backups.

- Keep an offline copy of `MASTER_KEYS` that the cluster nodes **cannot** read; a sops file
  encrypted only to your workstation age key, plus a paper or password-manager copy, works.
  Don't give nodes access to it: that would make the kill switch meaningless.
- If the internet is down when a Vault pod starts, `vault server` exits with
  `error fetching AWS KMS wrapping key information` and Kubernetes restarts it with back-off
  until the Worker is reachable again. No manual step is needed once connectivity returns.

### Break-glass

The Worker holds no state besides its secrets. If Cloudflare or the account is unavailable, run
the same code anywhere with the same `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, `MASTER_KEYS`,
`KEY_ID` and `REGION`. For example, run
`npx wrangler dev --ip 0.0.0.0 --infer-origin-from-routes=false` on a machine the
cluster can reach, or deploy it to another Cloudflare account. Then point Vault's seal
`endpoint` at it.

## Ciphertext format

```
[0]      format version (1)
[1]      master key version (1-255)
[2..14)  AES-GCM IV (random)
[14..)   AES-GCM ciphertext || 16-byte tag
AAD = header || JSON["vault-kms-worker/v1", KEY_ID, sorted EncryptionContext]
```

`MASTER_KEYS` is a comma-separated keyring: `1:<base64 32 bytes>,2:<base64 32 bytes>`. The
highest version encrypts and all listed versions decrypt. To rotate, add a new version and
redeploy. Never remove an old version unless you have confirmed nothing is still wrapped by it.

## Setup

```sh
npm ci

# 1. Generate credentials and the master key. Keep them out of shell history and argv.
umask 077
{
  echo "ACCESS_KEY_ID=AKIA$(head -c 16 /dev/urandom | base32 | tr -d '=' | head -c 16)"
  echo "SECRET_ACCESS_KEY=$(head -c 30 /dev/urandom | base64)"
  echo "MASTER_KEYS=1:$(head -c 32 /dev/urandom | base64)"
} > secrets.env      # back MASTER_KEYS up now, then delete this file

# 2. Upload them as Worker secrets.
npx wrangler secret bulk secrets.env   # accepts .env format
npx wrangler deploy
```

`KEY_ID` and `REGION` in `wrangler.jsonc` are not secret. The AWS account ID in ARNs is a fixed
placeholder (`000000000000`).

Vault seal stanza. Pass the credentials as `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
environment variables, not in the config file:

```hcl
seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "018bba0f-dea2-4258-9515-f3b5b71e0519"
  endpoint   = "https://kms.thanaspapa.com"
}
```

## Edge rules

The `thanaspapa.com` zone has two rules for `kms.thanaspapa.com` (Security → WAF), both on the
Free plan:

- **Custom rule, block** anything that is not `POST /` with an `X-Amz-Target` of
  `TrentService.DescribeKey`, `Encrypt` or `Decrypt` and an `Authorization` header starting
  `AWS4-HMAC-SHA256 Credential=<ACCESS_KEY_ID>/`. Scanners and foreign keys get a 403 from
  Cloudflare and never invoke the Worker. The WAF can only match strings (HMAC validation in
  rules needs Pro or above), so the signature itself is still checked only by the Worker.
- **Rate limit**: 20 requests per 10 s per IP, blocked for 10 s. Vault sends a handful of
  requests at startup and an Encrypt+Decrypt health check every 10 minutes.

When rotating credentials, add the new access key ID to the custom rule **before** switching
Vault to it, or Vault's requests are blocked at the edge.

`workers_dev` must stay `false`; otherwise `*.workers.dev` reaches the Worker without passing
through the zone's rules.

## Migrating an HA raft cluster from Shamir

This follows Vault's post-1.5.1 procedure. `scripts/rehearse-seal-migration.sh` runs all of it
against a throwaway local 2-node cluster.

1. Take a raft snapshot.
2. Restart one **standby** with the `seal "awskms"` stanza and the credentials, then submit 3
   Shamir shares with `migrate: true`. With only 2 voters, raft has no quorum while the standby
   is down, so wait until the active node is leader again (`sys/leader` → `is_self: true`).
3. `vault operator step-down` on the active node. The migrated standby takes over, and its log
   shows `seal migration complete`.
4. Restart the old active node with the new stanza. It auto-unseals.

## Testing

`test/` is a Go suite that drives the Worker through `go-kms-wrapping/wrappers/awskms/v2` at
the version Vault 1.21 links (the exact code path of Vault's seal). It also sends raw signed
requests to check expiry, body and target tampering, and key mismatches.

```sh
npm test                                         # local wrangler dev + go test
KMS_ENDPOINT=https://kms.thanaspapa.com KMS_EDGE_FILTERED=1 \
KMS_ACCESS_KEY_ID=... KMS_SECRET_ACCESS_KEY=... npm test   # against a deployment
scripts/rehearse-seal-migration.sh /path/to/vault           # full migration rehearsal
```

On NixOS the npm `workerd` binary won't start. Run
`export MINIFLARE_WORKERD_PATH="$(scripts/nixos-workerd.sh)"` first.

`KMS_EDGE_FILTERED=1` lets the negative cases the WAF rule catches first (unknown operation,
unknown access key, missing `Authorization`, query string) pass on Cloudflare's 403.

Local `wrangler dev` runs with `--infer-origin-from-routes=false`. Without it, wrangler
rewrites the request's host to the custom domain and every SigV4 signature fails.
