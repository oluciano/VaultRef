#!/usr/bin/env bash
# End-to-end test of Kubernetes authentication against a real cluster (kind).
# Requires: docker, kind, kubectl, dotnet.
#   BACKEND=vault (default) | openbao    which secret server runs inside the cluster
#   KEEP=1                               keep the cluster afterwards
set -euo pipefail
cd "$(dirname "$0")/../.."

BACKEND=${BACKEND:-vault}
case "$BACKEND" in
  vault)   IMAGE=hashicorp/vault:latest; CLI=vault ;;
  openbao) IMAGE=openbao/openbao:latest; CLI=bao ;;
  *) echo "BACKEND must be vault or openbao" >&2; exit 2 ;;
esac
CLUSTER=vaultref-e2e
K="kubectl --context kind-$CLUSTER"
# Runs the server's own CLI inside its pod ("vault" or "bao"; same arguments for both).
vault() { $K -n vault exec -i deploy/vault -- env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root "$CLI" "$@"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass=0; fail=0
check() { if eval "$2"; then echo "  PASS  $1"; pass=$((pass+1)); else echo "  FAIL  $1"; fail=$((fail+1)); fi; }

cleanup() { [ "${KEEP:-0}" = 1 ] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "backend: $BACKEND ($IMAGE)"
step "cluster"
kind get clusters | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s

step "image"
rm -rf /tmp/vaultref-e2e-publish
dotnet publish samples/VaultRef.Sample -c Release -o /tmp/vaultref-e2e-publish >/dev/null
cp deploy/kind/Dockerfile /tmp/vaultref-e2e-publish/Dockerfile
docker build -q -t vaultref-sample:e2e /tmp/vaultref-e2e-publish >/dev/null
kind load docker-image vaultref-sample:e2e "$IMAGE" --name "$CLUSTER"

step "vault"
sed "s#__IMAGE__#$IMAGE#" deploy/kind/vault.yaml | $K apply -f - >/dev/null
$K -n vault rollout status deploy/vault --timeout=120s

step "vault: kubernetes auth, policy, role, secrets"
vault auth enable kubernetes >/dev/null
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443 >/dev/null
vault policy write my-app-read - >/dev/null <<'POL'
path "secret/data/services_account/*"     { capabilities = ["read"] }
path "secret/metadata/services_account/*" { capabilities = ["read"] }
POL
vault write auth/kubernetes/role/my-app \
  bound_service_account_names=my-app bound_service_account_namespaces=apps \
  token_policies=my-app-read ttl=1h >/dev/null
vault kv put secret/services_account/svc-customer username=svc-customer password=password-v1 >/dev/null
vault kv put secret/outra-area/x v=y >/dev/null

step "apps"
$K apply -f deploy/kind/app.yaml >/dev/null
$K -n apps wait --for=condition=Ready pod/my-app --timeout=90s >/dev/null 2>&1 || true
sleep 8

step "1. happy path: pod logs in with its service account and binds the secret"
LOG=$($K -n apps logs my-app 2>&1 || true)
echo "$LOG" | sed 's/^/    /'
check "username resolved from Vault"        'echo "$LOG" | grep -q "SaslUsername:     svc-customer"'
check "password resolved (11 chars)"        'echo "$LOG" | grep -q "(11 chars)"'
check "no unhandled exception"              '! echo "$LOG" | grep -q "Unhandled exception"'

step "2. unauthorised service account is rejected with a clear error"
$K -n apps wait --for=jsonpath='{.status.phase}'=Failed pod/intruder --timeout=60s >/dev/null 2>&1 || sleep 5
ILOG=$($K -n apps logs intruder 2>&1 || true)
echo "$ILOG" | grep -m2 -E "Exception|Vault login" | sed 's/^/    /'
check "intruder cannot log in (HTTP 403)"   'echo "$ILOG" | grep -q "Vault login (Kubernetes) failed: HTTP 403"'

step "3. least privilege: the app's token cannot read other areas"
JWT=$($K -n apps create token my-app)
TOK=$(vault write -field=token auth/kubernetes/login role=my-app jwt="$JWT")
code() { $K -n vault exec deploy/vault -- wget -q -S -O /dev/null --header "X-Vault-Token: $TOK" "http://127.0.0.1:8200/v1/$1" 2>&1 | awk '/HTTP\//{print $2; exit}'; }
check "services_account readable (200)"     '[ "$(code secret/data/services_account/svc-customer)" = 200 ]'
check "outra-area denied (403)"             '[ "$(code secret/data/outra-area/x)" = 403 ]'

step "4. rotation: password changes in Vault, the running pod notices via polling"
vault kv put secret/services_account/svc-customer username=svc-customer password=password-rotated-v2 >/dev/null
for i in $(seq 1 12); do
  $K -n apps logs my-app 2>&1 | grep -q "secret changed" && break; sleep 3
done
LOG=$($K -n apps logs my-app 2>&1 || true)
echo "$LOG" | grep -E "secret changed|polling" | sed 's/^/    /'
check "running pod detected the new password (19 chars)" 'echo "$LOG" | grep -q "secret changed -> new password has 19 chars"'

step "result"
echo "  passed: $pass   failed: $fail"
[ "$fail" -eq 0 ]
