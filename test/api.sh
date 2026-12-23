#!/usr/bin/env bash
# Tests the real API over HTTP, against a throwaway OpenBao in Docker. A key
# generated here stands in for GitHub's, to check the access the API grants.
#
# Needs: docker, go, curl, jq, openssl
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Keep this on the version the real OpenBao runs
IMAGE=ghcr.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
OPENBAO=http://127.0.0.1:18200
API=http://127.0.0.1:18080
ORGS=GlueOps,internal-GlueOps,workspaces,captains
MANAGED=workspaces:captains
CONTAINER=propolis-api-test-$$
WORK=$PWD/.scratch/api-test
BODY=$WORK/body
API_PID=
FAILED=0

cleanup() {
  local status=$?
  [ -z "$API_PID" ] || kill "$API_PID" 2>/dev/null || true
  if [ "$status" != 0 ] && [ -f "$WORK/api.log" ]; then
    echo "--- API log"
    cat "$WORK/api.log"
  fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK"
printf '*\n' >.scratch/.gitignore

bao() { docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root "$CONTAINER" bao "$@"; }

# These print the HTTP status and leave the response in $BODY
request() { curl -sS --max-time 10 -o "$BODY" -w '%{http_code}' "$@"; }
api() { request -X "$1" "$API/v1/repos" -H "Authorization: Bearer $API_KEY" -d "{\"repo_url\":\"$2\"}"; }
# login <role> <repository claim> [audience]
login() {
  jq -n --arg role "$1" --arg jwt "$(jwt "$2" "${3:-https://github.com/${2%%/*}}")" '{role: $role, jwt: $jwt}' |
    request -d @- "$OPENBAO/v1/auth/jwt/login"
}
write_secret() { request -H "X-Vault-Token: $TOKEN" -d '{"data":{"value":"managed"}}' "$OPENBAO/v1/secret/data/$1"; }
read_secret() { request -H "X-Vault-Token: $TOKEN" "$OPENBAO/v1/secret/data/$1"; }
read_metadata() { request -H "X-Vault-Token: $TOKEN" "$OPENBAO/v1/secret/metadata/$1"; }
write_metadata() { request -H "X-Vault-Token: $TOKEN" -d '{"custom_metadata":{},"max_versions":0}' "$OPENBAO/v1/secret/metadata/$1"; }
# delete_secret <path> [data|metadata]: metadata removes every version for good
delete_secret() { request -X DELETE -H "X-Vault-Token: $TOKEN" "$OPENBAO/v1/secret/${2:-data}/$1"; }

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() {
  local now data
  now=$(date +%s)
  data=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url).$(jq -cnj --arg repo "$1" --arg aud "$2" --argjson now "$now" \
    --arg ref "${REF:-refs/heads/main}" --arg event "${EVENT:-push}" \
    '{iss: "test", sub: ("repo:" + $repo), aud: $aud, repository: $repo, ref: $ref, event_name: $event, iat: $now, nbf: $now, exp: ($now + 300)}' | b64url)
  printf '%s.%s' "$data" "$(printf %s "$data" | openssl dgst -sha256 -sign "$WORK/key.pem" | b64url)"
}

# check <description> <expected> <actual>
check() {
  if [ "$2" = "$3" ]; then
    echo "PASS: $1"
  else
    echo "FAIL: $1: expected $2, got $3"
    FAILED=1
  fi
}
# Everything the API has created in OpenBao
created() {
  { bao list -format=json auth/jwt/role || true; bao policy list -format=json; } 2>/dev/null |
    jq -rs 'map(if type == "array" then . else [] end) | add - ["default", "root", "repo-provisioner-api"] | sort | join(" ")'
}

echo "--- Start OpenBao"
docker run -d --name "$CONTAINER" -p 127.0.0.1:18200:8200 "$IMAGE" \
  server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 >/dev/null
for _ in $(seq 30); do
  bao status >/dev/null 2>&1 && break
  sleep 1
done

echo "--- Set up OpenBao"
openssl genrsa -out "$WORK/key.pem" 2048 2>/dev/null
openssl rsa -in "$WORK/key.pem" -pubout -out "$WORK/pub.pem" 2>/dev/null
go build -o "$WORK/propolis" .
bao auth enable jwt
bao write auth/jwt/config jwt_validation_pubkeys="$(cat "$WORK/pub.pem")" bound_issuer=test
bao auth enable approle
(cd "$WORK" && ALLOWED_GITHUB_ORG=$ORGS ALLOWED_MANAGED_SECRETS=$MANAGED ./propolis policy) | bao policy write repo-provisioner-api -
bao write auth/approle/role/repo-provisioner token_policies=repo-provisioner-api token_ttl=15m
for repo in propolis propolis-dummy; do
  bao kv put -mount=secret "GlueOps/$repo/e2e" value="$repo" >/dev/null
done

echo "--- Start the API"
API_KEY=$(openssl rand -hex 16)
ROLE_ID=$(bao read -field=role_id auth/approle/role/repo-provisioner/role-id)
SECRET_ID=$(bao write -f -field=secret_id auth/approle/role/repo-provisioner/secret-id)
# A clean environment and directory, so no real settings or .env are picked up
(cd "$WORK" && exec env -i OPENBAO_ADDR="$OPENBAO" OPENBAO_ROLE_ID="$ROLE_ID" OPENBAO_SECRET_ID="$SECRET_ID" \
  PROVISIONER_API_KEY="$API_KEY" ALLOWED_GITHUB_ORG="$ORGS" ALLOWED_MANAGED_SECRETS="$MANAGED" LISTEN_ADDR="${API#http://}" ./propolis) >"$WORK/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 30); do
  curl -sf --max-time 2 -o /dev/null "$API/healthz" && break
  sleep 1
done
kill -0 "$API_PID" || exit 1

echo "--- Rejected requests"
check "health check" 200 "$(request "$API/healthz")"
check "no API key" 401 "$(request -X POST "$API/v1/repos" -d '{"repo_url":"GlueOps/example"}')"
check "wrong API key" 401 "$(API_KEY=wrong api POST GlueOps/example)"
check "wrong API key on removal" 401 "$(API_KEY=wrong api DELETE GlueOps/example)"
check "invalid JSON" 400 "$(request -X POST "$API/v1/repos" -H "Authorization: Bearer $API_KEY" -d nope)"
check "organization not allowed" 400 "$(api POST fake-GlueOps/propolis-dummy)"
check "organization not allowed on removal" 400 "$(api DELETE fake-GlueOps/propolis-dummy)"
check "rejected requests created nothing" "" "$(created)"

echo "--- Provisioning"
check "login before provisioning" 400 "$(login github-GlueOps-propolis GlueOps/propolis)"
check "provision" 200 "$(api POST GlueOps/propolis)"
check "provision another repository" 200 "$(api POST GlueOps/propolis-dummy)"
check "provision again" 200 "$(api POST GlueOps/propolis)"
check "different casing" 409 "$(api POST GlueOps/Propolis)"
check "created only those roles and policies" \
  "github-glueops-propolis github-glueops-propolis-dummy ro-glueops-propolis ro-glueops-propolis-dummy" "$(created)"

echo "--- Access granted"
check "log in" 200 "$(login github-GlueOps-propolis GlueOps/propolis)"
TOKEN=$(jq -r '.auth.client_token // empty' "$BODY")
check "read its own secret" 200 "$(read_secret GlueOps/propolis/e2e)"
check "value of its own secret" propolis "$(jq -r .data.data.value "$BODY")"
check "read another repository's secret" 403 "$(read_secret GlueOps/propolis-dummy/e2e)"
check "write its own secret" 403 "$(request -H "X-Vault-Token: $TOKEN" -d '{"data":{"value":"x"}}' "$OPENBAO/v1/secret/data/GlueOps/propolis/e2e")"
check "use another repository's role" 400 "$(login github-GlueOps-propolis-dummy GlueOps/propolis)"
check "log in with the wrong audience" 400 "$(login github-GlueOps-propolis GlueOps/propolis https://github.com/fake-GlueOps)"

echo "--- Removal"
check "remove" 200 "$(api DELETE GlueOps/propolis)"
check "log in after removal" 400 "$(login github-GlueOps-propolis GlueOps/propolis)"
check "existing token after removal" 403 "$(read_secret GlueOps/propolis/e2e)"
check "left the other repository alone" "github-glueops-propolis-dummy ro-glueops-propolis-dummy" "$(created)"
check "log in to the other repository" 200 "$(login github-GlueOps-propolis-dummy GlueOps/propolis-dummy)"

echo "--- Managed secrets"
check "provision a workspace" 200 "$(api POST workspaces/earth.example.com)"
check "provision a captain" 200 "$(api POST captains/nonprod.earth.example.com)"
check "captain without an environment" 400 "$(api POST captains/example.com)"
WRITE_ROLE=github-workspaces-earth.example.com-write
check "write role from a branch" 400 "$(REF=refs/heads/feature login "$WRITE_ROLE" workspaces/earth.example.com)"
check "write role from a pull request" 400 "$(REF=refs/pull/1/merge EVENT=pull_request login "$WRITE_ROLE" workspaces/earth.example.com)"
check "write role from pull_request_target" 400 "$(EVENT=pull_request_target login "$WRITE_ROLE" workspaces/earth.example.com)"
check "write role from another repository" 400 "$(login "$WRITE_ROLE" workspaces/mars.example.com)"
check "write role run by hand on main" 200 "$(EVENT=workflow_dispatch login "$WRITE_ROLE" workspaces/earth.example.com)"
check "write role from main" 200 "$(login "$WRITE_ROLE" workspaces/earth.example.com)"
check "write token lasts an hour" 3600 "$(jq -r .auth.lease_duration "$BODY")"
TOKEN=$(jq -r '.auth.client_token // empty' "$BODY")
WRITE_TOKEN=$TOKEN
check "workspace writes nonprod" 200 "$(write_secret captains/earth.example.com/nonprod/config)"
check "workspace updates nonprod" 200 "$(write_secret captains/earth.example.com/nonprod/config)"
check "workspace writes prod" 200 "$(write_secret captains/earth.example.com/prod/config)"
check "workspace writes another tenant" 403 "$(write_secret captains/mars.example.com/nonprod/config)"
check "workspace writes its own secrets" 403 "$(write_secret workspaces/earth.example.com/config)"
# OpenTofu's vault_kv_secret_v2 reads metadata on every refresh, and writes it on updates
check "workspace reads nonprod metadata" 200 "$(read_metadata captains/earth.example.com/nonprod/config)"
check "workspace reads another tenant's metadata" 403 "$(read_metadata captains/mars.example.com/nonprod/config)"
check "workspace updates nonprod metadata" 204 "$(write_metadata captains/earth.example.com/nonprod/config)"
check "workspace updates another tenant's metadata" 403 "$(write_metadata captains/mars.example.com/nonprod/config)"
check "workspace writes a retired environment" 200 "$(write_secret captains/earth.example.com/old/config)"
check "workspace deletes a retired environment" 204 "$(delete_secret captains/earth.example.com/old/config)"
check "deleted secret is gone" 404 "$(read_secret captains/earth.example.com/old/config)"
check "workspace deletes all versions" 403 "$(delete_secret captains/earth.example.com/old/config metadata)"
check "workspace deletes another tenant's secret" 403 "$(delete_secret captains/mars.example.com/nonprod/config)"
check "admin restores the deleted secret" value=managed "$(bao kv undelete -mount=secret -versions=1 captains/earth.example.com/old/config >/dev/null && printf value= && bao kv get -mount=secret -field=value captains/earth.example.com/old/config)"
check "log in from a pull request" 200 "$(REF=refs/pull/1/merge EVENT=pull_request login github-workspaces-earth.example.com workspaces/earth.example.com)"
TOKEN=$(jq -r '.auth.client_token // empty' "$BODY")
check "pull request reads captain secrets" 200 "$(read_secret captains/earth.example.com/nonprod/config)"
check "pull request writes captain secrets" 403 "$(write_secret captains/earth.example.com/nonprod/config)"
check "pull request reads captain metadata" 200 "$(read_metadata captains/earth.example.com/nonprod/config)"
check "pull request updates captain metadata" 403 "$(write_metadata captains/earth.example.com/nonprod/config)"
check "pull request deletes captain secrets" 403 "$(delete_secret captains/earth.example.com/nonprod/config)"
check "log in as the captain" 200 "$(login github-captains-nonprod.earth.example.com captains/nonprod.earth.example.com)"
TOKEN=$(jq -r '.auth.client_token // empty' "$BODY")
check "captain reads its environment" 200 "$(read_secret captains/earth.example.com/nonprod/config)"
check "captain reads another environment" 403 "$(read_secret captains/earth.example.com/prod/config)"
check "captain writes its environment" 403 "$(write_secret captains/earth.example.com/nonprod/config)"
check "captain deletes its environment" 403 "$(delete_secret captains/earth.example.com/nonprod/config)"
check "remove the workspace" 200 "$(api DELETE workspaces/earth.example.com)"
check "write role after removal" 400 "$(login "$WRITE_ROLE" workspaces/earth.example.com)"
TOKEN=$WRITE_TOKEN
check "existing write token after removal" 403 "$(write_secret captains/earth.example.com/nonprod/config)"

exit "$FAILED"
