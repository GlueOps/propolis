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
ORGS=GlueOps,internal-GlueOps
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
read_secret() { request -H "X-Vault-Token: $TOKEN" "$OPENBAO/v1/secret/data/$1"; }

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() {
  local now data
  now=$(date +%s)
  data=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url).$(jq -cnj --arg repo "$1" --arg aud "$2" --argjson now "$now" \
    '{iss: "test", sub: ("repo:" + $repo), aud: $aud, repository: $repo, iat: $now, nbf: $now, exp: ($now + 300)}' | b64url)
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
(cd "$WORK" && ALLOWED_GITHUB_ORG=$ORGS ./propolis policy) | bao policy write repo-provisioner-api -
bao write auth/approle/role/repo-provisioner token_policies=repo-provisioner-api token_ttl=15m
for repo in propolis propolis-dummy; do
  bao kv put -mount=secret "internal-GlueOps/$repo/e2e" value="$repo" >/dev/null
done

echo "--- Start the API"
API_KEY=$(openssl rand -hex 16)
ROLE_ID=$(bao read -field=role_id auth/approle/role/repo-provisioner/role-id)
SECRET_ID=$(bao write -f -field=secret_id auth/approle/role/repo-provisioner/secret-id)
# A clean environment and directory, so no real settings or .env are picked up
(cd "$WORK" && exec env -i OPENBAO_ADDR="$OPENBAO" OPENBAO_ROLE_ID="$ROLE_ID" OPENBAO_SECRET_ID="$SECRET_ID" \
  PROVISIONER_API_KEY="$API_KEY" ALLOWED_GITHUB_ORG="$ORGS" LISTEN_ADDR="${API#http://}" ./propolis) >"$WORK/api.log" 2>&1 &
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
check "login before provisioning" 400 "$(login github-internal-GlueOps-propolis internal-GlueOps/propolis)"
check "provision" 200 "$(api POST internal-GlueOps/propolis)"
check "provision another repository" 200 "$(api POST internal-GlueOps/propolis-dummy)"
check "provision again" 200 "$(api POST internal-GlueOps/propolis)"
check "different casing" 409 "$(api POST internal-GlueOps/Propolis)"
check "created only those roles and policies" \
  "github-internal-glueops-propolis github-internal-glueops-propolis-dummy ro-internal-glueops-propolis ro-internal-glueops-propolis-dummy" "$(created)"

echo "--- Access granted"
check "log in" 200 "$(login github-internal-GlueOps-propolis internal-GlueOps/propolis)"
TOKEN=$(jq -r '.auth.client_token // empty' "$BODY")
check "read its own secret" 200 "$(read_secret internal-GlueOps/propolis/e2e)"
check "value of its own secret" propolis "$(jq -r .data.data.value "$BODY")"
check "read another repository's secret" 403 "$(read_secret internal-GlueOps/propolis-dummy/e2e)"
check "write its own secret" 403 "$(request -H "X-Vault-Token: $TOKEN" -d '{"data":{"value":"x"}}' "$OPENBAO/v1/secret/data/internal-GlueOps/propolis/e2e")"
check "use another repository's role" 400 "$(login github-internal-GlueOps-propolis-dummy internal-GlueOps/propolis)"
check "log in with the wrong audience" 400 "$(login github-internal-GlueOps-propolis internal-GlueOps/propolis https://github.com/fake-GlueOps)"

echo "--- Removal"
check "remove" 200 "$(api DELETE internal-GlueOps/propolis)"
check "log in after removal" 400 "$(login github-internal-GlueOps-propolis internal-GlueOps/propolis)"
check "existing token after removal" 403 "$(read_secret internal-GlueOps/propolis/e2e)"
check "left the other repository alone" "github-internal-glueops-propolis-dummy ro-internal-glueops-propolis-dummy" "$(created)"
check "log in to the other repository" 200 "$(login github-internal-GlueOps-propolis-dummy internal-GlueOps/propolis-dummy)"

exit "$FAILED"
