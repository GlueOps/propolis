# propolis

An HTTP API that gives a GitHub repository read-only access to its own secrets in OpenBao. It can also let OpenTofu workspaces [write secrets for captain repositories](#let-workspaces-manage-captain-secrets). GitHub Actions workflows log in with GitHub OIDC, so no OpenBao credentials are stored in GitHub.

Provisioning `GlueOps/example` creates:

| What | Name |
|---|---|
| JWT role, usable only by that repository's workflows | `github-GlueOps-example` |
| Policy with read access to `secret/GlueOps/example/*` | `ro-glueops-example` |

**Any workflow on any branch of the repository can read its secrets.** The role checks the repository, not the branch or environment.

## Set up OpenBao

Do this once. You need the `bao` CLI, logged in as an admin:

```sh
export BAO_ADDR=https://vault.glueopshosted.com
bao login
```

### 1. Check the JWT and secrets mounts

```sh
bao read auth/jwt/config
bao secrets list -detailed
```

You need `auth/jwt` configured for GitHub, and a KV version 2 mount at `secret/`. If both are there, go to step 2.

If `auth/jwt` is missing, create it. Don't run this over an existing config, because it replaces it:

```sh
bao auth enable jwt
bao write auth/jwt/config \
    oidc_discovery_url="https://token.actions.githubusercontent.com" \
    bound_issuer="https://token.actions.githubusercontent.com"
```

If `secret/` is missing, create it:

```sh
bao secrets enable -path=secret kv-v2
```

### 2. Create the provisioner's policy

List the organizations to allow, spelled as on GitHub and separated by commas:

```sh
export ALLOWED_GITHUB_ORG=GlueOps
```

Print the policy for them and check it. This needs Go, but no OpenBao access:

```sh
go run . policy
```

Then apply it. **This replaces the whole policy**, so any rules added by hand are lost:

```sh
go run . policy | bao policy write repo-provisioner-api -
```

To change the organizations later, run `unset ALLOWED_GITHUB_ORG` so your shell doesn't override `.env`. Then update it in `.env`, apply the policy again, and restart the API.

> **Warning:** Treat the provisioner's AppRole credentials as admin-equivalent. They can't read secrets directly, but they can create roles and policies that grant access to anything.

### 3. Create the AppRole

If AppRole is already enabled, the first command fails with `path is already in use`. That's safe to ignore.

```sh
bao auth enable approle
```

```sh
bao write auth/approle/role/repo-provisioner \
    token_policies="repo-provisioner-api" \
    token_ttl="15m" \
    token_max_ttl="1h" \
    secret_id_ttl="0"
```

The `secret_id` never expires, so [rotate it](#rotate-the-secret_id) regularly. If the API has a fixed IP, also set `secret_id_bound_cidrs`. Don't set `secret_id_num_uses`: the API reuses the `secret_id` each time it logs in again.

## Run the API

### 1. Create `.env`

The API reads its settings from environment variables, or from a `.env` file in the directory it starts in. This creates the file without putting any secrets in your shell history. It replaces an existing `.env` and generates a new API key.

Set `DEPLOYMENT` to a name for where this `.env` will be used, such as its hostname. It labels the new `secret_id`, so you can [tell it apart](#see-which-secret_id-is-which) from others later.

```sh
DEPLOYMENT=propolis.example.com
rm -f .env
(umask 077 && cat > .env <<ENV
OPENBAO_ADDR=$BAO_ADDR
OPENBAO_ROLE_ID=$(bao read -field=role_id auth/approle/role/repo-provisioner/role-id)
OPENBAO_SECRET_ID=$(bao write -field=secret_id auth/approle/role/repo-provisioner/secret-id metadata="{\"deployment\":\"$DEPLOYMENT\",\"created_by\":\"$USER\"}")
PROVISIONER_API_KEY=$(openssl rand -hex 32)
ALLOWED_GITHUB_ORG=${ALLOWED_GITHUB_ORG:-GlueOps}
ENV
)
```

Git and Docker builds ignore `.env`. For a deployment, put the same values in your secret store.

| Variable | Required | Description |
|---|---|---|
| `OPENBAO_ADDR` | Yes | OpenBao URL |
| `OPENBAO_ROLE_ID` | Yes | AppRole `role_id` |
| `OPENBAO_SECRET_ID` | Yes | AppRole `secret_id` |
| `PROVISIONER_API_KEY` | Yes | Key that callers of this API must send |
| `ALLOWED_GITHUB_ORG` | No | Comma-separated organizations, spelled as on GitHub. Default: `GlueOps` |
| `ALLOWED_MANAGED_SECRETS` | No | Lets workspace repositories [write secrets for captain repositories](#let-workspaces-manage-captain-secrets). Comma-separated `<workspace org>:<captain org>` pairs. Default: none |
| `LISTEN_ADDR` | No | Default: `:8080` |

Don't put quotes around values in `.env`: `docker run --env-file` would treat them as part of the value.

### 2. Start it

From source, with Go at the version in `go.mod` or later:

```sh
go run .
```

Or from a [released image](#release). The package is private by default, so first run `docker login ghcr.io` with a token that has `read:packages`:

```sh
docker run --rm --env-file .env -p 127.0.0.1:8080:8080 ghcr.io/glueops/propolis:latest
```

The API serves plain HTTP. Put it behind TLS if it's reachable from other machines.

## Give a repository access

### 1. Provision it

Spell the repository exactly as on GitHub, including upper and lower case. Load the API key from `.env`, then call the API:

```sh
set -a; . ./.env; set +a
```

```sh
curl --fail-with-body -X POST http://localhost:8080/v1/repos \
    -H "Authorization: Bearer $PROVISIONER_API_KEY" \
    -d '{"repo_url":"GlueOps/example"}'
```

### 2. Add a secret

As an OpenBao admin, store the secret under `secret/<org>/<repo>/`. `kv put` replaces every key already at that path; to change one key, use `kv patch`.

```sh
bao kv put -mount=secret GlueOps/example/config test_key=example-value
```

### 3. Add a workflow

Based on the [working test in `GlueOps/waggle`](https://github.com/GlueOps/waggle/blob/main/.github/workflows/boaTest.yml). Save it as `.github/workflows/openbao.yml` in the repository:

```yaml
name: OpenBao
on:
  workflow_dispatch:

permissions:
  id-token: write # required to request the GitHub OIDC token
  contents: read

jobs:
  read-secret:
    runs-on: ubuntu-latest
    env:
      OPENBAO_ADDR: https://vault.glueopshosted.com
    steps:
      - name: Read secret from OpenBao
        run: |
          set -euo pipefail

          # Get a GitHub OIDC token. The audience must match the JWT role.
          JWT=$(curl -sS --fail-with-body \
            -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://github.com/$GITHUB_REPOSITORY_OWNER" | jq -er .value)
          echo "::add-mask::$JWT"

          # Exchange it for an OpenBao token. GlueOps/example uses role github-GlueOps-example.
          LOGIN=$(jq -n --arg role "github-${GITHUB_REPOSITORY/\//-}" --arg jwt "$JWT" '{role: $role, jwt: $jwt}' |
            curl -sS --fail-with-body -d @- "$OPENBAO_ADDR/v1/auth/jwt/login") || { echo "Login failed: $LOGIN"; exit 1; }
          BAO_TOKEN=$(jq -er .auth.client_token <<<"$LOGIN")
          echo "::add-mask::$BAO_TOKEN"

          # Read secret/<org>/<repo>/config
          SECRET=$(curl -sS --fail-with-body -H "X-Vault-Token: $BAO_TOKEN" \
            "$OPENBAO_ADDR/v1/secret/data/$GITHUB_REPOSITORY/config") || { echo "Read failed: $SECRET"; exit 1; }
          TEST_KEY=$(jq -er .data.data.test_key <<<"$SECRET")
          echo "::add-mask::$TEST_KEY"

          # Use the secret here. This only proves it was found.
          echo "Read test_key (length: ${#TEST_KEY})"
```

## Let workspaces manage captain secrets

By default, repositories can't write secrets. To let the OpenTofu workspaces in one organization write secrets for the captain repositories in another, pair the organizations. Both must also be in `ALLOWED_GITHUB_ORG`:

```sh
ALLOWED_MANAGED_SECRETS=example-workspaces:example-captains
```

Apply the [provisioner's policy](#2-create-the-provisioners-policy) again with both variables set, then restart the API. Repositories in those two organizations then get different access when they're provisioned:

| Repository | Role | Usable from | Reads | Creates, updates and deletes |
|---|---|---|---|---|
| `example-workspaces/earth.example.com` | `github-<org>-<repo>` | Any branch | `secret/example-workspaces/earth.example.com/*`, `secret/example-captains/earth.example.com/*` | Nothing |
| Same | `github-<org>-<repo>-write` | `main` only | Same | `secret/example-captains/earth.example.com/*` |
| `example-captains/nonprod.earth.example.com` | `github-<org>-<repo>` | Any branch | `secret/example-captains/earth.example.com/nonprod/*` | Nothing |

- A captain repository must be named `<environment>.<tenant domain>`, and the workspace must be named after the tenant domain. The API refuses to provision other names in the captain organization.
- A captain repository doesn't read `secret/<org>/<repo>/`.
- The write role only works for `push` and `workflow_dispatch` runs on `main`. **Protect `main` in the workspace repositories**, or anyone who can push to it can change the tenant's secrets.
- Write tokens last an hour, to leave time to approve an apply.
- When a workspace deletes a secret, for example with `tofu destroy` or by removing an environment, OpenBao keeps its old versions. An admin can restore one with `bao kv undelete`, or remove them all for good:

  ```sh
  bao kv metadata delete -mount=secret example-captains/earth.example.com/nonprod/config
  ```

- An organization can be in only one pair.

A workflow that plans on pull requests and applies on `main` can choose the role like this:

```yaml
role: github-example-workspaces-earth.example.com${{ github.ref == 'refs/heads/main' && '-write' || '' }}
```

Changing this setting doesn't change existing access. Provision the affected repositories again to update it.

## Read secrets yourself

The roles above only work in GitHub Actions. People log in to OpenBao with their own account, and need a policy that covers the path.

This prints a link to open in your browser, so it also works in a codespace. The token stays in your shell and isn't saved to disk:

```sh
export BAO_ADDR=https://vault.glueopshosted.com
export BAO_TOKEN="$(
  bao login -method=oidc -no-store -field=token \
    role=headless \
    callbackmode=device \
    skip_browser=true
)"
```

Then read a secret:

```sh
bao kv get -mount=secret GlueOps/example/config
```

## Remove a repository's access

This deletes the role and policy, but not the secrets.

```sh
curl --fail-with-body -X DELETE http://localhost:8080/v1/repos \
    -H "Authorization: Bearer $PROVISIONER_API_KEY" \
    -d '{"repo_url":"GlueOps/example"}'
```

## Rotate the secret_id

The role can have several `secret_id`s at once, for example one per deployment. Each has an accessor: you use it to look up or destroy that `secret_id`, but it can't be used to log in. OpenBao shows the `secret_id` itself only once, when it's created.

### See which secret_id is which

`bao list` shows only accessors. This shows each one's label and dates:

```sh
for a in $(bao list -format=json auth/approle/role/repo-provisioner/secret-id | jq -r '.[]'); do
  bao write -format=json auth/approle/role/repo-provisioner/secret-id-accessor/lookup secret_id_accessor="$a" |
    jq -c --arg a "$a" '{accessor: $a, created: .data.creation_time, expires: (.data.expiration_time | if startswith("0001-") then "never" else . end), metadata: .data.metadata}'
done
```

A `secret_id` created without a label has empty metadata. Tell those apart by when they were created.

### Replace one

1. Find the accessor of the `secret_id` you're replacing, with the loop above.
2. [Create `.env`](#1-create-env) again with the same `DEPLOYMENT`, and restart the API with it. This also changes the API key, so update its callers.

   The API reads its settings only when it starts, so editing them doesn't affect the running API. The only downtime is the restart. If you're also updating the image, pull it first.
3. Check the API started: `GET /healthz` should return 200.
4. Destroy the old `secret_id`:

   ```sh
   bao write auth/approle/role/repo-provisioner/secret-id-accessor/destroy \
       secret_id_accessor="<old accessor>"
   ```

Tokens already issued from the old `secret_id` can last up to an hour. If it leaked, revoke them too.

## Test the API

This runs the real API against a throwaway OpenBao in Docker, and checks the access it grants and removes. It doesn't use `.env` or the real OpenBao. CI runs it on every pull request and release.

```sh
./test/api.sh
```

It needs Docker, Go, `curl`, `jq` and `openssl`.

## Test access end to end

The [`e2e` workflow](.github/workflows/e2e.yaml) checks that this repository can read its own secrets from OpenBao, but not another repository's. Run it from the Actions tab. It also runs on pull requests that change it. The API doesn't need to be running.

Before the first run, provision `GlueOps/propolis` and `GlueOps/propolis-dummy`, which doesn't need to exist on GitHub. Then add a secret for each:

```sh
bao kv put -mount=secret GlueOps/propolis/e2e value=allowed
bao kv put -mount=secret GlueOps/propolis-dummy/e2e value=denied
```

## Release

Pushing a version tag runs the tests, then publishes the image for amd64 and arm64 to `ghcr.io/glueops/propolis`. Tag a commit that's already on `main`:

```sh
git checkout main && git pull --ff-only
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

The image is tagged with the version and the short commit SHA. Stable versions also become `latest`; pre-releases such as `v0.2.0-rc.1` don't.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| API returns 400 | The organization isn't in `ALLOWED_GITHUB_ORG`, or the repository name is invalid |
| API returns 409 | The role belongs to another repository, or to this one with different casing. If the casing was wrong, `DELETE` the repository and provision it again |
| API returns 500 | OpenBao refused the request; see the API log. Check the organization's policy rules and the `auth/jwt` mount |
| Workflow login fails | The repository isn't provisioned, its casing is wrong, or `id-token: write` is missing |
| Workflow gets 403 reading a secret | The path isn't under `secret/<org>/<repo>/`, or the `secret_path` the API returned for a captain repository |
| Workflow gets 404 reading a secret | The secret doesn't exist |
