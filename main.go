package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/joho/godotenv"
	"github.com/openbao/openbao/api/auth/approle/v2"
	bao "github.com/openbao/openbao/api/v2"
)

var (
	validSegment = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	validOrg     = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)
	// A tenant is a domain, so it can't be mistaken for an environment on its own.
	validTenant = regexp.MustCompile(`^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)+$`)
	validEnv    = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

type ProvisionRequest struct {
	RepoURL string `json:"repo_url"` // e.g. "https://github.com/GlueOps/example.git" or "GlueOps/example"
}

type Server struct {
	baoClient   *bao.Client
	apiKey      string
	allowedOrgs []string
	managed     map[string]string // workspace organization -> captain organization
	mu          sync.Mutex        // makes the role ownership check and the writes after it atomic
}

func main() {
	// A broken .env must not silently become the default settings.
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("failed to load .env: %v", err)
	}
	allowedOrgs, err := parseOrgs(getEnv("ALLOWED_GITHUB_ORG", "GlueOps")) // comma-separated
	if err != nil {
		log.Fatalf("invalid ALLOWED_GITHUB_ORG: %v", err)
	}
	managed, err := parseManaged(os.Getenv("ALLOWED_MANAGED_SECRETS"), allowedOrgs)
	if err != nil {
		log.Fatalf("invalid ALLOWED_MANAGED_SECRETS: %v", err)
	}

	switch args := os.Args[1:]; {
	case len(args) == 0:
		serve(allowedOrgs, managed)
	case len(args) == 1 && args[0] == "policy":
		fmt.Print(provisionerPolicy(allowedOrgs, managed))
	default:
		fmt.Fprint(os.Stderr, "usage:\n  propolis         run the API\n  propolis policy  print the OpenBao policy the API needs\n")
		os.Exit(2)
	}
}

func serve(allowedOrgs []string, managed map[string]string) {
	baoAddr := mustEnv("OPENBAO_ADDR")
	roleID := mustEnv("OPENBAO_ROLE_ID")
	secretID := mustEnv("OPENBAO_SECRET_ID")
	apiKey := mustEnv("PROVISIONER_API_KEY")
	listenAddr := getEnv("LISTEN_ADDR", ":8080")

	cfg := bao.DefaultConfig()
	cfg.Address = baoAddr

	client, err := bao.NewClient(cfg)
	if err != nil {
		log.Fatalf("failed to create openbao client: %v", err)
	}

	appRoleAuth, err := approle.NewAppRoleAuth(roleID, &approle.SecretID{FromString: secretID})
	if err != nil {
		log.Fatalf("failed to init approle auth: %v", err)
	}
	secret, err := client.Auth().Login(context.Background(), appRoleAuth)
	if err != nil {
		log.Fatalf("failed to login to openbao via approle: %v", err)
	}

	go manageTokenLifecycle(client, appRoleAuth, secret)

	srv := &Server{
		baoClient:   client,
		apiKey:      apiKey,
		allowedOrgs: allowedOrgs,
		managed:     managed,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /v1/repos", srv.withAuth(srv.handleProvision))
	mux.HandleFunc("DELETE /v1/repos", srv.withAuth(srv.handleDeprovision))

	log.Printf("listening on %s", listenAddr)
	log.Fatal(http.ListenAndServe(listenAddr, mux))
}

func (s *Server) handleProvision(w http.ResponseWriter, r *http.Request) {
	var req ProvisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	org, repo, err := parseRepo(req.RepoURL, s.allowedOrgs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	readPath, managedPath, err := secretPaths(org, repo, s.managed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	policyName := policyNameFor(org, repo)
	roleName := roleNameFor(org, repo)

	s.mu.Lock()
	defer s.mu.Unlock()
	isOwner := func(owner string) bool { return owner == org+"/"+repo }
	if !s.checkRoleOwner(w, roleName, isOwner) {
		return
	}
	writeRole := writeRoleNameFor(org, repo)
	ownsWrite := false
	if managedPath != "" {
		if !s.checkRoleOwner(w, writeRole, isOwner) {
			return
		}
	} else if owner, exists, ok := s.roleOwner(w, writeRole); !ok {
		return
	} else {
		ownsWrite = exists && isOwner(owner)
	}

	ok := s.putAccess(w, org, repo, access{
		role: roleName, policy: policyName, hcl: repoPolicy(readPath, managedPath, false), ttl: "15m", maxTTL: "30m",
	})
	if !ok {
		return
	}
	if managedPath != "" {
		ok = s.putAccess(w, org, repo, access{
			role: writeRole, policy: writePolicyNameFor(org, repo), hcl: repoPolicy(readPath, managedPath, true),
			// Only reviewed code: pull requests and other branches have another ref,
			// and pull_request_target has the ref of main but another event.
			claims: map[string]any{"ref": "refs/heads/main", "event_name": []string{"push", "workflow_dispatch"}},
			// Long enough to wait for someone to approve an apply.
			ttl: "1h", maxTTL: "1h",
		})
		if !ok {
			return
		}
	} else if ownsWrite {
		// Managed secrets were turned off since it was last provisioned.
		if err := s.deleteAccess(writeRole, writePolicyNameFor(org, repo)); err != nil {
			logBaoError("removing write access of "+org+"/"+repo, err)
			http.Error(w, "failed to remove write access", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	resp := map[string]string{
		"status":      "provisioned",
		"repository":  fmt.Sprintf("%s/%s", org, repo),
		"role":        roleName,
		"policy":      policyName,
		"secret_path": fmt.Sprintf("secret/data/%s/*", readPath),
	}
	if managedPath != "" {
		resp["managed_secret_path"] = fmt.Sprintf("secret/data/%s/*", managedPath)
		resp["write_role"] = writeRole
		resp["write_policy"] = writePolicyNameFor(org, repo)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleDeprovision(w http.ResponseWriter, r *http.Request) {
	var req ProvisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	org, repo, err := parseRepo(req.RepoURL, s.allowedOrgs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	policyName := policyNameFor(org, repo)
	roleName := roleNameFor(org, repo)

	s.mu.Lock()
	defer s.mu.Unlock()
	isOwner := func(owner string) bool { return strings.EqualFold(owner, org+"/"+repo) }
	if !s.checkRoleOwner(w, roleName, isOwner) {
		return
	}
	// Also when managed secrets have since been turned off. The write role's name
	// may belong to another repository, whose access must stay.
	writeRole := writeRoleNameFor(org, repo)
	writeOwner, writeExists, ok := s.roleOwner(w, writeRole)
	if !ok {
		return
	}
	_, isManaged := s.managed[org]
	hasWrite := isOwner(writeOwner) || (isManaged && !writeExists)

	// Attempt both deletes even if one fails, to revoke as much access as possible.
	err = s.deleteAccess(roleName, policyName)
	if hasWrite {
		err = errors.Join(err, s.deleteAccess(writeRole, writePolicyNameFor(org, repo)))
	}
	if err != nil {
		logBaoError("deprovisioning "+org+"/"+repo, err)
		http.Error(w, "failed to deprovision repository", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":     "deprovisioned",
		"repository": fmt.Sprintf("%s/%s", org, repo),
	})
}

// access is a JWT role and the policy it grants.
type access struct {
	role, policy, hcl string
	claims            map[string]any // required in addition to the repository
	ttl, maxTTL       string
}

// putAccess upserts a repository's policy and role. If that fails, it writes an
// error response and returns false.
func (s *Server) putAccess(w http.ResponseWriter, org, repo string, a access) bool {
	if err := s.baoClient.Sys().PutPolicy(a.policy, a.hcl); err != nil {
		logBaoError("writing policy "+a.policy, err)
		http.Error(w, "failed to write policy", http.StatusInternalServerError)
		return false
	}

	claims := map[string]any{"repository": org + "/" + repo}
	maps.Copy(claims, a.claims)
	roleData := map[string]any{
		"role_type":       "jwt",
		"bound_audiences": []string{fmt.Sprintf("https://github.com/%s", org)},
		"bound_claims":    claims,
		"user_claim":      "repository",
		"token_policies":  []string{a.policy},
		"token_ttl":       a.ttl,
		"token_max_ttl":   a.maxTTL,
	}
	if _, err := s.baoClient.Logical().Write("auth/jwt/role/"+a.role, roleData); err != nil {
		logBaoError("writing role "+a.role, err)
		http.Error(w, "failed to write jwt role", http.StatusInternalServerError)
		return false
	}
	return true
}

// deleteAccess attempts both deletes even if one fails.
func (s *Server) deleteAccess(role, policy string) error {
	_, roleErr := s.baoClient.Logical().Delete("auth/jwt/role/" + role)
	return errors.Join(roleErr, s.baoClient.Sys().DeletePolicy(policy))
}

// checkRoleOwner reports whether roleName is unused or bound to a repository that
// same accepts. Otherwise it writes an error response. Distinct inputs can share a
// role name: OpenBao lowercases it, and "a-b/c" and "a/b-c" join identically.
func (s *Server) checkRoleOwner(w http.ResponseWriter, roleName string, same func(owner string) bool) bool {
	owner, exists, ok := s.roleOwner(w, roleName)
	if !ok {
		return false
	}
	if exists && !same(owner) {
		http.Error(w, fmt.Sprintf("role %q already belongs to repository %q", roleName, owner), http.StatusConflict)
		return false
	}
	return true
}

// roleOwner returns the repository a role is bound to, and whether the role
// exists. If it can't be read, it writes an error response and ok is false.
func (s *Server) roleOwner(w http.ResponseWriter, roleName string) (owner string, exists, ok bool) {
	role, err := s.baoClient.Logical().Read("auth/jwt/role/" + roleName)
	if err != nil {
		logBaoError("reading role "+roleName, err)
		http.Error(w, "failed to read jwt role", http.StatusInternalServerError)
		return "", false, false
	}
	if role == nil {
		return "", false, true
	}
	claims, _ := role.Data["bound_claims"].(map[string]any)
	owner, _ = claims["repository"].(string)
	return owner, true, true
}

// secretPaths returns the path under the KV mount that a repository can read, and
// the one it manages, if any. By default a repository only reads its own path.
// With managed secrets, workspace repository <tenant> also reads
// <captain org>/<tenant>, and writes it from main. And captain repository <env>.<tenant> reads
// <captain org>/<tenant>/<env> instead of its own path.
func secretPaths(org, repo string, managed map[string]string) (read, manage string, err error) {
	if captainOrg, ok := managed[org]; ok && validTenant.MatchString(repo) {
		manage = captainOrg + "/" + repo
	}
	for _, captainOrg := range managed {
		if org != captainOrg {
			continue
		}
		// Its own path could be a whole tenant's, so never fall back to that.
		env, tenant, _ := strings.Cut(repo, ".")
		if !validEnv.MatchString(env) || !validTenant.MatchString(tenant) {
			return "", "", fmt.Errorf("repository %q must be named <environment>.<tenant domain>, because %s has managed secrets", repo, org)
		}
		return org + "/" + tenant + "/" + env, "", nil
	}
	return org + "/" + repo, manage, nil
}

// repoPolicy returns the OpenBao policy for a repository. managedPath may be empty.
// OpenTofu's vault_kv_secret_v2 reads metadata on every refresh, including in
// pull requests, and writes it back when it updates a secret. Deleting metadata
// removes every version for good, so only admins can do that.
func repoPolicy(readPath, managedPath string, canWrite bool) string {
	hcl := fmt.Sprintf(`
path "secret/data/%s/*" {
  capabilities = ["read"]
}

path "secret/metadata/%s/*" {
  capabilities = ["list"]
}
`, readPath, readPath)
	if managedPath != "" {
		capabilities, metadata := `"read"`, `"read"`
		if canWrite {
			capabilities = `"create", "update", "read", "delete"`
			metadata = `"read", "update"`
		}
		hcl += fmt.Sprintf(`
path "secret/data/%s/*" {
  capabilities = [%s]
}

path "secret/metadata/%s/*" {
  capabilities = [%s]
}
`, managedPath, capabilities, managedPath, metadata)
	}
	return hcl
}

func policyNameFor(org, repo string) string {
	return strings.ToLower(fmt.Sprintf("ro-%s-%s", org, repo))
}

func roleNameFor(org, repo string) string {
	return fmt.Sprintf("github-%s-%s", org, repo)
}

func writePolicyNameFor(org, repo string) string {
	return strings.ToLower(fmt.Sprintf("rw-%s-%s", org, repo))
}

func writeRoleNameFor(org, repo string) string {
	return roleNameFor(org, repo) + "-write"
}

// provisionerPolicy returns the OpenBao policy the API needs to manage orgs.
func provisionerPolicy(orgs []string, managed map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by \"propolis policy\" for: %s\n", strings.Join(orgs, ", "))
	for _, org := range orgs {
		paths := []string{
			"sys/policies/acl/" + policyNameFor(org, "*"),
			"auth/jwt/role/" + roleNameFor(org, "*"), // covers write roles too
		}
		if _, ok := managed[org]; ok {
			paths = append(paths, "sys/policies/acl/"+writePolicyNameFor(org, "*"))
		}
		for _, path := range paths {
			fmt.Fprintf(&b, "\npath %q {\n  capabilities = [\"create\", \"update\", \"read\", \"delete\"]\n}\n", path)
		}
	}
	return b.String()
}

// logBaoError logs a failed OpenBao call, with a hint if it was denied.
func logBaoError(action string, err error) {
	log.Printf("error %s: %v", action, err)
	var respErr *bao.ResponseError
	if errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden {
		log.Print(`hint: the API's OpenBao policy may not cover this organization; "propolis policy" prints the one it needs`)
	}
}

func parseOrgs(raw string) ([]string, error) {
	var orgs []string
	for _, org := range strings.Split(raw, ",") {
		if org = strings.TrimSpace(org); org != "" {
			if !validOrg.MatchString(org) {
				return nil, fmt.Errorf("invalid organization name: %q", org)
			}
			orgs = append(orgs, org)
		}
	}
	if len(orgs) == 0 {
		return nil, errors.New("no organizations")
	}
	return orgs, nil
}

// parseManaged parses comma-separated <workspace org>:<captain org> pairs, and
// returns the organizations spelled as in allowedOrgs. Each organization can be
// in only one pair, so that no two workspaces can write the same path.
func parseManaged(raw string, allowedOrgs []string) (map[string]string, error) {
	managed := map[string]string{}
	seen := map[string]bool{}
	for _, pair := range strings.Split(raw, ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		orgs := strings.Split(pair, ":")
		if len(orgs) != 2 {
			return nil, fmt.Errorf("invalid pair %q (expected <workspace org>:<captain org>)", pair)
		}
		for i, org := range orgs {
			n := slices.IndexFunc(allowedOrgs, func(a string) bool { return strings.EqualFold(a, strings.TrimSpace(org)) })
			if n < 0 {
				return nil, fmt.Errorf("organization %q is not in ALLOWED_GITHUB_ORG", org)
			}
			orgs[i] = allowedOrgs[n]
			if seen[strings.ToLower(orgs[i])] {
				return nil, fmt.Errorf("organization %q is used more than once", orgs[i])
			}
			seen[strings.ToLower(orgs[i])] = true
		}
		managed[orgs[0]] = orgs[1]
	}
	return managed, nil
}

// parseRepo matches the organization case-insensitively, as GitHub does, and
// returns it spelled as configured: OIDC claims and secret paths are case-sensitive.
func parseRepo(raw string, allowedOrgs []string) (string, string, error) {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimSuffix(clean, ".git")
	clean = strings.TrimPrefix(clean, "https://")
	clean = strings.TrimPrefix(clean, "http://")
	clean = strings.TrimPrefix(clean, "git@github.com:")
	clean = strings.TrimPrefix(clean, "github.com/")

	parts := strings.Split(clean, "/")
	if len(parts) != 2 || !validSegment.MatchString(parts[0]) || !validSegment.MatchString(parts[1]) {
		return "", "", fmt.Errorf("invalid repository format: %q", raw)
	}
	if parts[1] == "." || parts[1] == ".." {
		return "", "", fmt.Errorf("invalid repository format: %q", raw)
	}
	for _, org := range allowedOrgs {
		if strings.EqualFold(parts[0], org) {
			return org, parts[1], nil
		}
	}
	return "", "", fmt.Errorf("organization %q is not allowed (expected one of %q)", parts[0], allowedOrgs)
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(auth), []byte(s.apiKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// manageTokenLifecycle keeps the client's token renewed, and logs in again only
// once the token can no longer be renewed (e.g. it is reaching its max TTL).
func manageTokenLifecycle(client *bao.Client, auth bao.AuthMethod, secret *bao.Secret) {
	for {
		watcher, err := client.NewLifetimeWatcher(&bao.LifetimeWatcherInput{Secret: secret})
		if err != nil {
			log.Printf("watcher init error: %v", err)
			time.Sleep(10 * time.Second)
		} else {
			go watcher.Start()
			// Only DoneCh ends the watch. RenewCh reports successful renewals
			// (the first one immediately), which need no action.
			err = <-watcher.DoneCh()
			watcher.Stop()
			log.Printf("token watcher stopped (%v), re-authenticating", err)
		}

		for {
			secret, err = client.Auth().Login(context.Background(), auth)
			if err == nil {
				break
			}
			log.Printf("approle login error: %v", err)
			time.Sleep(10 * time.Second)
		}
		// Bound the login rate if tokens come back already unrenewable.
		time.Sleep(time.Second)
	}
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("missing required env var: %s", k)
	}
	return v
}

func getEnv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
