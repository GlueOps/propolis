package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/joho/godotenv"
	"github.com/openbao/openbao/api/auth/approle/v2"
	bao "github.com/openbao/openbao/api/v2"
)

var validSegment = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

type ProvisionRequest struct {
	RepoURL string `json:"repo_url"` // e.g. "https://github.com/GlueOps/example.git" or "GlueOps/example"
}

type Server struct {
	baoClient   *bao.Client
	apiKey      string
	allowedOrgs []string
	mu          sync.Mutex // makes the role ownership check and the writes after it atomic
}

func main() {
	baoAddr := mustEnv("OPENBAO_ADDR")
	roleID := mustEnv("OPENBAO_ROLE_ID")
	secretID := mustEnv("OPENBAO_SECRET_ID")
	apiKey := mustEnv("PROVISIONER_API_KEY")
	allowedOrgs := parseOrgs(getEnv("ALLOWED_GITHUB_ORG", "GlueOps")) // comma-separated
	if len(allowedOrgs) == 0 {
		log.Fatal("ALLOWED_GITHUB_ORG contains no organizations")
	}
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

	policyName := strings.ToLower(fmt.Sprintf("ro-%s-%s", org, repo))
	roleName := fmt.Sprintf("github-%s-%s", org, repo)

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRoleOwner(w, roleName, func(owner string) bool { return owner == org+"/"+repo }) {
		return
	}

	// 1. Upsert read-only KV v2 policy
	hcl := fmt.Sprintf(`
path "secret/data/%s/%s/*" {
  capabilities = ["read"]
}

path "secret/metadata/%s/%s/*" {
  capabilities = ["list"]
}
`, org, repo, org, repo)

	if err := s.baoClient.Sys().PutPolicy(policyName, hcl); err != nil {
		log.Printf("error writing policy %s: %v", policyName, err)
		http.Error(w, "failed to write policy", http.StatusInternalServerError)
		return
	}

	// 2. Upsert GitHub OIDC JWT role
	roleData := map[string]any{
		"role_type":       "jwt",
		"bound_audiences": []string{fmt.Sprintf("https://github.com/%s", org)},
		"bound_claims": map[string]any{
			"repository": fmt.Sprintf("%s/%s", org, repo),
		},
		"user_claim":     "repository",
		"token_policies": []string{policyName},
		"token_ttl":      "15m",
		"token_max_ttl":  "30m",
	}

	if _, err := s.baoClient.Logical().Write(fmt.Sprintf("auth/jwt/role/%s", roleName), roleData); err != nil {
		log.Printf("error writing role %s: %v", roleName, err)
		http.Error(w, "failed to write jwt role", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":      "provisioned",
		"repository":  fmt.Sprintf("%s/%s", org, repo),
		"role":        roleName,
		"policy":      policyName,
		"secret_path": fmt.Sprintf("secret/data/%s/%s/*", org, repo),
	})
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

	policyName := strings.ToLower(fmt.Sprintf("ro-%s-%s", org, repo))
	roleName := fmt.Sprintf("github-%s-%s", org, repo)

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRoleOwner(w, roleName, func(owner string) bool { return strings.EqualFold(owner, org+"/"+repo) }) {
		return
	}

	// Attempt both deletes even if one fails, to revoke as much access as possible.
	_, roleErr := s.baoClient.Logical().Delete(fmt.Sprintf("auth/jwt/role/%s", roleName))
	policyErr := s.baoClient.Sys().DeletePolicy(policyName)
	if err := errors.Join(roleErr, policyErr); err != nil {
		log.Printf("error deprovisioning %s/%s: %v", org, repo, err)
		http.Error(w, "failed to deprovision repository", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":     "deprovisioned",
		"repository": fmt.Sprintf("%s/%s", org, repo),
	})
}

// checkRoleOwner reports whether roleName is unused or bound to a repository that
// same accepts. Otherwise it writes an error response. Distinct inputs can share a
// role name: OpenBao lowercases it, and "a-b/c" and "a/b-c" join identically.
func (s *Server) checkRoleOwner(w http.ResponseWriter, roleName string, same func(owner string) bool) bool {
	role, err := s.baoClient.Logical().Read(fmt.Sprintf("auth/jwt/role/%s", roleName))
	if err != nil {
		log.Printf("error reading role %s: %v", roleName, err)
		http.Error(w, "failed to read jwt role", http.StatusInternalServerError)
		return false
	}
	if role == nil {
		return true
	}
	claims, _ := role.Data["bound_claims"].(map[string]any)
	owner, _ := claims["repository"].(string)
	if !same(owner) {
		http.Error(w, fmt.Sprintf("role %q already belongs to repository %q", roleName, owner), http.StatusConflict)
		return false
	}
	return true
}

func parseOrgs(raw string) []string {
	var orgs []string
	for _, org := range strings.Split(raw, ",") {
		if org = strings.TrimSpace(org); org != "" {
			orgs = append(orgs, org)
		}
	}
	return orgs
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
	_ = godotenv.Load()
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
