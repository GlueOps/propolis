package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

func testClient(t *testing.T, h http.HandlerFunc) *bao.Client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	cfg := bao.DefaultConfig()
	cfg.Address = ts.URL
	cfg.MaxRetries = 0
	c, err := bao.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken("test")
	return c
}

type countingAuth struct{ logins atomic.Int32 }

func testSecret() *bao.Secret {
	return &bao.Secret{Auth: &bao.SecretAuth{ClientToken: "test", Renewable: true, LeaseDuration: 3600}}
}

func (a *countingAuth) Login(context.Context, *bao.Client) (*bao.Secret, error) {
	a.logins.Add(1)
	return testSecret(), nil
}

func TestSuccessfulRenewalDoesNotLogin(t *testing.T) {
	var renewals atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		renewals.Add(1)
		w.Write([]byte(`{"auth":{"client_token":"test","renewable":true,"lease_duration":3600}}`))
	})
	auth := &countingAuth{}
	go manageTokenLifecycle(c, auth, testSecret())
	time.Sleep(500 * time.Millisecond)
	if renewals.Load() != 1 || auth.logins.Load() != 0 {
		t.Fatalf("got %d renewals and %d logins, want 1 and 0", renewals.Load(), auth.logins.Load())
	}
}

func TestDeprovisionReportsFailure(t *testing.T) {
	for _, tc := range []struct {
		name, failPath string
		want           int
	}{
		{"success", "", 200},
		{"role delete fails", "/auth/jwt/role/", 500},
		{"policy delete fails", "/sys/policies/acl/", 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				calls.Add(1)
				if tc.failPath != "" && strings.Contains(r.URL.Path, tc.failPath) {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			s := &Server{baoClient: c, allowedOrgs: []string{"GlueOps"}}
			w := httptest.NewRecorder()
			s.handleDeprovision(w, httptest.NewRequest("DELETE", "/v1/repos", strings.NewReader(`{"repo_url":"GlueOps/example"}`)))
			if w.Code != tc.want || calls.Load() != 2 {
				t.Fatalf("got status %d after %d deletes, want %d after 2", w.Code, calls.Load(), tc.want)
			}
		})
	}
}

func TestParseRepo(t *testing.T) {
	for raw, ok := range map[string]bool{
		"GlueOps/example":                        true,
		"https://github.com/GlueOps/example.git": true,
		"git@github.com:GlueOps/example.git":     true,
		"GlueOps/.github":                        true,
		"GlueOps/.":                              false,
		"GlueOps/..":                             false,
		"Second/example":                         true,
		"Other/example":                          false,
	} {
		if _, _, err := parseRepo(raw, []string{"GlueOps", "Second"}); (err == nil) != ok {
			t.Errorf("parseRepo(%q) error = %v, want ok = %v", raw, err, ok)
		}
	}
}

func TestParseOrgs(t *testing.T) {
	if got := parseOrgs(" GlueOps, ,Second,"); !slices.Equal(got, []string{"GlueOps", "Second"}) {
		t.Fatalf("got %q", got)
	}
	if org, _, err := parseRepo("glueops/example", []string{"GlueOps"}); err != nil || org != "GlueOps" {
		t.Fatalf("got org %q, error %v; want configured casing", org, err)
	}
}

func TestRoleOwnership(t *testing.T) {
	for _, tc := range []struct {
		method, repo, owner string
		want                int
	}{
		{"POST", "GlueOps/example", "GlueOps/example", 200},
		{"POST", "glueops/example", "GlueOps/example", 200},
		{"POST", "GlueOps/Example", "GlueOps/example", 409},
		{"DELETE", "GlueOps/Example", "GlueOps/example", 200},
		{"POST", "GlueOps/x-y", "GlueOps-x/y", 409},
		{"DELETE", "GlueOps/x-y", "GlueOps-x/y", 409},
	} {
		t.Run(tc.method+" "+tc.repo, func(t *testing.T) {
			var writes atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					fmt.Fprintf(w, `{"data":{"bound_claims":{"repository":%q}}}`, tc.owner)
					return
				}
				writes.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
			s := &Server{baoClient: c, allowedOrgs: []string{"GlueOps", "GlueOps-x"}}
			h := s.handleProvision
			if tc.method == "DELETE" {
				h = s.handleDeprovision
			}
			w := httptest.NewRecorder()
			h(w, httptest.NewRequest(tc.method, "/v1/repos", strings.NewReader(fmt.Sprintf(`{"repo_url":%q}`, tc.repo))))
			wantWrites := int32(2)
			if tc.want != 200 {
				wantWrites = 0
			}
			if w.Code != tc.want || writes.Load() != wantWrites {
				t.Fatalf("got status %d and %d writes, want %d and %d: %s", w.Code, writes.Load(), tc.want, wantWrites, w.Body)
			}
		})
	}
}
