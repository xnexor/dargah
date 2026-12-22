package certmgr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xnexor/dargah/internal/acme"
	"github.com/xnexor/dargah/internal/config"
)

// writeCertWithEnv installs a valid cert plus metadata naming the
// directory that issued it.
func writeCertWithEnv(t *testing.T, manager *Manager, cfg *config.Config, domain, directory string) {
	t.Helper()
	chain, _ := makeChain(t, domain, time.Now().Add(90*24*time.Hour))
	certPath, _ := manager.CertPaths(cfg, domain)
	os.MkdirAll(filepath.Dir(certPath), 0o700)
	os.WriteFile(certPath, chain, 0o644)
	meta, _ := json.Marshal(metadata{Domain: domain, DirectoryURL: directory})
	os.WriteFile(strings.TrimSuffix(certPath, ".crt")+".json", meta, 0o644)
}

func TestWrongEnvironmentNeedsReissueBothDirections(t *testing.T) {
	path, cfg := testConfig(t)
	manager := &Manager{ConfigPath: path}

	// Staging cert, production selected: wrong-env despite 90 days.
	writeCertWithEnv(t, manager, cfg, "app.example.test", acme.StagingDirectory)
	cfg.Certs.Production = true
	for _, st := range manager.Statuses(cfg) {
		if st.Domain == "app.example.test" {
			if st.Env != "staging" || st.State != "wrong-env" || !NeedsRenewal(st) {
				t.Errorf("staging cert under production: env=%s state=%s", st.Env, st.State)
			}
		}
	}

	// Production cert, staging selected (panel downgrade): wrong-env.
	writeCertWithEnv(t, manager, cfg, "app.example.test", acme.ProductionDirectory)
	cfg.Certs.Production = false
	for _, st := range manager.Statuses(cfg) {
		if st.Domain == "app.example.test" {
			if st.Env != "production" || st.State != "wrong-env" || !NeedsRenewal(st) {
				t.Errorf("production cert under staging: env=%s state=%s", st.Env, st.State)
			}
		}
	}

	// Matching environment: ok.
	writeCertWithEnv(t, manager, cfg, "app.example.test", acme.StagingDirectory)
	for _, st := range manager.Statuses(cfg) {
		if st.Domain == "app.example.test" && st.State != "ok" {
			t.Errorf("matching staging cert state=%s, want ok", st.State)
		}
	}
}

func TestLockReleasedWithoutDeletingFile(t *testing.T) {
	path, cfg := testConfig(t)
	manager := &Manager{ConfigPath: path}
	release, err := manager.acquireLock(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.acquireLock(cfg); err == nil {
		t.Fatal("concurrent lock succeeded")
	}
	release()
	// The lock file remains on disk; the next run must still work
	// (flock is released by the kernel, no manual cleanup).
	lockPath := filepath.Join(cfg.Certs.CertDir, ".cert.lock")
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("lock file should remain: %v", err)
	}
	release2, err := manager.acquireLock(cfg)
	if err != nil {
		t.Fatalf("lock after release failed: %v", err)
	}
	release2()
}

func TestHTTPSolverRejectsPathToken(t *testing.T) {
	webroot := t.TempDir()
	solver := &httpSolver{webroot: webroot}
	for _, token := range []string{"../evil", "a/b", "..", "a b", "a.b", ""} {
		if err := solver.Present("app.example.test", token, "x"); err == nil {
			t.Errorf("token %q accepted", token)
		}
		if err := solver.Cleanup("app.example.test", token, "x"); err == nil {
			t.Errorf("cleanup token %q accepted", token)
		}
	}
	entries, _ := filepath.Glob(filepath.Join(webroot, "*"))
	if len(entries) != 0 {
		t.Errorf("files written for rejected tokens: %v", entries)
	}
	if err := solver.Present("app.example.test", "abc-DEF_123", "x"); err != nil {
		t.Errorf("valid token rejected: %v", err)
	}
}

func TestServiceURLValidation(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://acme-v02.api.letsencrypt.org/directory", true},
		{"https://api.cloudflare.com/client/v4", true},
		{"http://localhost:14000/dir", true},
		{"http://127.0.0.1:18090", true},
		{"http://[::1]:14000/dir", true},
		{"http://acme.example.com/directory", false},
		{"http://api.cloudflare.com/client/v4", false},
		{"ftp://localhost/x", false},
		{"not a url", false},
	} {
		if got := config.ValidServiceURL(tc.url); got != tc.ok {
			t.Errorf("ValidServiceURL(%q) = %v, want %v", tc.url, got, tc.ok)
		}
	}
	// Config-level rejection too.
	_, cfg := testConfig(t)
	cfg.Certs.DirectoryURL = "http://acme.example.com/directory"
	if err := cfg.Validate(); err == nil {
		t.Error("http directory URL accepted in config")
	}
	cfg.Certs.DirectoryURL = ""
	cfg.Certs.CloudflareAPIBase = "http://api.example.com"
	if err := cfg.Validate(); err == nil {
		t.Error("http cloudflare base accepted in config")
	}
}

func TestWildcardTargetsAndHTTPRejection(t *testing.T) {
	path, cfg := testConfig(t)
	cfg.FakeSite.Domain = "*.example.test"
	cfg.HTTPServices = []config.HTTPService{
		{Name: "wild", Domain: "*.example.test", Path: "/w", BackendURL: "http://127.0.0.1:18082"},
		{Name: "app", Domain: "app.example.test", Path: "/a", BackendURL: "http://127.0.0.1:18081"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("wildcard config rejected: %v", err)
	}
	manager := &Manager{ConfigPath: path, Opts: Options{Method: "http", Webroot: t.TempDir()}}
	if _, err := manager.solver(cfg, "*.example.test"); err == nil {
		t.Error("http-01 solver accepted wildcard")
	}
	targets := Targets(cfg)
	found := false
	for _, target := range targets {
		if target.Domain == "*.example.test" {
			found = true
		}
	}
	if !found {
		t.Errorf("wildcard target missing: %v", targets)
	}
}
