package certmgr

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xnexor/dargah/internal/config"
)

// makeChain builds a leaf+intermediate chain for domain.
func makeChain(t *testing.T, domain string, notAfter time.Time) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	return chain, leafKey
}

func TestValidateChain(t *testing.T) {
	now := time.Now()
	chain, key := makeChain(t, "app.example.test", now.Add(90*24*time.Hour))
	if err := ValidateChain(chain, key, "app.example.test", now); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	if err := ValidateChain(chain, key, "other.example.test", now); err == nil {
		t.Fatal("wrong-domain chain accepted")
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := ValidateChain(chain, otherKey, "app.example.test", now); err == nil {
		t.Fatal("mismatched key accepted")
	}
	expired, expiredKey := makeChain(t, "app.example.test", now.Add(-time.Hour))
	if err := ValidateChain(expired, expiredKey, "app.example.test", now); err == nil {
		t.Fatal("expired chain accepted")
	}
	if err := ValidateChain([]byte("not pem"), key, "app.example.test", now); err == nil {
		t.Fatal("garbage chain accepted")
	}
}

func testConfig(t *testing.T) (string, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.FakeSite.Domain = "fake.example.test"
	cfg.HTTPServices = []config.HTTPService{
		{Name: "a", Domain: "app.example.test", Path: "/a", BackendURL: "http://127.0.0.1:18081"},
		{Name: "b", Domain: "app.example.test", Path: "/b", BackendURL: "http://127.0.0.1:18082"},
	}
	cfg.Certs.CertDir = filepath.Join(dir, "certs")
	path := filepath.Join(dir, "dargah.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	return path, cfg
}

func TestTargetsAndStatuses(t *testing.T) {
	path, cfg := testConfig(t)
	manager := &Manager{ConfigPath: path}
	targets := Targets(cfg)
	if len(targets) != 2 {
		t.Fatalf("targets = %v, want fake + app (deduped)", targets)
	}
	for _, st := range manager.Statuses(cfg) {
		if st.State != "missing" || !NeedsRenewal(st) {
			t.Errorf("%s state = %s, want missing/needs renewal", st.Domain, st.State)
		}
	}
	// Install a cert expiring in 10 days: expiring. 90 days: ok.
	for _, tc := range []struct {
		days  int
		state string
	}{
		{10, "expiring"},
		{90, "ok"},
		{-1, "expired"},
	} {
		chain, _ := makeChain(t, "app.example.test", time.Now().Add(time.Duration(tc.days)*24*time.Hour))
		certPath, _ := manager.CertPaths(cfg, "app.example.test")
		os.MkdirAll(filepath.Dir(certPath), 0o700)
		os.WriteFile(certPath, chain, 0o644)
		for _, st := range manager.Statuses(cfg) {
			if st.Domain == "app.example.test" && st.State != tc.state {
				t.Errorf("days=%d state=%s want %s", tc.days, st.State, tc.state)
			}
		}
	}
}

func TestLockContention(t *testing.T) {
	path, cfg := testConfig(t)
	manager := &Manager{ConfigPath: path}
	release, err := manager.acquireLock(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.acquireLock(cfg); err == nil {
		t.Fatal("second lock acquisition succeeded")
	}
	release()
	release2, err := manager.acquireLock(cfg)
	if err != nil {
		t.Fatal(err)
	}
	release2()
}

func TestCloudflareTokenFilePermissions(t *testing.T) {
	path, cfg := testConfig(t)
	manager := &Manager{ConfigPath: path}
	tokenPath := filepath.Join(filepath.Dir(path), "cloudflare.token")
	os.WriteFile(tokenPath, []byte("secret-token\n"), 0o644)
	if _, err := manager.cloudflareToken(cfg); err == nil {
		t.Fatal("world-readable token file accepted")
	}
	os.Chmod(tokenPath, 0o600)
	token, err := manager.cloudflareToken(cfg)
	if err != nil || token != "secret-token" {
		t.Fatalf("token = %q err=%v", token, err)
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "env-token")
	token, _ = manager.cloudflareToken(cfg)
	if token != "env-token" {
		t.Fatalf("env token not preferred: %q", token)
	}
}

func TestCloudflareSolverCreatesAndDeletesTXT(t *testing.T) {
	var created, deleted bool
	var createdName, createdContent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("missing bearer token")
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones"):
			name := r.URL.Query().Get("name")
			if name == "example.test" {
				json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]string{{"id": "zone1", "name": "example.test"}},
				})
			} else {
				json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
			}
		case r.Method == http.MethodPost:
			created = true
			var payload map[string]any
			json.NewDecoder(r.Body).Decode(&payload)
			createdName, _ = payload["name"].(string)
			createdContent, _ = payload["content"].(string)
			json.NewEncoder(w).Encode(map[string]any{
				"success": true, "result": map[string]string{"id": "rec1"},
			})
		case r.Method == http.MethodDelete:
			deleted = true
			if !strings.HasSuffix(r.URL.Path, "/dns_records/rec1") {
				t.Errorf("delete path = %s", r.URL.Path)
			}
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": "rec1"}})
		}
	}))
	defer server.Close()
	solver := &cloudflareSolver{apiBase: server.URL, token: "test-token"}
	if err := solver.Present("app.example.test", "tok", "tok.thumb"); err != nil {
		t.Fatal(err)
	}
	if !created || createdName != "_acme-challenge.app.example.test" || createdContent == "" {
		t.Fatalf("TXT not created correctly: name=%q content=%q", createdName, createdContent)
	}
	if err := solver.Cleanup("app.example.test", "tok", "tok.thumb"); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("TXT record not deleted in cleanup")
	}
}

func TestHTTPSolverWebroot(t *testing.T) {
	webroot := t.TempDir()
	solver := &httpSolver{webroot: webroot}
	if err := solver.Present("app.example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(webroot, ".well-known/acme-challenge/tok123"))
	if err != nil || string(data) != "tok123.thumb" {
		t.Fatalf("challenge file = %q err=%v", data, err)
	}
	if err := solver.Cleanup("app.example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(webroot, ".well-known/acme-challenge/tok123")); !os.IsNotExist(err) {
		t.Fatal("challenge file not cleaned up")
	}
}

// TestInstallCertRollbackOnApplyFailure: a new cert that makes
// nginx -t fail must leave the previous cert/key/config in place.
func TestInstallCertRollbackOnApplyFailure(t *testing.T) {
	path, cfg := testConfig(t)
	dir := filepath.Dir(path)
	cfg.Nginx.StreamConfPath = filepath.Join(dir, "stream.conf")
	cfg.Nginx.HTTPConfPath = filepath.Join(dir, "gateway.conf")
	cfg.Nginx.BackupDir = filepath.Join(dir, "backups")
	cfg.Nginx.TestCommand = []string{"false"} // nginx -t always fails
	cfg.Nginx.ReloadCommand = []string{"true"}
	// Fake site needs a cert too or apply blockers stop earlier; give
	// it the old app cert files.
	oldChain, oldKey := makeChain(t, "app.example.test", time.Now().Add(90*24*time.Hour))
	manager := &Manager{ConfigPath: path, Opts: Options{Stdout: &bytes.Buffer{}}}
	certPath, keyPath := manager.CertPaths(cfg, "app.example.test")
	os.MkdirAll(filepath.Dir(certPath), 0o700)
	os.WriteFile(certPath, oldChain, 0o644)
	keyDER, _ := x509.MarshalECPrivateKey(oldKey)
	oldKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	os.WriteFile(keyPath, oldKeyPEM, 0o600)
	fakeCert, fakeKey := manager.CertPaths(cfg, "fake.example.test")
	os.WriteFile(fakeCert, oldChain, 0o644)
	os.WriteFile(fakeKey, oldKeyPEM, 0o600)
	cfg.FakeSite.Cert, cfg.FakeSite.Key = fakeCert, fakeKey
	for i := range cfg.HTTPServices {
		cfg.HTTPServices[i].Cert, cfg.HTTPServices[i].Key = certPath, keyPath
	}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	configBefore, _ := os.ReadFile(path)

	newChain, newKey := makeChain(t, "app.example.test", time.Now().Add(90*24*time.Hour))
	newKeyDER, _ := x509.MarshalECPrivateKey(newKey)
	newKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: newKeyDER})
	target := Target{Domain: "app.example.test", Kind: "http_service"}
	rollback, err := manager.installCert(cfg, target, newChain, newKeyPEM, metadata{Domain: target.Domain})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.applyNginx(cfg); err == nil {
		t.Fatal("expected apply failure")
	}
	rollback()
	gotCert, _ := os.ReadFile(certPath)
	if !bytes.Equal(gotCert, oldChain) {
		t.Error("cert not rolled back")
	}
	gotKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(gotKey, oldKeyPEM) {
		t.Error("key not rolled back")
	}
	gotConfig, _ := os.ReadFile(path)
	if !bytes.Equal(gotConfig, configBefore) {
		t.Error("config not rolled back")
	}
	backups, _ := filepath.Glob(certPath + ".*.bak")
	if len(backups) != 1 {
		t.Errorf("expected 1 timestamped cert backup, got %v", backups)
	}
}
