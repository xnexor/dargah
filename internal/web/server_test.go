package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/xnexor/dargah/internal/apply"
	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/config"
)

type panelFixture struct {
	server     *Server
	handler    http.Handler
	configPath string
	streamPath string
	httpPath   string
	calls      []string
	outcomes   []error
	cookie     *http.Cookie
	remoteAddr string
	headers    map[string]string
}

func newFixture(t *testing.T) *panelFixture {
	t.Helper()
	dir := t.TempDir()
	f := &panelFixture{
		configPath: filepath.Join(dir, "dargah.json"),
		streamPath: filepath.Join(dir, "out", "stream.conf"),
		httpPath:   filepath.Join(dir, "out", "gateway.conf"),
	}
	cfg := config.Default()
	hash, err := auth.HashPassword("panel-password")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := auth.NewSessionSecret()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Panel.PasswordHash = hash
	cfg.Panel.SessionSecret = secret
	certPath := filepath.Join(dir, "fake.pem")
	keyPath := filepath.Join(dir, "fake.key")
	for _, path := range []string{certPath, keyPath} {
		if err := os.WriteFile(path, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.FakeSite.Cert = certPath
	cfg.FakeSite.Key = keyPath
	cfg.Nginx.StreamConfPath = f.streamPath
	cfg.Nginx.HTTPConfPath = f.httpPath
	cfg.Nginx.BackupDir = filepath.Join(dir, "out", "backups")
	if err := cfg.Save(f.configPath); err != nil {
		t.Fatal(err)
	}
	f.server = NewServer(f.configPath)
	f.server.Applier = &apply.Applier{
		TestCommand:   []string{"nginx", "-t", "-q"},
		ReloadCommand: []string{"nginx", "-s", "reload"},
		BackupDir:     cfg.Nginx.BackupDir,
		Run: func(name string, args ...string) (string, error) {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			if len(f.outcomes) == 0 {
				return "", nil
			}
			err := f.outcomes[0]
			f.outcomes = f.outcomes[1:]
			if err != nil {
				return "simulated nginx failure", err
			}
			return "", nil
		},
	}
	f.server.Checker = func(host string, port int) bool { return true }
	f.handler = f.server.Handler()
	return f
}

func (f *panelFixture) request(method, path string, form url.Values) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.RemoteAddr = f.remoteAddr
	if req.RemoteAddr == "" {
		req.RemoteAddr = "127.0.0.1:12345"
	}
	for name, value := range f.headers {
		req.Header.Set(name, value)
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookie {
			if cookie.Value == "" {
				f.cookie = nil
			} else {
				f.cookie = cookie
			}
		}
	}
	return rec
}

func (f *panelFixture) login(t *testing.T) {
	t.Helper()
	rec := f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"panel-password"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if f.cookie == nil || !f.cookie.HttpOnly {
		t.Fatal("session cookie missing or not HttpOnly")
	}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (f *panelFixture) csrf(t *testing.T) string {
	t.Helper()
	rec := f.request(http.MethodGet, "/dargah/", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", rec.Code)
	}
	match := csrfRe.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatal("csrf token not found on dashboard")
	}
	return match[1]
}

func TestUnauthenticatedRedirectsToLogin(t *testing.T) {
	f := newFixture(t)
	rec := f.request(http.MethodGet, "/dargah/", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/dargah/login" {
		t.Fatalf("status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = f.request(http.MethodGet, "/dargah/healthz", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}
}

func TestWrongPasswordRejected(t *testing.T) {
	f := newFixture(t)
	rec := f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"nope"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestFullFlowAddApplyDelete(t *testing.T) {
	f := newFixture(t)
	f.login(t)

	rec := f.request(http.MethodPost, "/dargah/routes/add", url.Values{
		"csrf":         {f.csrf(t)},
		"name":         {"ریلیتی"},
		"sni":          {"Example.COM"},
		"backend_host": {"127.0.0.1"},
		"backend_port": {"10443"},
		"enabled":      {"1"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("add route status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = f.request(http.MethodGet, "/dargah/?check=1", nil)
	body := rec.Body.String()
	for _, want := range []string{"example.com", "127.0.0.1:10443", "Reachable", "Unapplied changes", `lang="en" dir="ltr"`} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}

	rec = f.request(http.MethodPost, "/dargah/apply", url.Values{"csrf": {f.csrf(t)}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("apply status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Join(f.calls, "|") != "nginx -t -q|nginx -s reload" {
		t.Fatalf("nginx calls = %v", f.calls)
	}
	stream, err := os.ReadFile(f.streamPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stream), "example.com 127.0.0.1:10443;") {
		t.Fatalf("applied stream config missing route\n%s", stream)
	}

	rec = f.request(http.MethodPost, "/dargah/routes/delete", url.Values{
		"csrf": {f.csrf(t)},
		"sni":  {"example.com"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("delete route status=%d", rec.Code)
	}
	cfg, err := config.Load(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SNIRoutes) != 0 {
		t.Fatalf("route not deleted: %+v", cfg.SNIRoutes)
	}
}

func TestServiceAddAndDelete(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	rec := f.request(http.MethodPost, "/dargah/services/add", url.Values{
		"csrf":        {f.csrf(t)},
		"name":        {"اشتراک"},
		"domain":      {"sub.example.com"},
		"path":        {"/sub"},
		"backend_url": {"http://127.0.0.1:2096"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("add service status=%d body=%s", rec.Code, rec.Body.String())
	}
	cfg, err := config.Load(f.configPath)
	if err != nil || len(cfg.HTTPServices) != 1 {
		t.Fatalf("service not saved: %+v %v", cfg, err)
	}
	rec = f.request(http.MethodPost, "/dargah/services/delete", url.Values{
		"csrf":   {f.csrf(t)},
		"domain": {"sub.example.com"},
		"path":   {"/sub"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("delete service status=%d", rec.Code)
	}
	cfg, _ = config.Load(f.configPath)
	if len(cfg.HTTPServices) != 0 {
		t.Fatalf("service not deleted: %+v", cfg.HTTPServices)
	}
}

func TestCSRFRequiredForChanges(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	rec := f.request(http.MethodPost, "/dargah/routes/add", url.Values{
		"sni": {"example.com"}, "backend_host": {"127.0.0.1"}, "backend_port": {"10443"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	cfg, _ := config.Load(f.configPath)
	if len(cfg.SNIRoutes) != 0 {
		t.Fatal("route saved without CSRF token")
	}
}

func TestInvalidRouteRejectedAndNotSaved(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	rec := f.request(http.MethodPost, "/dargah/routes/add", url.Values{
		"csrf":         {f.csrf(t)},
		"sni":          {"example.com; } evil {"},
		"backend_host": {"127.0.0.1"},
		"backend_port": {"10443"},
		"enabled":      {"1"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	cfg, _ := config.Load(f.configPath)
	if len(cfg.SNIRoutes) != 0 {
		t.Fatal("invalid route saved")
	}
}

func TestFailedApplyKeepsOldConfig(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Dir(f.streamPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.streamPath, []byte("old stream\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.httpPath, []byte("old gateway\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.outcomes = []error{errors.New("syntax error")}
	f.login(t)
	rec := f.request(http.MethodPost, "/dargah/apply", url.Values{"csrf": {f.csrf(t)}})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body=%s", rec.Code, rec.Body.String())
	}
	stream, _ := os.ReadFile(f.streamPath)
	if string(stream) != "old stream\n" {
		t.Fatalf("stream config not rolled back: %q", stream)
	}
}

func TestLoginLockout(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 5; i++ {
		f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"wrong"}})
	}
	rec := f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"panel-password"}})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
}

func TestPanelLockedWithoutPassword(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "dargah.json")
	if err := config.Default().Save(configPath); err != nil {
		t.Fatal(err)
	}
	handler := NewServer(configPath).Handler()
	req := httptest.NewRequest(http.MethodPost, "/dargah/login", strings.NewReader("password=whatever"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestLoginLockoutBehindNginxUsesForwardedIP(t *testing.T) {
	f := newFixture(t)
	// Panel behind nginx: every direct connection is loopback, the real
	// client arrives in X-Forwarded-For.
	f.remoteAddr = "127.0.0.1:12345"
	f.headers = map[string]string{"X-Forwarded-For": "203.0.113.10"}
	for i := 0; i < 5; i++ {
		f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"wrong"}})
	}
	rec := f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"panel-password"}})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker IP not locked out: status = %d", rec.Code)
	}
	// A different client behind the same nginx must not be locked out.
	f.headers = map[string]string{"X-Forwarded-For": "198.51.100.7"}
	rec = f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"panel-password"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unrelated client locked out behind nginx: status = %d", rec.Code)
	}
}

func TestLoginLockoutIgnoresSpoofedForwardedIP(t *testing.T) {
	f := newFixture(t)
	// Direct (non-loopback) connection: forwarded headers are
	// attacker-controlled and must not reset the lockout identity.
	f.remoteAddr = "203.0.113.99:12345"
	for i := 0; i < 5; i++ {
		f.headers = map[string]string{"X-Forwarded-For": "198.51.100." + string(rune('1'+i))}
		f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"wrong"}})
	}
	f.headers = map[string]string{"X-Forwarded-For": "198.51.100.200"}
	rec := f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"panel-password"}})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Forwarded-For dodged the lockout: status = %d", rec.Code)
	}
}

func TestLoginFailuresArePruned(t *testing.T) {
	f := newFixture(t)
	now := f.server.now()
	f.server.failures = map[string][]time.Time{
		"192.0.2.1": {now.Add(-time.Hour)},
		"192.0.2.2": {now.Add(-time.Minute)},
	}
	f.request(http.MethodPost, "/dargah/login", url.Values{"password": {"wrong"}})
	if _, ok := f.server.failures["192.0.2.1"]; ok {
		t.Fatal("expired lockout entry was not pruned")
	}
	if _, ok := f.server.failures["192.0.2.2"]; !ok {
		t.Fatal("recent lockout entry was pruned too early")
	}
}

func TestApplyBlockedWithoutCertificate(t *testing.T) {
	f := newFixture(t)
	// Remove the fake-site certificate again: panel must still work,
	// but apply stops before backup/write with a clear message.
	cfg, err := config.Load(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.FakeSite.Cert, cfg.FakeSite.Key = "", ""
	if err := cfg.Save(f.configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(f.streamPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.streamPath, []byte("old stream\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.login(t)
	rec := f.request(http.MethodPost, "/dargah/apply", url.Values{"csrf": {f.csrf(t)}})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "fake_site") {
		t.Fatalf("message does not name the missing certificate section: %s", rec.Body.String())
	}
	if len(f.calls) != 0 {
		t.Fatalf("nginx commands ran despite missing certificate: %v", f.calls)
	}
	stream, _ := os.ReadFile(f.streamPath)
	if string(stream) != "old stream\n" {
		t.Fatalf("config file changed despite blocked apply: %q", stream)
	}
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(f.streamPath), "backups", "*.bak"))
	if len(backups) != 0 {
		t.Fatalf("backups were taken despite blocked apply: %v", backups)
	}
}
