package setup

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/config"
)

type harness struct {
	dest    string
	out     *bytes.Buffer
	env     map[string]string
	secrets []string
	certErr error
	// checkedPorts records installer preflight port checks. The
	// injected checker always reports free, so setup tests never
	// depend on real ports (CI runners may already serve 443).
	checkedPorts []int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dest := t.TempDir()
	nginxConfDir := filepath.Join(dest, "etc", "nginx")
	if err := os.MkdirAll(nginxConfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "user www-data;\npid /run/nginx.pid;\nevents {}\nhttp {\n    include mime.types;\n}\n"
	if err := os.WriteFile(filepath.Join(nginxConfDir, "nginx.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	return &harness{dest: dest, out: &bytes.Buffer{}, env: map[string]string{}}
}

func (h *harness) options(t *testing.T) Options {
	t.Helper()
	// Fake nginx binary for install preflight's LookPath; all actual
	// command execution goes through the injected Runner.
	binDir := t.TempDir()
	nginxBin := filepath.Join(binDir, "nginx")
	if err := os.WriteFile(nginxBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "dargah")
	if err := os.WriteFile(exe, []byte("fake binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	osRelease := filepath.Join(binDir, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return Options{
		DestDir:       h.dest,
		NginxBin:      nginxBin,
		NginxConf:     filepath.Join(h.dest, "etc", "nginx", "nginx.conf"),
		Executable:    exe,
		OSReleasePath: osRelease,
		Stdout:        h.out,
		Stdin:         strings.NewReader(""),
		EUID:          func() int { return 0 },
		Getenv:        func(k string) string { return h.env[k] },
		Runner: func(name string, args ...string) (string, error) {
			if len(args) > 0 && args[0] == "-V" {
				return "nginx version: nginx/1.28.3\nconfigure arguments: --with-stream=dynamic --with-stream_ssl_preread_module --with-http_ssl_module", nil
			}
			return "", nil
		},
		ReadSecret: func(prompt string) (string, error) {
			if len(h.secrets) == 0 {
				return "", fmt.Errorf("no more secrets queued")
			}
			s := h.secrets[0]
			h.secrets = h.secrets[1:]
			return s, nil
		},
		CertIssue: func(configPath string) error {
			if h.certErr != nil {
				return h.certErr
			}
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			certDir := cfg.Certs.CertDir
			if err := os.MkdirAll(certDir, 0o700); err != nil {
				return err
			}
			write := func(domain string) (string, string) {
				crt := filepath.Join(certDir, domain+".crt")
				key := filepath.Join(certDir, domain+".key")
				os.WriteFile(crt, []byte("cert"), 0o644)
				os.WriteFile(key, []byte("key"), 0o600)
				return crt, key
			}
			cfg.FakeSite.Cert, cfg.FakeSite.Key = write(cfg.FakeSite.Domain)
			for i, s := range cfg.HTTPServices {
				cfg.HTTPServices[i].Cert, cfg.HTTPServices[i].Key = write(s.Domain)
			}
			return cfg.Save(configPath)
		},
		HealthCheck: func() error { return nil },
		PortChecker: func(addr string, port int) error {
			h.checkedPorts = append(h.checkedPorts, port)
			return nil
		},
	}
}

func (h *harness) config(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join(h.dest, "etc", "dargah", "dargah.json"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSetupNonInteractiveFresh(t *testing.T) {
	h := newHarness(t)
	h.env["DARGAH_PANEL_PASSWORD"] = "correct horse battery"
	h.env["CLOUDFLARE_API_TOKEN"] = "cf-token-secret"
	opts := h.options(t)
	opts.NonInteractive = true
	opts.Yes = true
	opts.FakeDomain = "www.example.com"
	if err := Run(opts); err != nil {
		t.Fatal(err)
	}
	cfg := h.config(t)
	if cfg.FakeSite.Domain != "www.example.com" {
		t.Errorf("fake domain = %q", cfg.FakeSite.Domain)
	}
	if got := panelDomainFromConfig(cfg); got != "panel.example.com" {
		t.Errorf("panel domain = %q, want panel.example.com", got)
	}
	if !cfg.Certs.Production || cfg.Certs.Method != "dns" {
		t.Errorf("certs = %+v, want production dns", cfg.Certs)
	}
	if !cfg.Panel.SecureCookie {
		t.Error("secure_cookie not set")
	}
	if !auth.VerifyPassword("correct horse battery", cfg.Panel.PasswordHash) {
		t.Error("panel password hash does not verify")
	}
	out := h.out.String()
	if !strings.Contains(out, "https://panel.example.com/dargah/") {
		t.Errorf("panel link missing from output:\n%s", out)
	}
	for _, secret := range []string{"correct horse battery", "cf-token-secret"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked into output", secret)
		}
	}
}

func TestSetupRerunPreserves(t *testing.T) {
	h := newHarness(t)
	h.env["DARGAH_PANEL_PASSWORD"] = "first-password"
	h.env["CLOUDFLARE_API_TOKEN"] = "token"
	opts := h.options(t)
	opts.NonInteractive, opts.Yes = true, true
	opts.FakeDomain = "www.example.com"
	if err := Run(opts); err != nil {
		t.Fatal(err)
	}
	cfg := h.config(t)
	hash := cfg.Panel.PasswordHash
	cfg.SNIRoutes = append(cfg.SNIRoutes, config.SNIRoute{
		Name: "reality", SNI: "reality.example.com", BackendHost: "127.0.0.1", BackendPort: 16595,
	})
	cfg.HTTPServices = append(cfg.HTTPServices, config.HTTPService{
		Name: "sub", Domain: "sub.example.com", Path: "/sub", BackendURL: "http://127.0.0.1:2096",
	})
	if err := cfg.Save(filepath.Join(h.dest, "etc", "dargah", "dargah.json")); err != nil {
		t.Fatal(err)
	}

	// Re-run: no password in env, answers from existing config.
	delete(h.env, "DARGAH_PANEL_PASSWORD")
	h.out.Reset()
	opts2 := h.options(t)
	opts2.NonInteractive, opts2.Yes = true, true
	if err := Run(opts2); err != nil {
		t.Fatal(err)
	}
	cfg = h.config(t)
	if cfg.Panel.PasswordHash != hash {
		t.Error("password hash changed on re-run")
	}
	if len(cfg.SNIRoutes) != 1 || cfg.SNIRoutes[0].SNI != "reality.example.com" {
		t.Errorf("routes not preserved: %+v", cfg.SNIRoutes)
	}
	if len(cfg.HTTPServices) != 2 {
		t.Errorf("services not preserved: %+v", cfg.HTTPServices)
	}
	if !strings.Contains(h.out.String(), "upgrade/repair") {
		t.Errorf("re-run did not report upgrade/repair mode:\n%s", h.out)
	}
}

func TestSetupInteractive(t *testing.T) {
	h := newHarness(t)
	h.secrets = []string{"interactive-password", "interactive-password", "cf-token-typed"}
	opts := h.options(t)
	// fake, panel(default), 4 ports(defaults), method(1), email(empty), confirm(y)
	opts.Stdin = strings.NewReader("www.example.org\n\n\n\n\n\n1\n\ny\n")
	if err := Run(opts); err != nil {
		t.Fatal(err)
	}
	cfg := h.config(t)
	if cfg.FakeSite.Domain != "www.example.org" || panelDomainFromConfig(cfg) != "panel.example.org" {
		t.Errorf("domains = %q / %q", cfg.FakeSite.Domain, panelDomainFromConfig(cfg))
	}
	if !auth.VerifyPassword("interactive-password", cfg.Panel.PasswordHash) {
		t.Error("interactive password not set")
	}
	tokenPath := filepath.Join(h.dest, "etc", "dargah", "cloudflare.token")
	info, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %o, want 600", info.Mode().Perm())
	}
	if strings.Contains(h.out.String(), "cf-token-typed") ||
		strings.Contains(h.out.String(), "interactive-password") {
		t.Error("secret leaked into output")
	}
}

func TestSetupRejectsBadInput(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(o *Options, h *harness)
		want   string
	}{
		{"same domain", func(o *Options, h *harness) {
			o.FakeDomain, o.PanelDomain = "www.example.com", "www.example.com"
		}, "must differ"},
		{"dangerous domain", func(o *Options, h *harness) {
			o.FakeDomain = "www.example.com; rm -rf /"
		}, "invalid"},
		{"wildcard fake", func(o *Options, h *harness) {
			o.FakeDomain = "*.example.com"
		}, "invalid"},
		{"short password", func(o *Options, h *harness) {
			h.env["DARGAH_PANEL_PASSWORD"] = "short"
		}, "at least 8"},
		{"port collision", func(o *Options, h *harness) {
			o.ListenPort, o.PanelPort = 8443, 8443
		}, "collides"},
		{"bad method", func(o *Options, h *harness) {
			o.CertMethod = "carrier-pigeon"
		}, "must be"},
		{"no yes", func(o *Options, h *harness) {
			o.Yes = false
		}, "--yes"},
		{"no token", func(o *Options, h *harness) {
			delete(h.env, "CLOUDFLARE_API_TOKEN")
		}, "Cloudflare token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.env["DARGAH_PANEL_PASSWORD"] = "long-enough-password"
			h.env["CLOUDFLARE_API_TOKEN"] = "token"
			opts := h.options(t)
			opts.NonInteractive, opts.Yes = true, true
			opts.FakeDomain = "www.example.com"
			tc.mutate(&opts, h)
			err := Run(opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestSetupUnsupportedOS(t *testing.T) {
	h := newHarness(t)
	opts := h.options(t)
	osRelease := filepath.Join(t.TempDir(), "os-release")
	os.WriteFile(osRelease, []byte("ID=arch\nPRETTY_NAME=\"Arch Linux\"\n"), 0o644)
	opts.OSReleasePath = osRelease
	opts.NonInteractive, opts.Yes = true, true
	opts.FakeDomain = "www.example.com"
	if err := Run(opts); err == nil || !strings.Contains(err.Error(), "Ubuntu and Debian") {
		t.Errorf("err = %v, want OS rejection", err)
	}
}

func TestSetupMidFailureAndResume(t *testing.T) {
	h := newHarness(t)
	h.env["DARGAH_PANEL_PASSWORD"] = "long-enough-password"
	h.env["CLOUDFLARE_API_TOKEN"] = "token"
	h.certErr = fmt.Errorf("ACME order failed")
	opts := h.options(t)
	opts.NonInteractive, opts.Yes = true, true
	opts.FakeDomain = "www.example.com"
	err := Run(opts)
	if err == nil || !strings.Contains(err.Error(), `step "issue certificates"`) ||
		!strings.Contains(err.Error(), "re-run") {
		t.Fatalf("err = %v, want precise step failure with resume hint", err)
	}
	// Config/password from the completed steps survive.
	cfg := h.config(t)
	if !auth.VerifyPassword("long-enough-password", cfg.Panel.PasswordHash) {
		t.Error("password lost after mid-flow failure")
	}
	// Fix the cause and re-run: completes without re-asking password.
	h.certErr = nil
	delete(h.env, "DARGAH_PANEL_PASSWORD")
	opts2 := h.options(t)
	opts2.NonInteractive, opts2.Yes = true, true
	if err := Run(opts2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.out.String(), "Dargah is ready") {
		t.Errorf("resume did not finish:\n%s", h.out)
	}
}

// TestSetupPortCheckerInjected proves setup preflight goes through
// the injected checker: a checker reporting 443 busy stops setup
// before installing, while the harness checker (always free) lets
// the default ports through even on machines where 443 is taken.
func TestSetupPortCheckerInjected(t *testing.T) {
	h := newHarness(t)
	h.env["DARGAH_PANEL_PASSWORD"] = "long-enough-password"
	h.env["CLOUDFLARE_API_TOKEN"] = "token"
	opts := h.options(t)
	opts.NonInteractive, opts.Yes = true, true
	opts.FakeDomain = "www.example.com"
	var seen []int
	opts.PortChecker = func(addr string, port int) error {
		seen = append(seen, port)
		if port == 443 {
			return fmt.Errorf("bind: address already in use")
		}
		return nil
	}
	err := Run(opts)
	if err == nil || !strings.Contains(err.Error(), "443 is already in use") {
		t.Fatalf("err = %v, want listen port 443 already in use", err)
	}
	if len(seen) == 0 || seen[0] != 443 {
		t.Errorf("checker saw ports %v, want 443 first", seen)
	}

	h2 := newHarness(t)
	h2.env["DARGAH_PANEL_PASSWORD"] = "long-enough-password"
	h2.env["CLOUDFLARE_API_TOKEN"] = "token"
	opts2 := h2.options(t)
	opts2.NonInteractive, opts2.Yes = true, true
	opts2.FakeDomain = "www.example.com"
	if err := Run(opts2); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range h2.checkedPorts {
		if p == 443 {
			found = true
		}
	}
	if !found {
		t.Errorf("harness checker saw %v, want 443 among them", h2.checkedPorts)
	}
}

// After setup restarts the panel, nginx (which holds the fake site
// and SNI routes) must still be serving: if the restart left it
// down, setup starts it again instead of reporting success with a
// dead front door.
func TestEnsureNginxActiveAfterPanelRestart(t *testing.T) {
	run := func(active bool) ([]string, error) {
		var calls []string
		o := &Options{
			Stdout: &bytes.Buffer{},
			Runner: func(name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if len(args) > 0 && args[0] == "is-active" && !active {
					return "inactive", fmt.Errorf("exit status 3")
				}
				return "", nil
			},
		}
		return calls, o.ensureNginxActive()
	}
	calls, err := run(false)
	if err != nil || len(calls) != 2 || calls[1] != "systemctl start nginx" {
		t.Errorf("nginx down: calls=%v err=%v, want is-active then start", calls, err)
	}
	calls, err = run(true)
	if err != nil || len(calls) != 1 {
		t.Errorf("nginx up: calls=%v err=%v, want only is-active", calls, err)
	}
}

func TestDefaultPanelDomain(t *testing.T) {
	for fake, want := range map[string]string{
		"www.example.com":    "panel.example.com",
		"example.com":        "panel.example.com",
		"site.example.co.uk": "panel.site.example.co.uk",
		"WWW.Example.COM":    "panel.example.com",
		"":                   "",
	} {
		if got := DefaultPanelDomain(fake); got != want {
			t.Errorf("DefaultPanelDomain(%q) = %q, want %q", fake, got, want)
		}
	}
}
