// Package setup implements `dargah setup`: the interactive,
// one-command first install (and upgrade/repair on re-run) behind
// the install.sh bootstrap.
//
// Order of operations, after a summary the operator confirms:
//  1. install nginx + stream module with apt (Ubuntu/Debian only)
//  2. dargah install (binary, config, fake site, units, includes)
//  3. write config: fake-site domain, panel HTTP service, ports,
//     panel password hash, certificate settings
//  4. production certificates for both domains (dns-01 or http-01)
//  5. transactional nginx apply (backup -> nginx -t -> reload)
//  6. health checks, then print the panel link (never the password)
//
// Every step is idempotent: re-running setup upgrades/repairs while
// preserving the existing config, panel password, certificates, SNI
// routes and HTTP services. A mid-flow failure names the exact step
// and what already completed; fixing the cause and re-running setup
// continues from there. Secrets (panel password, Cloudflare token)
// are read hidden or from the environment, never from argv, and are
// never printed.
package setup

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xnexor/dargah/internal/apply"
	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/certmgr"
	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/install"
	"github.com/xnexor/dargah/internal/nginx"
)

// Options controls setup. Zero values prompt (interactive) or fall
// back to the existing config / defaults (non-interactive).
type Options struct {
	DestDir        string // isolated prefix for tests; "" = real system
	NonInteractive bool
	Yes            bool // confirm the summary without prompting

	FakeDomain  string
	PanelDomain string // default: panel.<fake domain without www.>
	ListenPort  int    // default 443
	GatewayPort int    // default 10445
	FakePort    int    // default 10444
	PanelPort   int    // default 18080
	CertMethod  string // "dns" or "http"
	Email       string
	Webroot     string // http-01 only, default /var/www/html

	// Staging/DirectoryURL/CAFile exist for tests (Pebble); the
	// one-line installer always issues production certificates.
	Staging      bool
	DirectoryURL string
	CAFile       string

	NginxBin    string
	NginxConf   string
	NginxPrefix string
	Executable  string // binary to install; default os.Executable()

	Stdout io.Writer
	Stdin  io.Reader
	// Runner executes a command, combined output. Injectable.
	Runner func(name string, args ...string) (string, error)
	// Getenv reads secrets; default os.Getenv. Injectable.
	Getenv func(string) string
	// ReadSecret reads one hidden line (password/token). Injectable;
	// default reads from Stdin (the CLI wires terminal no-echo).
	ReadSecret func(prompt string) (string, error)
	// CertIssue replaces the certificate step in tests.
	CertIssue func(configPath string) error
	// HealthCheck replaces the health step in tests.
	HealthCheck func() error
	// EUID and OSReleasePath are injectable for tests.
	EUID          func() int
	OSReleasePath string
	// PortChecker is passed to the installer preflight.
	// Injectable for tests so they do not depend on which ports
	// are free on the test machine; nil = real bind check.
	PortChecker func(addr string, port int) error

	prompter *prompter // shared so buffered input is never lost
}

type answers struct {
	fakeDomain, panelDomain string
	listen, gateway         int
	fakePort, panelPort     int
	method, email, webroot  string
	password                string // "" = keep existing hash
	token                   string // "" = keep existing token file / env
	existing                bool
	keepPassword            bool
}

func (o *Options) path(systemPath string) string {
	if o.DestDir == "" {
		return systemPath
	}
	return filepath.Join(o.DestDir, systemPath)
}

func (o *Options) configPath() string { return o.path("/etc/dargah/dargah.json") }
func (o *Options) tokenPath() string  { return o.path("/etc/dargah/cloudflare.token") }

func (o *Options) printf(format string, args ...any) {
	fmt.Fprintf(o.Stdout, format+"\n", args...)
}

// DefaultPanelDomain derives panel.<domain> from the fake-site
// domain, dropping a leading www. label.
func DefaultPanelDomain(fake string) string {
	base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fake)), "www.")
	if base == "" {
		return ""
	}
	return "panel." + base
}

func validSetupDomain(d string) bool {
	return !strings.HasPrefix(d, "*.") && strings.Contains(d, ".") && config.ValidHostname(d)
}

// ValidateAnswers checks collected answers without touching the
// system. Exported for tests and reuse.
func ValidateAnswers(a answers) error {
	if !validSetupDomain(a.fakeDomain) {
		return fmt.Errorf("fake-site domain %q is invalid (want a plain hostname like www.example.com)", a.fakeDomain)
	}
	if !validSetupDomain(a.panelDomain) {
		return fmt.Errorf("panel domain %q is invalid (want a plain hostname like panel.example.com)", a.panelDomain)
	}
	if strings.EqualFold(a.fakeDomain, a.panelDomain) {
		return fmt.Errorf("panel domain must differ from the fake-site domain (%s)", a.fakeDomain)
	}
	ports := map[string]int{
		"listen": a.listen, "gateway": a.gateway,
		"fake site": a.fakePort, "panel": a.panelPort,
	}
	seen := map[int]string{}
	for name, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("%s port %d out of range", name, p)
		}
		if other, dup := seen[p]; dup {
			return fmt.Errorf("%s port %d collides with the %s port", name, p, other)
		}
		seen[p] = name
	}
	if a.method != "dns" && a.method != "http" {
		return fmt.Errorf("certificate method %q must be \"dns\" or \"http\"", a.method)
	}
	if a.method == "http" && !filepath.IsAbs(a.webroot) {
		return fmt.Errorf("webroot %q must be an absolute path", a.webroot)
	}
	if a.email != "" && (strings.ContainsAny(a.email, " \t\r\n") || !strings.Contains(a.email, "@")) {
		return fmt.Errorf("email %q is invalid", a.email)
	}
	if a.password != "" && len(a.password) < 8 {
		return fmt.Errorf("panel password must be at least 8 characters")
	}
	if a.password == "" && !a.keepPassword {
		return fmt.Errorf("panel password is required (interactive prompt or DARGAH_PANEL_PASSWORD)")
	}
	return nil
}

func (o *Options) defaults() {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.EUID == nil {
		o.EUID = os.Geteuid
	}
	if o.OSReleasePath == "" {
		o.OSReleasePath = "/etc/os-release"
	}
	if o.Runner == nil {
		o.Runner = func(name string, args ...string) (string, error) {
			return runCommand(name, args...)
		}
	}
	if o.NginxBin == "" {
		o.NginxBin = "nginx"
	}
}

// checkOS enforces the phase-1 support matrix: Ubuntu and Debian.
func (o *Options) checkOS() (string, error) {
	data, err := os.ReadFile(o.OSReleasePath)
	if err != nil {
		return "", fmt.Errorf("cannot read %s: %w", o.OSReleasePath, err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = strings.Trim(v, `"`)
		}
	}
	id := strings.ToLower(fields["ID"])
	if id != "ubuntu" && id != "debian" {
		return "", fmt.Errorf("unsupported OS %q: the one-line installer supports Ubuntu and Debian in this phase", fields["PRETTY_NAME"])
	}
	return fields["PRETTY_NAME"], nil
}

func (o *Options) loadExisting() *config.Config {
	cfg, err := config.Load(o.configPath())
	if err != nil {
		return nil
	}
	return cfg
}

func panelDomainFromConfig(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	for _, s := range cfg.HTTPServices {
		if s.Name == "panel" {
			return s.Domain
		}
	}
	return ""
}

// collect gathers answers from flags/env/existing config and, unless
// non-interactive, prompts for the rest.
func (o *Options) collect(existing *config.Config) (answers, error) {
	a := answers{
		fakeDomain:  strings.ToLower(strings.TrimSpace(o.FakeDomain)),
		panelDomain: strings.ToLower(strings.TrimSpace(o.PanelDomain)),
		listen:      o.ListenPort, gateway: o.GatewayPort,
		fakePort: o.FakePort, panelPort: o.PanelPort,
		method:  strings.ToLower(strings.TrimSpace(o.CertMethod)),
		email:   strings.TrimSpace(o.Email),
		webroot: o.Webroot,
	}
	if existing != nil {
		a.existing = true
		if a.fakeDomain == "" {
			a.fakeDomain = existing.FakeSite.Domain
		}
		if a.panelDomain == "" {
			a.panelDomain = panelDomainFromConfig(existing)
		}
		if a.listen == 0 && len(existing.ListenPorts) > 0 {
			a.listen = existing.ListenPorts[0]
		}
		if a.gateway == 0 {
			a.gateway = existing.EffectiveGatewayPort()
		}
		if a.fakePort == 0 {
			a.fakePort = existing.EffectiveFakeTLSPort()
		}
		if a.panelPort == 0 {
			a.panelPort = existing.Panel.Port
		}
		if a.method == "" {
			a.method = existing.Certs.Method
		}
		if a.email == "" {
			a.email = existing.Certs.Email
		}
		if a.webroot == "" {
			a.webroot = existing.Certs.Webroot
		}
		a.keepPassword = existing.Panel.PasswordHash != ""
	}
	if a.listen == 0 {
		a.listen = 443
	}
	if a.gateway == 0 {
		a.gateway = config.DefaultGatewayPort
	}
	if a.fakePort == 0 {
		a.fakePort = config.DefaultFakeTLSPort
	}
	if a.panelPort == 0 {
		a.panelPort = 18080
	}
	if a.webroot == "" {
		a.webroot = o.path("/var/www/html")
	}
	a.password = o.Getenv("DARGAH_PANEL_PASSWORD")
	if a.password != "" {
		a.keepPassword = false
	}

	if o.NonInteractive {
		if a.panelDomain == "" {
			a.panelDomain = DefaultPanelDomain(a.fakeDomain)
		}
		if a.method == "" {
			a.method = "dns"
		}
		return a, nil
	}

	p := o.getPrompter()
	var err error
	if a.fakeDomain, err = p.ask("Fake-site domain (e.g. www.example.com)", a.fakeDomain); err != nil {
		return a, err
	}
	a.fakeDomain = strings.ToLower(a.fakeDomain)
	if a.panelDomain == "" {
		a.panelDomain = DefaultPanelDomain(a.fakeDomain)
	}
	if a.panelDomain, err = p.ask("Panel domain", a.panelDomain); err != nil {
		return a, err
	}
	a.panelDomain = strings.ToLower(a.panelDomain)
	if a.listen, err = p.askPort("Public listen port (SNI front)", a.listen); err != nil {
		return a, err
	}
	if a.gateway, err = p.askPort("Loopback gateway port", a.gateway); err != nil {
		return a, err
	}
	if a.fakePort, err = p.askPort("Loopback fake-site port", a.fakePort); err != nil {
		return a, err
	}
	if a.panelPort, err = p.askPort("Loopback panel port", a.panelPort); err != nil {
		return a, err
	}
	if a.password == "" {
		if a.keepPassword {
			keep, err := p.askYesNo("Keep the current panel password?", true)
			if err != nil {
				return a, err
			}
			a.keepPassword = keep
		}
		if !a.keepPassword {
			pw, err := p.askPassword()
			if err != nil {
				return a, err
			}
			a.password = pw
		}
	}
	method, err := p.askChoice("Certificate method: [1] DNS-01 via Cloudflare  [2] HTTP-01 via webroot",
		map[string]string{"1": "dns", "2": "http", "dns": "dns", "http": "http"},
		map[string]string{"dns": "1", "http": "2"}[a.method])
	if err != nil {
		return a, err
	}
	a.method = method
	if a.method == "dns" {
		if o.Getenv("CLOUDFLARE_API_TOKEN") == "" {
			if _, err := os.Stat(o.tokenPath()); err == nil {
				keep, err := p.askYesNo("Keep the existing Cloudflare token file?", true)
				if err != nil {
					return a, err
				}
				if !keep {
					if a.token, err = p.askSecret("Cloudflare API token (DNS edit, this zone only)"); err != nil {
						return a, err
					}
				}
			} else if a.token, err = p.askSecret("Cloudflare API token (DNS edit, this zone only)"); err != nil {
				return a, err
			}
		}
	} else {
		if a.webroot, err = p.ask("HTTP-01 webroot (served on port 80)", a.webroot); err != nil {
			return a, err
		}
	}
	if a.email, err = p.askOptional("ACME account email (optional)", a.email); err != nil {
		return a, err
	}
	return a, nil
}

func (o *Options) getPrompter() *prompter {
	if o.prompter == nil {
		o.prompter = &prompter{in: bufio.NewReader(o.Stdin), out: o.Stdout, readSecret: o.ReadSecret}
	}
	return o.prompter
}

func (o *Options) summary(a answers, osName string) {
	env := "production"
	if o.Staging {
		env = "staging (test)"
	}
	o.printf("")
	o.printf("Dargah setup summary (%s)", osName)
	if a.existing {
		o.printf("  mode:            upgrade/repair (config, password, certificates, routes preserved)")
	} else {
		o.printf("  mode:            fresh install")
	}
	o.printf("  fake-site:       https://%s", a.fakeDomain)
	o.printf("  panel:           https://%s/dargah/", a.panelDomain)
	o.printf("  ports:           listen %d, gateway %d, fake %d, panel %d (loopback)",
		a.listen, a.gateway, a.fakePort, a.panelPort)
	o.printf("  panel password:  %s", map[bool]string{true: "kept", false: "will be set"}[a.keepPassword])
	if a.method == "dns" {
		o.printf("  certificates:    %s, DNS-01 via Cloudflare (token %s)", env,
			map[bool]string{true: "will be written to a 0600 file", false: "from existing file/environment"}[a.token != ""])
	} else {
		o.printf("  certificates:    %s, HTTP-01 via webroot %s (must be served on port 80)", env, a.webroot)
	}
	o.printf("  steps:           nginx via apt -> dargah install -> config -> certificates -> apply -> health check")
	o.printf("")
}

// Run executes setup.
func Run(opts Options) error {
	o := &opts
	o.defaults()
	if o.DestDir != "" {
		abs, err := filepath.Abs(o.DestDir)
		if err != nil {
			return err
		}
		o.DestDir = abs
	}
	if o.DestDir == "" && o.EUID() != 0 {
		return fmt.Errorf("setup needs root; re-run with sudo")
	}
	osName, err := o.checkOS()
	if err != nil {
		return err
	}
	existing := o.loadExisting()
	a, err := o.collect(existing)
	if err != nil {
		return err
	}
	if err := ValidateAnswers(a); err != nil {
		return err
	}
	if a.method == "dns" && a.token == "" &&
		o.Getenv("CLOUDFLARE_API_TOKEN") == "" {
		if _, err := os.Stat(o.tokenPath()); err != nil {
			return fmt.Errorf("DNS-01 needs a Cloudflare token: enter it at the prompt, set CLOUDFLARE_API_TOKEN, or create %s with mode 0600", o.tokenPath())
		}
	}
	o.summary(a, osName)
	if !o.Yes {
		if o.NonInteractive {
			return fmt.Errorf("non-interactive setup needs --yes to confirm the summary above")
		}
		ok, err := o.getPrompter().askYesNo("Proceed with these changes?", false)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("setup cancelled; nothing was changed")
		}
	}

	var done []string
	step := func(name string, fn func() error) error {
		o.printf("==> %s", name)
		if err := fn(); err != nil {
			return fmt.Errorf("setup failed at step %q: %w\ncompleted steps: %s\nfix the cause and re-run `dargah setup` to continue; existing config, password, certificates and routes are preserved",
				name, err, strings.Join(done, ", "))
		}
		done = append(done, name)
		return nil
	}

	if err := step("install nginx and stream module", func() error { return o.ensureNginx() }); err != nil {
		return err
	}
	if err := step("install dargah", func() error {
		return install.Install(install.Options{
			DestDir: o.DestDir, NginxBin: o.NginxBin, NginxConf: o.NginxConf,
			NginxPrefix: o.NginxPrefix, ListenPort: a.listen, GatewayPort: a.gateway,
			FakePort: a.fakePort, PanelPort: a.panelPort,
			Stdout: o.Stdout, Stdin: o.Stdin, Runner: o.Runner,
			Executable: o.Executable, EUID: o.EUID,
			PortChecker: o.PortChecker,
		})
	}); err != nil {
		return err
	}
	if err := step("write config and panel password", func() error { return o.writeConfig(a) }); err != nil {
		return err
	}
	cleanupACME := func() {}
	if a.method == "http" {
		cleanup, err := o.maybeServeWebroot(a)
		if err != nil {
			return fmt.Errorf("setup failed at step %q: %w", "prepare HTTP-01 webroot", err)
		}
		cleanupACME = cleanup
		defer cleanupACME()
	}
	if err := step("issue certificates", func() error { return o.issueCerts(a) }); err != nil {
		return err
	}
	cleanupACME()
	if err := step("apply nginx config", func() error { return o.apply() }); err != nil {
		return err
	}
	if err := step("health check", func() error {
		if o.HealthCheck != nil {
			return o.HealthCheck()
		}
		if o.DestDir != "" {
			o.printf("note: isolated prefix; skipping live health check")
			return nil
		}
		return o.health(a)
	}); err != nil {
		return err
	}

	port := ""
	if a.listen != 443 {
		port = ":" + strconv.Itoa(a.listen)
	}
	o.printf("")
	o.printf("Dargah is ready.")
	o.printf("  fake site: https://%s%s/", a.fakeDomain, port)
	o.printf("  panel:     https://%s%s/dargah/", a.panelDomain, port)
	o.printf("Log in with the panel password you set. Re-running setup upgrades/repairs in place.")
	return nil
}

// ensureNginx installs nginx + libnginx-mod-stream via apt when the
// binary or required modules are missing. In an isolated prefix it
// only reports, so tests never touch the host package manager.
func (o *Options) ensureNginx() error {
	if out, err := o.Runner(o.NginxBin, "-V"); err == nil &&
		strings.Contains(out, "stream_ssl_preread") &&
		strings.Contains(out, "--with-http_ssl_module") {
		o.printf("nginx with stream/ssl_preread already present; skipping apt")
		return nil
	}
	if o.DestDir != "" {
		o.printf("note: isolated prefix; skipping apt (nginx must be provided by the caller)")
		return nil
	}
	// Keep apt from starting nginx against a half-written config;
	// setup starts it explicitly at the apply step.
	guard := "/usr/sbin/policy-rc.d"
	guardCreated := false
	if _, err := os.Stat(guard); os.IsNotExist(err) {
		if err := os.WriteFile(guard, []byte("#!/bin/sh\nexit 101\n"), 0o755); err == nil {
			guardCreated = true
		}
	}
	defer func() {
		if guardCreated {
			os.Remove(guard)
		}
	}()
	apt := func(args ...string) error {
		out, err := o.Runner("env", append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get"}, args...)...)
		if err != nil {
			return fmt.Errorf("apt-get %s failed: %s", strings.Join(args, " "), strings.TrimSpace(out))
		}
		return nil
	}
	if err := apt("update"); err != nil {
		return err
	}
	if err := apt("install", "-y", "nginx", "libnginx-mod-stream"); err != nil {
		return err
	}
	// The distro default site would fight for port 80.
	os.Remove("/etc/nginx/sites-enabled/default")
	if out, err := o.Runner(o.NginxBin, "-V"); err != nil ||
		!strings.Contains(out, "--with-http_ssl_module") {
		return fmt.Errorf("nginx installed but module check failed: %s", strings.TrimSpace(out))
	}
	o.printf("nginx and libnginx-mod-stream installed")
	return nil
}

func (o *Options) writeConfig(a answers) error {
	cfg, err := config.Load(o.configPath())
	if err != nil {
		return err
	}
	cfg.FakeSite.Domain = a.fakeDomain
	cfg.FakeSite.TLSPort = a.fakePort
	cfg.ListenPorts = []int{a.listen}
	cfg.GatewayPort = a.gateway
	cfg.Panel.Port = a.panelPort
	cfg.Panel.Listen = "127.0.0.1"
	if cfg.Panel.BasePath == "" {
		cfg.Panel.BasePath = "/dargah"
	}
	cfg.Panel.SecureCookie = true
	cfg.Certs.Production = !o.Staging
	cfg.Certs.Method = a.method
	cfg.Certs.Email = a.email
	if a.method == "http" {
		cfg.Certs.Webroot = a.webroot
		if err := os.MkdirAll(filepath.Join(a.webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
			return err
		}
	}
	// Upsert the panel HTTP service; every other service and all SNI
	// routes are preserved exactly as they were.
	panelSvc := config.HTTPService{
		Name: "panel", Domain: a.panelDomain, Path: cfg.Panel.BasePath,
		BackendURL: fmt.Sprintf("http://127.0.0.1:%d", a.panelPort),
	}
	found := false
	for i, s := range cfg.HTTPServices {
		if s.Name == "panel" {
			panelSvc.Cert, panelSvc.Key = s.Cert, s.Key
			cfg.HTTPServices[i] = panelSvc
			found = true
		}
	}
	if !found {
		cfg.HTTPServices = append(cfg.HTTPServices, panelSvc)
	}
	if a.password != "" {
		hash, err := auth.HashPassword(a.password)
		if err != nil {
			return err
		}
		cfg.Panel.PasswordHash = hash
		secret, err := auth.NewSessionSecret()
		if err != nil {
			return err
		}
		cfg.Panel.SessionSecret = secret
	}
	if cfg.Panel.SessionSecret == "" {
		secret, err := auth.NewSessionSecret()
		if err != nil {
			return err
		}
		cfg.Panel.SessionSecret = secret
	}
	if err := cfg.Save(o.configPath()); err != nil {
		return err
	}
	if a.token != "" {
		if err := os.MkdirAll(filepath.Dir(o.tokenPath()), 0o755); err != nil {
			return err
		}
		tmp := o.tokenPath() + ".tmp"
		if err := os.WriteFile(tmp, []byte(a.token+"\n"), 0o600); err != nil {
			return err
		}
		if err := os.Chmod(tmp, 0o600); err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, o.tokenPath()); err != nil {
			os.Remove(tmp)
			return err
		}
		o.printf("Cloudflare token written to %s (0600)", o.tokenPath())
	}
	return nil
}

// maybeServeWebroot adds a temporary port-80 server for HTTP-01 when
// nothing else owns port 80, and returns its cleanup. When port 80 is
// busy it assumes the existing server serves the webroot.
func (o *Options) maybeServeWebroot(a answers) (func(), error) {
	noop := func() {}
	if o.DestDir != "" {
		return noop, nil
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		o.printf("note: port 80 is in use; assuming the existing server serves webroot %s", a.webroot)
		return noop, nil
	}
	ln.Close()
	confPath := "/etc/nginx/conf.d/dargah-acme.conf"
	body := fmt.Sprintf(`# Temporary HTTP-01 challenge server written by dargah setup.
server {
    listen 80;
    server_name %s %s;
    root %s;
    location /.well-known/acme-challenge/ { try_files $uri =404; }
    location / { return 404; }
}
`, a.fakeDomain, a.panelDomain, a.webroot)
	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
		return noop, err
	}
	if err := os.WriteFile(confPath, []byte(body), 0o644); err != nil {
		return noop, err
	}
	if out, err := o.Runner("systemctl", "enable", "--now", "nginx"); err != nil {
		os.Remove(confPath)
		return noop, fmt.Errorf("starting nginx for HTTP-01 failed: %s", strings.TrimSpace(out))
	}
	if out, err := o.Runner(o.NginxBin, "-s", "reload"); err != nil {
		o.printf("warning: nginx reload for HTTP-01: %s", strings.TrimSpace(out))
	}
	cleaned := false
	return func() {
		if cleaned {
			return
		}
		cleaned = true
		os.Remove(confPath)
		o.Runner(o.NginxBin, "-s", "reload")
	}, nil
}

func (o *Options) issueCerts(a answers) error {
	if o.CertIssue != nil {
		return o.CertIssue(o.configPath())
	}
	manager := &certmgr.Manager{
		ConfigPath: o.configPath(),
		Opts: certmgr.Options{
			Method: a.method, Production: !o.Staging, Staging: o.Staging,
			DirectoryURL: o.DirectoryURL, CAFile: o.CAFile,
			Email: a.email, Webroot: a.webroot, NoApply: true,
			Stdout: o.Stdout,
		},
	}
	return manager.Issue(nil)
}

func (o *Options) apply() error {
	cfg, err := config.Load(o.configPath())
	if err != nil {
		return err
	}
	if blockers := cfg.ApplyBlockers(); len(blockers) > 0 {
		return fmt.Errorf("apply stopped before backup/write; missing certificates: %s", strings.Join(blockers, "; "))
	}
	if o.DestDir == "" {
		// nginx must be running for the reload signal to land.
		if out, err := o.Runner("systemctl", "enable", "--now", "nginx"); err != nil {
			return fmt.Errorf("starting nginx failed: %s", strings.TrimSpace(out))
		}
	}
	streamPath, httpPath, backupDir := cfg.NginxPaths()
	applier := &apply.Applier{
		TestCommand: cfg.Nginx.TestCommand, ReloadCommand: cfg.Nginx.ReloadCommand,
		BackupDir: backupDir, DryRun: cfg.Nginx.DryRun, KeepBackups: 40,
		Run: o.Runner,
	}
	result := applier.Apply([]apply.File{
		{Path: streamPath, Content: nginx.RenderStream(cfg)},
		{Path: httpPath, Content: nginx.RenderHTTP(cfg)},
	})
	if !result.OK {
		return fmt.Errorf("apply failed at %s: %s", result.Stage, result.Message)
	}
	o.printf("%s", result.Message)
	if o.DestDir == "" {
		if out, err := o.Runner("systemctl", "restart", "dargah-panel"); err != nil {
			o.printf("warning: restarting panel: %s", strings.TrimSpace(out))
		}
		// nginx was enabled and started above and holds the fake
		// site and SNI routes; a panel restart must not leave it
		// down. The panel unit has no nginx dependency, so this
		// only repairs state disturbed indirectly.
		if err := o.ensureNginxActive(); err != nil {
			return err
		}
	}
	return nil
}

// ensureNginxActive starts nginx if it is not active. Setup apply
// has already enabled nginx, so inactive here means something took
// it down during the panel restart.
func (o *Options) ensureNginxActive() error {
	if _, err := o.Runner("systemctl", "is-active", "--quiet", "nginx"); err == nil {
		return nil
	}
	o.printf("nginx is not active after the panel restart; starting it")
	if out, err := o.Runner("systemctl", "start", "nginx"); err != nil {
		return fmt.Errorf("starting nginx after panel restart failed: %s", strings.TrimSpace(out))
	}
	return nil
}

// health probes both domains through the local front port with real
// SNI, so it verifies routing, certificates and the panel together.
func (o *Options) health(a answers) error {
	probe := func(domain, path string) error {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(a.listen)),
			&tls.Config{ServerName: domain, InsecureSkipVerify: o.Staging}) //nolint:gosec
		if err != nil {
			return fmt.Errorf("%s: TLS to local front failed: %w", domain, err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, domain)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return fmt.Errorf("%s: reading response failed: %w", domain, err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode >= 400 {
			return fmt.Errorf("%s%s answered HTTP %d", domain, path, resp.StatusCode)
		}
		o.printf("health: https://%s%s -> %d", domain, path, resp.StatusCode)
		return nil
	}
	if err := probe(a.fakeDomain, "/"); err != nil {
		return err
	}
	return probe(a.panelDomain, "/dargah/")
}
