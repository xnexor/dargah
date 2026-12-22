// Package config owns Dargah's single source of truth: one JSON file,
// written atomically with 0600 permissions, shared by the CLI and the
// web panel so a change made in one is immediately visible in the other.
//
// Validation here is a security boundary, not a courtesy: every value in
// this file can end up inside a generated nginx config, so anything that
// could break out of its directive (whitespace, ";", "{", "}", newlines)
// is rejected at load/save time, long before rendering.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Panel holds the web panel's own settings. The panel binds to loopback
// by default: on a deployed server it is meant to be reached through
// nginx (TLS + the operator's domain), never exposed raw on 0.0.0.0.
type Panel struct {
	Listen        string `json:"listen"`                   // bind address, default "127.0.0.1"
	Port          int    `json:"port"`                     // panel port
	BasePath      string `json:"base_path"`                // URL prefix the panel is served under
	PasswordHash  string `json:"password_hash,omitempty"`  // PBKDF2 hash; empty = login disabled
	SessionSecret string `json:"session_secret,omitempty"` // HMAC key for signed sessions
	SecureCookie  bool   `json:"secure_cookie,omitempty"`  // set when reached over HTTPS
}

// SNIRoute sends TLS connections whose SNI matches SNI to a backend,
// without decrypting them (nginx ssl_preread + splice). This is the
// REALITY-front building block: the public port stays the same, the
// backend (e.g. Xray) moves to a local port.
type SNIRoute struct {
	Name        string `json:"name,omitempty"` // operator label, e.g. "reality"
	SNI         string `json:"sni"`            // exact name or "*.example.com" wildcard
	BackendHost string `json:"backend_host"`   // usually "127.0.0.1"
	BackendPort int    `json:"backend_port"`
	Ports       []int  `json:"ports,omitempty"`    // public listen ports; empty = all
	Disabled    bool   `json:"disabled,omitempty"` // kept in config, not rendered
}

// HTTPService is a TLS-terminating reverse-proxy entry: the stream front
// splices Domain to the local gateway port, nginx terminates TLS there
// and proxies Path to a local backend.
type HTTPService struct {
	Name       string `json:"name"`
	Domain     string `json:"domain"`
	Path       string `json:"path"` // e.g. "/sub"
	BackendURL string `json:"backend_url"`
	Cert       string `json:"cert,omitempty"`
	Key        string `json:"key,omitempty"`
}

// FakeSite is what unrecognised traffic is spliced to: a harmless local
// TLS site, so probes see a website instead of the proxy core.
type FakeSite struct {
	Domain  string `json:"domain,omitempty"` // public name the fake cert is issued for
	TLSHost string `json:"tls_host"`         // default SNI backend, usually 127.0.0.1
	TLSPort int    `json:"tls_port"`
	Root    string `json:"root"` // static site root served on TLSPort
	Cert    string `json:"cert,omitempty"`
	Key     string `json:"key,omitempty"`
}

// Nginx holds the transactional-apply settings: where the generated
// files live, where backups go, and the exact commands used to test and
// reload. Commands are argv arrays, never shell strings.
type Nginx struct {
	StreamConfPath string   `json:"stream_conf_path,omitempty"` // default "out/stream.conf"
	HTTPConfPath   string   `json:"http_conf_path,omitempty"`   // default "out/gateway.conf"
	BackupDir      string   `json:"backup_dir,omitempty"`       // default "out/backups"
	TestCommand    []string `json:"test_command,omitempty"`     // default ["nginx","-t","-q"]
	ReloadCommand  []string `json:"reload_command,omitempty"`   // default ["nginx","-s","reload"]
	// DryRun skips the test/reload commands. Local development only:
	// on a real server it would apply an unvalidated config.
	DryRun bool `json:"dry_run,omitempty"`
}

// Certs holds ACME certificate-management settings. Secrets never live
// here: the Cloudflare token is read from the environment or from
// CloudflareTokenFile (mode 0600), never from this config.
type Certs struct {
	Email               string `json:"email,omitempty"`                 // ACME account contact
	Production          bool   `json:"production,omitempty"`            // false = Let's Encrypt staging
	Method              string `json:"method,omitempty"`                // "dns" (Cloudflare) or "http" (webroot)
	Webroot             string `json:"webroot,omitempty"`               // HTTP-01 challenge root
	CertDir             string `json:"cert_dir,omitempty"`              // default /etc/dargah/certs
	CloudflareTokenFile string `json:"cloudflare_token_file,omitempty"` // default <config dir>/cloudflare.token
	CloudflareAPIBase   string `json:"cloudflare_api_base,omitempty"`   // override for tests/proxies
	DirectoryURL        string `json:"directory_url,omitempty"`         // override ACME directory (tests)
}

type Config struct {
	Panel       Panel `json:"panel"`
	ListenPorts []int `json:"listen_ports"` // public ports nginx fronts
	// GatewayPort is the loopback port where nginx terminates TLS for
	// HTTP services. The stream front splices their domains here, so it
	// must not collide with a public listen port. Zero means 10445.
	GatewayPort  int           `json:"gateway_port,omitempty"`
	SNIRoutes    []SNIRoute    `json:"sni_routes"`
	HTTPServices []HTTPService `json:"http_services"`
	FakeSite     FakeSite      `json:"fake_site"`
	Nginx        Nginx         `json:"nginx,omitempty"`
	Certs        Certs         `json:"certs,omitempty"`
}

const (
	DefaultGatewayPort = 10445
	DefaultFakeTLSPort = 10444
)

// Default returns a fresh-install configuration: panel on loopback, one
// front port (443), no routes yet.
func Default() *Config {
	return &Config{
		Panel:       Panel{Listen: "127.0.0.1", Port: 18080, BasePath: "/dargah"},
		ListenPorts: []int{443},
		GatewayPort: DefaultGatewayPort,
		FakeSite: FakeSite{
			TLSHost: "127.0.0.1",
			TLSPort: DefaultFakeTLSPort,
			Root:    "/var/www/dargah-fake",
		},
		Nginx: Nginx{
			StreamConfPath: "out/stream.conf",
			HTTPConfPath:   "out/gateway.conf",
			BackupDir:      "out/backups",
		},
	}
}

// Load reads and parses the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save writes the config atomically (temp file + rename) with 0600
// permissions: the file can hold secrets, and a crash mid-write must
// never leave a truncated config behind.
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".dargah-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// EffectiveGatewayPort returns the gateway port, applying the default.
func (c *Config) EffectiveGatewayPort() int {
	if c.GatewayPort == 0 {
		return DefaultGatewayPort
	}
	return c.GatewayPort
}

// EffectiveFakeTLSPort returns the fake-site TLS port, applying the default.
func (c *Config) EffectiveFakeTLSPort() int {
	if c.FakeSite.TLSPort == 0 {
		return DefaultFakeTLSPort
	}
	return c.FakeSite.TLSPort
}

// NginxPaths returns the apply targets with defaults filled in.
func (c *Config) NginxPaths() (streamPath, httpPath, backupDir string) {
	streamPath = c.Nginx.StreamConfPath
	if streamPath == "" {
		streamPath = "out/stream.conf"
	}
	httpPath = c.Nginx.HTTPConfPath
	if httpPath == "" {
		httpPath = "out/gateway.conf"
	}
	backupDir = c.Nginx.BackupDir
	if backupDir == "" {
		backupDir = "out/backups"
	}
	return streamPath, httpPath, backupDir
}

// ApplyBlockers lists reasons a transactional apply must not start.
// The panel and CLI check this before any backup or file write: a
// generated `listen ... ssl` block without a certificate is rejected
// by real nginx, so applying it would only churn backups and roll
// back. The default config intentionally has no certificate yet — the
// panel still starts, but apply stops with a clear message naming the
// section whose certificate is missing.
func (c *Config) ApplyBlockers() []string {
	var blockers []string
	check := func(label, cert, key string) {
		if cert == "" && key == "" {
			blockers = append(blockers, label+": certificate and key are not configured")
			return
		}
		if cert == "" || key == "" {
			blockers = append(blockers, label+": cert and key must be set together")
			return
		}
		for _, item := range []struct{ kind, path string }{
			{"certificate", cert},
			{"key", key},
		} {
			info, err := os.Stat(item.path)
			if err != nil {
				blockers = append(blockers, fmt.Sprintf("%s: %s file %s is not accessible", label, item.kind, item.path))
			} else if info.IsDir() {
				blockers = append(blockers, fmt.Sprintf("%s: %s path %s is a directory", label, item.kind, item.path))
			}
		}
	}
	check("fake_site", c.FakeSite.Cert, c.FakeSite.Key)
	seenDomains := map[string]bool{}
	for _, s := range c.HTTPServices {
		if seenDomains[s.Domain] {
			continue // one server block per domain, one certificate
		}
		seenDomains[s.Domain] = true
		check(fmt.Sprintf("http service %q (%s)", s.Name, s.Domain), s.Cert, s.Key)
	}
	return blockers
}

// --- validation -----------------------------------------------------------

var (
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	basePathRe = regexp.MustCompile(`^/[A-Za-z0-9/_-]*$`)
)

// ValidHostname reports whether s is a plain DNS hostname (lowercase).
func ValidHostname(s string) bool {
	return len(s) <= 253 && hostnameRe.MatchString(s)
}

// ValidSNI reports whether s is an exact SNI name or a "*.example.com"
// wildcard. SNI names are case-insensitive; callers should lowercase
// before storing, and Validate rejects uppercase so the stored form is
// always canonical.
func ValidSNI(s string) bool {
	host := strings.TrimPrefix(s, "*.")
	return strings.Contains(host, ".") && ValidHostname(host)
}

// ValidServiceURL reports whether u is an https URL, or an http URL
// pointing at localhost (local test servers such as Pebble).
func ValidServiceURL(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// ValidHost reports whether s is an IP address or hostname usable as a
// backend/listen host in a generated config.
func ValidHost(s string) bool {
	if s == "localhost" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return true
	}
	return ValidHostname(s)
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// nginxSafe rejects values that could break out of a generated directive.
func nginxSafe(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
		switch r {
		case ';', '{', '}', '"', '\'', '`', '$', '#':
			return false
		}
	}
	return true
}

func validName(s string) bool {
	if len([]rune(s)) > 64 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
		switch r {
		case ';', '{', '}', '<', '>', '"', '\'', '`', '\\':
			return false
		}
	}
	return true
}

func validPath(s string, absolute bool) bool {
	if s == "" || !nginxSafe(s) {
		return false
	}
	if absolute && !filepath.IsAbs(s) {
		return false
	}
	return true
}

// Validate rejects configurations the generator cannot honour, so bad
// input fails at load time instead of inside a generated nginx file.
func (c *Config) Validate() error {
	if !validPort(c.Panel.Port) {
		return fmt.Errorf("panel.port %d out of range", c.Panel.Port)
	}
	if c.Panel.Listen != "" && !ValidHost(c.Panel.Listen) {
		return fmt.Errorf("panel.listen %q is not a valid host", c.Panel.Listen)
	}
	if c.Panel.BasePath != "" {
		bp := c.Panel.BasePath
		if !basePathRe.MatchString(bp) || strings.Contains(bp, "//") ||
			(len(bp) > 1 && strings.HasSuffix(bp, "/")) {
			return fmt.Errorf("panel.base_path %q is invalid", bp)
		}
	}
	if c.Panel.SessionSecret != "" && len(c.Panel.SessionSecret) < 16 {
		return fmt.Errorf("panel.session_secret is too short")
	}
	if len(c.ListenPorts) == 0 {
		return fmt.Errorf("listen_ports must not be empty")
	}
	listenSeen := map[int]bool{}
	for _, p := range c.ListenPorts {
		if !validPort(p) {
			return fmt.Errorf("listen port %d out of range", p)
		}
		if listenSeen[p] {
			return fmt.Errorf("duplicate listen port %d", p)
		}
		listenSeen[p] = true
	}
	if c.GatewayPort != 0 {
		if !validPort(c.GatewayPort) {
			return fmt.Errorf("gateway_port %d out of range", c.GatewayPort)
		}
		if listenSeen[c.GatewayPort] {
			return fmt.Errorf("gateway_port %d collides with a public listen port", c.GatewayPort)
		}
	}
	if c.FakeSite.Domain != "" && !ValidSNI(c.FakeSite.Domain) {
		return fmt.Errorf("fake_site.domain %q is invalid", c.FakeSite.Domain)
	}
	if c.FakeSite.TLSHost != "" && !ValidHost(c.FakeSite.TLSHost) {
		return fmt.Errorf("fake_site.tls_host %q is not a valid host", c.FakeSite.TLSHost)
	}
	if c.FakeSite.TLSPort != 0 && !validPort(c.FakeSite.TLSPort) {
		return fmt.Errorf("fake_site.tls_port %d out of range", c.FakeSite.TLSPort)
	}
	if c.FakeSite.Root != "" && !validPath(c.FakeSite.Root, true) {
		return fmt.Errorf("fake_site.root %q is invalid", c.FakeSite.Root)
	}
	if (c.FakeSite.Cert == "") != (c.FakeSite.Key == "") {
		return fmt.Errorf("fake_site: cert and key must be set together")
	}
	for _, p := range []string{c.FakeSite.Cert, c.FakeSite.Key} {
		if p != "" && !validPath(p, true) {
			return fmt.Errorf("fake_site cert/key path %q is invalid", p)
		}
	}

	seen := map[string]bool{}
	for _, r := range c.SNIRoutes {
		if !ValidSNI(r.SNI) {
			return fmt.Errorf("sni route %q: invalid sni (lowercase hostname or *.wildcard)", r.SNI)
		}
		if !validName(r.Name) {
			return fmt.Errorf("sni route %q: invalid name", r.SNI)
		}
		if r.BackendHost != "" && !ValidHost(r.BackendHost) {
			return fmt.Errorf("sni route %q: backend_host %q is not a valid host", r.SNI, r.BackendHost)
		}
		if !validPort(r.BackendPort) {
			return fmt.Errorf("sni route %q: backend port %d out of range", r.SNI, r.BackendPort)
		}
		portSeen := map[int]bool{}
		for _, p := range r.Ports {
			if !validPort(p) {
				return fmt.Errorf("sni route %q: port %d out of range", r.SNI, p)
			}
			if !listenSeen[p] {
				return fmt.Errorf("sni route %q: port %d is not in listen_ports, the route would never be active", r.SNI, p)
			}
			if portSeen[p] {
				return fmt.Errorf("sni route %q: duplicate port %d", r.SNI, p)
			}
			portSeen[p] = true
		}
		key := strings.ToLower(r.SNI)
		if seen[key] {
			return fmt.Errorf("duplicate sni route %q", r.SNI)
		}
		seen[key] = true
	}

	serviceSeen := map[string]bool{}
	domainCerts := map[string][2]string{}
	for _, s := range c.HTTPServices {
		if !validName(s.Name) || s.Name == "" {
			return fmt.Errorf("http service %q: name is required and must be plain text", s.Name)
		}
		if !ValidSNI(s.Domain) {
			return fmt.Errorf("http service %q: domain %q is invalid", s.Name, s.Domain)
		}
		path := s.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || !nginxSafe(path) {
			return fmt.Errorf("http service %q: path %q is invalid", s.Name, s.Path)
		}
		if err := validateBackendURL(s.BackendURL); err != nil {
			return fmt.Errorf("http service %q: %w", s.Name, err)
		}
		if (s.Cert == "") != (s.Key == "") {
			return fmt.Errorf("http service %q: cert and key must be set together", s.Name)
		}
		for _, p := range []string{s.Cert, s.Key} {
			if p != "" && !validPath(p, true) {
				return fmt.Errorf("http service %q: cert/key path %q is invalid", s.Name, p)
			}
		}
		if previous, ok := domainCerts[s.Domain]; ok && previous != [2]string{s.Cert, s.Key} {
			return fmt.Errorf("http services on %q must share one cert/key pair", s.Domain)
		}
		domainCerts[s.Domain] = [2]string{s.Cert, s.Key}
		key := s.Domain + " " + path
		if serviceSeen[key] {
			return fmt.Errorf("duplicate http service %q %q", s.Domain, path)
		}
		serviceSeen[key] = true
	}

	switch c.Certs.Method {
	case "", "dns", "http":
	default:
		return fmt.Errorf("certs.method %q must be \"dns\" or \"http\"", c.Certs.Method)
	}
	for _, p := range []string{c.Certs.Webroot, c.Certs.CertDir, c.Certs.CloudflareTokenFile} {
		if p != "" && !validPath(p, true) {
			return fmt.Errorf("certs path %q is invalid", p)
		}
	}
	if c.Certs.Email != "" && (strings.ContainsAny(c.Certs.Email, " \t\r\n") || !strings.Contains(c.Certs.Email, "@")) {
		return fmt.Errorf("certs.email %q is invalid", c.Certs.Email)
	}
	for _, u := range []string{c.Certs.DirectoryURL, c.Certs.CloudflareAPIBase} {
		if u != "" && !ValidServiceURL(u) {
			return fmt.Errorf("certs URL %q must be https (http only for localhost)", u)
		}
	}

	streamPath, httpPath, backupDir := c.NginxPaths()
	for _, p := range []string{streamPath, httpPath, backupDir} {
		if !validPath(p, false) {
			return fmt.Errorf("nginx path %q is invalid", p)
		}
	}
	if streamPath == httpPath {
		return fmt.Errorf("nginx stream and http config paths must differ")
	}
	for _, cmd := range [][]string{c.Nginx.TestCommand, c.Nginx.ReloadCommand} {
		for _, arg := range cmd {
			if arg == "" || strings.ContainsAny(arg, "\n\r\x00") {
				return fmt.Errorf("nginx command argument %q is invalid", arg)
			}
		}
	}
	return nil
}

func validateBackendURL(raw string) error {
	if raw == "" || !nginxSafe(raw) {
		return fmt.Errorf("backend_url is required and must not contain spaces or nginx syntax")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("backend_url %q does not parse: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("backend_url %q: scheme must be http or https", raw)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("backend_url %q: host is required, userinfo/fragment are not allowed", raw)
	}
	host := u.Hostname()
	if !ValidHost(host) {
		return fmt.Errorf("backend_url %q: host %q is invalid", raw, host)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || !validPort(n) {
			return fmt.Errorf("backend_url %q: port is invalid", raw)
		}
	}
	return nil
}
