// Package certmgr manages certificates for the fake site domain and
// HTTP service domains: ACME issuance (dns-01 via Cloudflare, http-01
// via webroot), validation, atomic replacement with backup, nginx
// apply with rollback, renewal policy and status. SNI route backends
// (e.g. REALITY) keep their own certificates; Dargah never touches
// those.
package certmgr

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xnexor/dargah/internal/acme"
	"github.com/xnexor/dargah/internal/apply"
	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/nginx"
)

// RenewBefore is the renewal window: renew when fewer days remain.
const RenewBefore = 30 * 24 * time.Hour

// Options controls issuance. Zero values fall back to config.
type Options struct {
	Method          string // "dns" or "http"
	Production      bool   // explicit production choice
	Staging         bool   // explicit staging choice (overrides config)
	DirectoryURL    string // explicit ACME directory (tests)
	CAFile          string // extra CA to trust (local ACME test servers)
	Email           string
	Webroot         string
	TokenFile       string
	Force           bool // issue/renew even when not due
	NoApply         bool // write certs only, skip nginx apply
	Stdout          io.Writer
	Now             func() time.Time
	PropagationWait time.Duration // DNS TXT wait; 0 = default 2m, negative = no wait
}

// Manager binds a config file to certificate operations.
type Manager struct {
	ConfigPath string
	Opts       Options
}

func (m *Manager) out() io.Writer {
	if m.Opts.Stdout != nil {
		return m.Opts.Stdout
	}
	return os.Stdout
}

func (m *Manager) now() time.Time {
	if m.Opts.Now != nil {
		return m.Opts.Now()
	}
	return time.Now()
}

func (m *Manager) printf(format string, args ...any) {
	fmt.Fprintf(m.out(), format+"\n", args...)
}

// Target is one domain needing a certificate.
type Target struct {
	Domain string
	Kind   string // "fake_site" or "http_service"
}

// Targets lists certificate domains: fake site domain plus unique HTTP
// service domains.
func Targets(cfg *config.Config) []Target {
	var targets []Target
	seen := map[string]bool{}
	if cfg.FakeSite.Domain != "" {
		targets = append(targets, Target{Domain: cfg.FakeSite.Domain, Kind: "fake_site"})
		seen[cfg.FakeSite.Domain] = true
	}
	for _, s := range cfg.HTTPServices {
		if !seen[s.Domain] {
			targets = append(targets, Target{Domain: s.Domain, Kind: "http_service"})
			seen[s.Domain] = true
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Domain < targets[j].Domain })
	return targets
}

func (m *Manager) certDir(cfg *config.Config) string {
	if cfg.Certs.CertDir != "" {
		return cfg.Certs.CertDir
	}
	return filepath.Join(filepath.Dir(m.ConfigPath), "certs")
}

// CertPaths returns the managed cert/key paths for a domain.
func (m *Manager) CertPaths(cfg *config.Config, domain string) (certPath, keyPath string) {
	base := strings.ReplaceAll(strings.TrimPrefix(domain, "*."), "*", "wildcard")
	if strings.HasPrefix(domain, "*.") {
		base = "wildcard." + strings.TrimPrefix(domain, "*.")
	}
	dir := m.certDir(cfg)
	return filepath.Join(dir, base+".crt"), filepath.Join(dir, base+".key")
}

// Status is one domain's certificate state.
type Status struct {
	Domain   string
	Kind     string
	CertPath string
	Exists   bool
	NotAfter time.Time
	DaysLeft int
	State    string // "missing", "ok", "expiring", "expired", "invalid", "wrong-env"
	Detail   string
	Env      string // "staging", "production", "custom", "unknown", "" when missing
}

// Statuses reports every target's certificate state without network.
func (m *Manager) Statuses(cfg *config.Config) []Status {
	var out []Status
	for _, target := range Targets(cfg) {
		certPath, _ := m.CertPaths(cfg, target.Domain)
		// Prefer the path actually configured for the domain.
		if configured := configuredCertPath(cfg, target); configured != "" {
			certPath = configured
		}
		st := Status{Domain: target.Domain, Kind: target.Kind, CertPath: certPath}
		leaf, err := readLeaf(certPath)
		switch {
		case os.IsNotExist(err):
			st.State = "missing"
		case err != nil:
			st.Exists = true
			st.State = "invalid"
			st.Detail = err.Error()
		default:
			st.Exists = true
			st.NotAfter = leaf.NotAfter
			st.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
			st.Env = certEnvironment(certPath, leaf)
			selected := environmentName(m.directoryURL(cfg))
			switch {
			case m.now().After(leaf.NotAfter):
				st.State = "expired"
			case st.Env != "unknown" && st.Env != selected:
				// A staging certificate must not linger after
				// production is enabled (or the reverse via the
				// panel): it needs reissuing however valid its
				// dates are.
				st.State = "wrong-env"
				st.Detail = fmt.Sprintf("certificate is %s but %s is selected", st.Env, selected)
			case leaf.NotAfter.Sub(m.now()) < RenewBefore:
				st.State = "expiring"
			default:
				st.State = "ok"
			}
		}
		out = append(out, st)
	}
	return out
}

func configuredCertPath(cfg *config.Config, target Target) string {
	if target.Kind == "fake_site" {
		return cfg.FakeSite.Cert
	}
	for _, s := range cfg.HTTPServices {
		if s.Domain == target.Domain {
			return s.Cert
		}
	}
	return ""
}

func readLeaf(certPath string) (*x509.Certificate, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", certPath)
	}
	return x509.ParseCertificate(block.Bytes)
}

// NeedsRenewal reports whether a status is due for renewal.
func NeedsRenewal(st Status) bool {
	return st.State == "missing" || st.State == "expiring" ||
		st.State == "expired" || st.State == "invalid" || st.State == "wrong-env"
}

// environmentName classifies an ACME directory URL.
func environmentName(directoryURL string) string {
	switch directoryURL {
	case acme.StagingDirectory:
		return "staging"
	case acme.ProductionDirectory:
		return "production"
	default:
		return "custom"
	}
}

// certEnvironment determines which environment issued the certificate
// at certPath: from the metadata file written at issuance, falling
// back to the issuer name. "unknown" never forces reissuance.
func certEnvironment(certPath string, leaf *x509.Certificate) string {
	metaPath := strings.TrimSuffix(certPath, ".crt") + ".json"
	if data, err := os.ReadFile(metaPath); err == nil {
		var meta metadata
		if err := json.Unmarshal(data, &meta); err == nil && meta.DirectoryURL != "" {
			return environmentName(meta.DirectoryURL)
		}
	}
	issuer := leaf.Issuer.CommonName
	for _, org := range leaf.Issuer.Organization {
		issuer += " " + org
	}
	switch {
	case strings.Contains(strings.ToUpper(issuer), "STAGING"):
		return "staging"
	case strings.Contains(issuer, "Let's Encrypt"):
		return "production"
	default:
		return "unknown"
	}
}

// directoryURL resolves staging vs production. Staging is the default;
// production requires an explicit flag or config choice.
func (m *Manager) directoryURL(cfg *config.Config) string {
	if m.Opts.DirectoryURL != "" {
		return m.Opts.DirectoryURL
	}
	if cfg.Certs.DirectoryURL != "" {
		return cfg.Certs.DirectoryURL
	}
	if m.Opts.Staging {
		return acme.StagingDirectory
	}
	if m.Opts.Production || cfg.Certs.Production {
		return acme.ProductionDirectory
	}
	return acme.StagingDirectory
}

func (m *Manager) method(cfg *config.Config) string {
	if m.Opts.Method != "" {
		return m.Opts.Method
	}
	if cfg.Certs.Method != "" {
		return cfg.Certs.Method
	}
	return "dns"
}

// cloudflareToken reads the token from the environment or a 0600 file.
// It is never taken from the main config and never logged.
func (m *Manager) cloudflareToken(cfg *config.Config) (string, error) {
	if token := os.Getenv("CLOUDFLARE_API_TOKEN"); token != "" {
		return token, nil
	}
	path := m.Opts.TokenFile
	if path == "" {
		path = cfg.Certs.CloudflareTokenFile
	}
	if path == "" {
		path = filepath.Join(filepath.Dir(m.ConfigPath), "cloudflare.token")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("cloudflare token not found: set CLOUDFLARE_API_TOKEN or create %s with mode 0600", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("cloudflare token file %s has mode %o; chmod 600 it first", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("cloudflare token file %s is empty", path)
	}
	return token, nil
}

func (m *Manager) solver(cfg *config.Config, domain string) (acme.Solver, error) {
	switch m.method(cfg) {
	case "dns":
		token, err := m.cloudflareToken(cfg)
		if err != nil {
			return nil, err
		}
		apiBase := cfg.Certs.CloudflareAPIBase
		if apiBase == "" {
			apiBase = "https://api.cloudflare.com/client/v4"
		}
		wait := m.Opts.PropagationWait
		if wait == 0 {
			wait = 2 * time.Minute
		}
		if wait < 0 {
			wait = 0
		}
		return &cloudflareSolver{apiBase: apiBase, token: token, PropagationWait: wait}, nil
	case "http":
		if strings.HasPrefix(domain, "*.") {
			return nil, fmt.Errorf("wildcard domain %s requires dns-01; http-01 cannot validate wildcards", domain)
		}
		webroot := m.Opts.Webroot
		if webroot == "" {
			webroot = cfg.Certs.Webroot
		}
		if webroot == "" {
			return nil, fmt.Errorf("http-01 needs a webroot: set certs.webroot or pass --webroot")
		}
		return &httpSolver{webroot: webroot}, nil
	default:
		return nil, fmt.Errorf("unknown cert method %q (want dns or http)", m.method(cfg))
	}
}

// acquireLock takes the cert-operation lock so two renewals never run
// at once (also protects Let's Encrypt rate limits).
func (m *Manager) acquireLock(cfg *config.Config) (func(), error) {
	dir := m.certDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return acquireLockFile(dir, m.now())
}

// Issue obtains certificates for the named domains (or all targets).
// Existing healthy certificates are skipped unless Force, respecting
// rate limits.
func (m *Manager) Issue(domains []string) error {
	return m.run(domains, false)
}

// Renew renews only certificates due within RenewBefore, unless Force.
func (m *Manager) Renew(domains []string) error {
	return m.run(domains, true)
}

func (m *Manager) run(domains []string, renewOnly bool) error {
	cfg, err := config.Load(m.ConfigPath)
	if err != nil {
		return err
	}
	if !config.ValidServiceURL(m.directoryURL(cfg)) {
		return fmt.Errorf("ACME directory %q must be https (http only for localhost)", m.directoryURL(cfg))
	}
	if cfg.Certs.CloudflareAPIBase != "" && !config.ValidServiceURL(cfg.Certs.CloudflareAPIBase) {
		return fmt.Errorf("cloudflare API base %q must be https (http only for localhost)", cfg.Certs.CloudflareAPIBase)
	}
	targets := Targets(cfg)
	if len(targets) == 0 {
		return fmt.Errorf("no certificate targets: set fake_site.domain or add an HTTP service")
	}
	if len(domains) > 0 {
		var filtered []Target
		for _, d := range domains {
			found := false
			for _, t := range targets {
				if t.Domain == d {
					filtered = append(filtered, t)
					found = true
				}
			}
			if !found {
				return fmt.Errorf("domain %s is not a certificate target (fake site domain or HTTP service domain)", d)
			}
		}
		targets = filtered
	}
	release, err := m.acquireLock(cfg)
	if err != nil {
		return err
	}
	defer release()

	statusByDomain := map[string]Status{}
	for _, st := range m.Statuses(cfg) {
		statusByDomain[st.Domain] = st
	}
	var failures []string
	var rollbacks []func()
	issued := 0
	for _, target := range targets {
		st := statusByDomain[target.Domain]
		if !m.Opts.Force && !NeedsRenewal(st) {
			m.printf("%s: certificate ok (%d days left); skipping (use --force to reissue)", target.Domain, st.DaysLeft)
			continue
		}
		if renewOnly && !m.Opts.Force && st.State == "missing" {
			// Renewal timer should not silently do first issuance for
			// a domain the operator never issued; but missing cert
			// blocks apply, so issue it and say so.
			m.printf("%s: no certificate yet; issuing", target.Domain)
		}
		rollback, err := m.issueOne(cfg, target)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", target.Domain, err))
			continue
		}
		issued++
		rollbacks = append(rollbacks, rollback)
		// Reload config: issueOne updated cert paths.
		if reloaded, err := config.Load(m.ConfigPath); err == nil {
			cfg = reloaded
		}
	}
	// One nginx apply for the whole batch: applying after the first
	// certificate would fail while another target has none yet, and
	// roll the first one back. If the batch apply fails, every new
	// certificate in the batch is rolled back.
	if issued > 0 && !m.Opts.NoApply {
		if err := m.applyNginx(cfg); err != nil {
			for i := len(rollbacks) - 1; i >= 0; i-- {
				rollbacks[i]()
			}
			return fmt.Errorf("nginx apply failed, previous certificates restored: %w", err)
		}
		m.printf("nginx reloaded with new certificates")
	}
	if len(failures) > 0 {
		return fmt.Errorf("certificate failures:\n  %s", strings.Join(failures, "\n  "))
	}
	return nil
}

// metadata recorded next to each managed certificate.
type metadata struct {
	Domain       string    `json:"domain"`
	DirectoryURL string    `json:"directory_url"`
	Method       string    `json:"method"`
	IssuedAt     time.Time `json:"issued_at"`
	NotAfter     time.Time `json:"not_after"`
}

func (m *Manager) issueOne(cfg *config.Config, target Target) (func(), error) {
	directory := m.directoryURL(cfg)
	m.printf("%s: requesting certificate via %s from %s", target.Domain, m.method(cfg), directory)
	solver, err := m.solver(cfg, target.Domain)
	if err != nil {
		return nil, err
	}
	certDir := m.certDir(cfg)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, err
	}
	accountName := "account.key"
	if directory == acme.StagingDirectory {
		accountName = "account-staging.key"
	}
	accountKey, err := acme.LoadOrCreateAccountKey(filepath.Join(certDir, accountName))
	if err != nil {
		return nil, err
	}
	email := m.Opts.Email
	if email == "" {
		email = cfg.Certs.Email
	}
	client, err := acme.NewClient(directory, email, accountKey, m.Opts.CAFile)
	if err != nil {
		return nil, err
	}
	chainPEM, certKey, err := client.Obtain(target.Domain, solver)
	if err != nil {
		return nil, err
	}
	if err := ValidateChain(chainPEM, certKey, target.Domain, m.now()); err != nil {
		return nil, fmt.Errorf("new certificate failed validation, keeping the old one: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	leaf, err := readLeafBytes(chainPEM)
	if err != nil {
		return nil, err
	}
	meta := metadata{
		Domain: target.Domain, DirectoryURL: directory, Method: m.method(cfg),
		IssuedAt: m.now(), NotAfter: leaf.NotAfter,
	}
	return m.installCert(cfg, target, chainPEM, keyPEM, meta)
}

func readLeafBytes(chainPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(chainPEM)
	if block == nil {
		return nil, fmt.Errorf("certificate chain is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ValidateChain checks the leaf name, expiry, key pairing and that
// each certificate is signed by the next in the chain. Trust-anchor
// verification is left to clients (staging roots are not in system
// pools), but a broken or mismatched chain never reaches disk.
func ValidateChain(chainPEM []byte, certKey *ecdsa.PrivateKey, domain string, now time.Time) error {
	var certs []*x509.Certificate
	rest := chainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse certificate in chain: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return fmt.Errorf("certificate chain is empty")
	}
	leaf := certs[0]
	if err := leaf.VerifyHostname(domain); err != nil {
		return fmt.Errorf("certificate is not valid for %s: %w", domain, err)
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("certificate is not valid yet (from %s)", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("certificate already expired (%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !leafPub.Equal(&certKey.PublicKey) {
		return fmt.Errorf("certificate does not match the generated private key")
	}
	for i := 0; i+1 < len(certs); i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			return fmt.Errorf("certificate chain broken at %d: %w", i, err)
		}
		if now.After(certs[i+1].NotAfter) {
			return fmt.Errorf("intermediate certificate expired (%s)", certs[i+1].NotAfter.Format(time.RFC3339))
		}
	}
	return nil
}

// installCert atomically replaces cert/key (backing up the old pair)
// and points the config at the managed paths. It returns a rollback
// function restoring the previous cert, key and config; the caller
// applies nginx once for the whole batch and rolls back on failure.
func (m *Manager) installCert(cfg *config.Config, target Target, chainPEM, keyPEM []byte, meta metadata) (func(), error) {
	certPath, keyPath := m.CertPaths(cfg, target.Domain)
	metaPath := strings.TrimSuffix(certPath, ".crt") + ".json"

	type backup struct {
		path string
		data []byte
		perm os.FileMode
	}
	var backups []backup
	var created []string
	snapshot := func(path string) {
		if data, err := os.ReadFile(path); err == nil {
			perm := os.FileMode(0o644)
			if info, err := os.Stat(path); err == nil {
				perm = info.Mode().Perm()
			}
			backups = append(backups, backup{path, data, perm})
		} else {
			created = append(created, path)
		}
	}
	for _, p := range []string{certPath, keyPath, metaPath, m.ConfigPath} {
		snapshot(p)
	}
	// Timestamped backup copies of the previous pair, kept on disk.
	stamp := m.now().Format("20060102-150405")
	for _, b := range backups {
		if b.path == certPath || b.path == keyPath {
			backupPath := b.path + "." + stamp + ".bak"
			os.WriteFile(backupPath, b.data, b.perm)
			m.printf("backed up %s -> %s", b.path, backupPath)
		}
	}
	rollback := func() {
		for _, b := range backups {
			writeAtomic(b.path, b.data, b.perm)
		}
		for _, p := range created {
			os.Remove(p)
		}
	}

	metaJSON, _ := json.MarshalIndent(meta, "", "  ")
	if err := writeAtomic(keyPath, keyPEM, 0o600); err != nil {
		rollback()
		return nil, err
	}
	if err := writeAtomic(certPath, chainPEM, 0o644); err != nil {
		rollback()
		return nil, err
	}
	if err := writeAtomic(metaPath, append(metaJSON, '\n'), 0o644); err != nil {
		rollback()
		return nil, err
	}

	// Point config at the managed paths.
	if target.Kind == "fake_site" {
		cfg.FakeSite.Cert, cfg.FakeSite.Key = certPath, keyPath
	}
	for i := range cfg.HTTPServices {
		if cfg.HTTPServices[i].Domain == target.Domain {
			cfg.HTTPServices[i].Cert, cfg.HTTPServices[i].Key = certPath, keyPath
		}
	}
	if err := cfg.Save(m.ConfigPath); err != nil {
		rollback()
		return nil, err
	}
	m.printf("%s: certificate installed (expires %s)",
		target.Domain, meta.NotAfter.Format("2006-01-02"))
	return rollback, nil
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// applyNginx runs the same transactional apply as the panel/CLI.
func (m *Manager) applyNginx(cfg *config.Config) error {
	if blockers := cfg.ApplyBlockers(); len(blockers) > 0 {
		return fmt.Errorf("missing certificates: %s", strings.Join(blockers, "; "))
	}
	streamPath, httpPath, backupDir := cfg.NginxPaths()
	applier := &apply.Applier{
		BackupDir:     backupDir,
		TestCommand:   cfg.Nginx.TestCommand,
		ReloadCommand: cfg.Nginx.ReloadCommand,
		DryRun:        cfg.Nginx.DryRun,
	}
	result := applier.Apply([]apply.File{
		{Path: streamPath, Content: nginx.RenderStream(cfg)},
		{Path: httpPath, Content: nginx.RenderHTTP(cfg)},
	})
	if !result.OK {
		return fmt.Errorf("%s", result.Message)
	}
	return nil
}
