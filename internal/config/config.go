// Package config owns Dargah's single source of truth: one JSON file,
// written atomically with 0600 permissions, shared by the CLI and the
// web panel so a change made in one is immediately visible in the other.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Panel holds the web panel's own settings. The panel binds to loopback
// by default: on a deployed server it is meant to be reached through
// nginx (TLS + the operator's domain), never exposed raw on 0.0.0.0.
type Panel struct {
	Listen   string `json:"listen"`    // bind address, default "127.0.0.1"
	Port     int    `json:"port"`      // panel port
	BasePath string `json:"base_path"` // URL prefix the panel is served under
}

// SNIRoute sends TLS connections whose SNI matches SNI to a backend,
// without decrypting them (nginx ssl_preread + splice). This is the
// REALITY-front building block: the public port stays the same, the
// backend (e.g. Xray) moves to a local port.
type SNIRoute struct {
	SNI         string `json:"sni"`          // exact name or "*.example.com" wildcard
	BackendHost string `json:"backend_host"` // usually "127.0.0.1"
	BackendPort int    `json:"backend_port"`
	Ports       []int  `json:"ports"` // public listen ports this route applies to; empty = all
}

// HTTPService is a TLS-terminating reverse-proxy entry: nginx terminates
// TLS for Domain and proxies Path to a local backend.
type HTTPService struct {
	Name       string `json:"name"`
	Domain     string `json:"domain"`
	Path       string `json:"path"` // e.g. "/sub"
	BackendURL string `json:"backend_url"`
	Cert       string `json:"cert"`
	Key        string `json:"key"`
}

// FakeSite is what unrecognised traffic is spliced to: a harmless local
// TLS site, so probes see a website instead of the proxy core.
type FakeSite struct {
	TLSHost string `json:"tls_host"` // default SNI backend, usually 127.0.0.1
	TLSPort int    `json:"tls_port"`
	Root    string `json:"root"` // static site root served on TLSPort
	Cert    string `json:"cert"`
	Key     string `json:"key"`
}

type Config struct {
	Panel        Panel         `json:"panel"`
	ListenPorts  []int         `json:"listen_ports"` // public ports nginx fronts
	SNIRoutes    []SNIRoute    `json:"sni_routes"`
	HTTPServices []HTTPService `json:"http_services"`
	FakeSite     FakeSite      `json:"fake_site"`
}

// Default returns a fresh-install configuration: panel on loopback, one
// front port (443), no routes yet.
func Default() *Config {
	return &Config{
		Panel:       Panel{Listen: "127.0.0.1", Port: 18080, BasePath: "/dargah"},
		ListenPorts: []int{443},
		FakeSite: FakeSite{
			TLSHost: "127.0.0.1",
			TLSPort: 10444,
			Root:    "/var/www/dargah-fake",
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
	if err := json.Unmarshal(b, &c); err != nil {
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
	dir := filepath.Dir(path)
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
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Validate rejects configurations the generator cannot honour, so bad
// input fails at load time instead of inside a generated nginx file.
func (c *Config) Validate() error {
	if c.Panel.Port < 1 || c.Panel.Port > 65535 {
		return fmt.Errorf("panel.port %d out of range", c.Panel.Port)
	}
	if len(c.ListenPorts) == 0 {
		return fmt.Errorf("listen_ports must not be empty")
	}
	for _, p := range c.ListenPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("listen port %d out of range", p)
		}
	}
	seen := map[string]bool{}
	for _, r := range c.SNIRoutes {
		if r.SNI == "" {
			return fmt.Errorf("sni route with empty sni")
		}
		if r.BackendPort < 1 || r.BackendPort > 65535 {
			return fmt.Errorf("sni route %q: backend port %d out of range", r.SNI, r.BackendPort)
		}
		if seen[r.SNI] {
			return fmt.Errorf("duplicate sni route %q", r.SNI)
		}
		seen[r.SNI] = true
	}
	for _, s := range c.HTTPServices {
		if s.Domain == "" || s.BackendURL == "" {
			return fmt.Errorf("http service %q: domain and backend_url are required", s.Name)
		}
	}
	return nil
}
