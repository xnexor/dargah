package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRejectsNginxInjection(t *testing.T) {
	cases := map[string]func(*Config){
		"sni injection": func(c *Config) {
			c.SNIRoutes = []SNIRoute{{SNI: "example.com; } server { listen 80;", BackendHost: "127.0.0.1", BackendPort: 8443}}
		},
		"backend host injection": func(c *Config) {
			c.SNIRoutes = []SNIRoute{{SNI: "example.com", BackendHost: "127.0.0.1; return 200", BackendPort: 8443}}
		},
		"uppercase sni": func(c *Config) {
			c.SNIRoutes = []SNIRoute{{SNI: "Example.COM", BackendHost: "127.0.0.1", BackendPort: 8443}}
		},
		"route name newline": func(c *Config) {
			c.SNIRoutes = []SNIRoute{{Name: "bad\nname", SNI: "example.com", BackendHost: "127.0.0.1", BackendPort: 8443}}
		},
		"http domain injection": func(c *Config) {
			c.HTTPServices = []HTTPService{{Name: "x", Domain: "example.com; }", Path: "/", BackendURL: "http://127.0.0.1:2096"}}
		},
		"http path injection": func(c *Config) {
			c.HTTPServices = []HTTPService{{Name: "x", Domain: "sub.example.com", Path: "/; } evil {", BackendURL: "http://127.0.0.1:2096"}}
		},
		"backend url scheme": func(c *Config) {
			c.HTTPServices = []HTTPService{{Name: "x", Domain: "sub.example.com", Path: "/", BackendURL: "file:///etc/passwd"}}
		},
		"fake root injection": func(c *Config) {
			c.FakeSite.Root = "/var/www; } evil {"
		},
		"base path injection": func(c *Config) {
			c.Panel.BasePath = "/dargah;evil"
		},
		"gateway collides with listen": func(c *Config) {
			c.GatewayPort = 443
		},
		"duplicate listen port": func(c *Config) {
			c.ListenPorts = []int{443, 443}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := Default()
			mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation to reject the config")
			}
		})
	}
}

func TestValidateAcceptsPanelConfig(t *testing.T) {
	c := Default()
	c.SNIRoutes = []SNIRoute{
		{Name: "ریلیتی", SNI: "cdn.example.com", BackendHost: "127.0.0.1", BackendPort: 10443, Ports: []int{443}},
		{Name: "video", SNI: "*.video.example.com", BackendHost: "::1", BackendPort: 20530, Disabled: true},
	}
	c.HTTPServices = []HTTPService{
		{Name: "sub", Domain: "sub.example.com", Path: "/sub", BackendURL: "http://127.0.0.1:2096"},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateRejectsRoutePortOutsideListenPorts(t *testing.T) {
	c := Default() // listen_ports = [443]
	c.SNIRoutes = []SNIRoute{
		{SNI: "cdn.example.com", BackendHost: "127.0.0.1", BackendPort: 10443, Ports: []int{8443}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("route on a non-listened port was accepted; it would never be active")
	}
	c.ListenPorts = []int{443, 8443}
	if err := c.Validate(); err != nil {
		t.Fatalf("route on a listened port rejected: %v", err)
	}
}

func TestValidateRejectsHalfCertificatePair(t *testing.T) {
	c := Default()
	c.FakeSite.Cert = "/etc/ssl/fake.pem" // key missing
	if err := c.Validate(); err == nil {
		t.Fatal("fake site with cert but no key was accepted")
	}
	c = Default()
	c.HTTPServices = []HTTPService{
		{Name: "sub", Domain: "sub.example.com", Path: "/", BackendURL: "http://127.0.0.1:2096", Key: "/etc/ssl/sub.key"},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("http service with key but no cert was accepted")
	}
}

func TestApplyBlockersNameMissingCertificates(t *testing.T) {
	c := Default() // no certificates anywhere yet
	c.HTTPServices = []HTTPService{
		{Name: "sub", Domain: "sub.example.com", Path: "/", BackendURL: "http://127.0.0.1:2096"},
		{Name: "api", Domain: "sub.example.com", Path: "/api", BackendURL: "http://127.0.0.1:2097"},
	}
	blockers := c.ApplyBlockers()
	// fake_site + one entry for the shared domain, not one per service.
	if len(blockers) != 2 {
		t.Fatalf("blockers = %v, want fake_site and sub.example.com", blockers)
	}
	joined := blockers[0] + " | " + blockers[1]
	for _, want := range []string{"fake_site", "sub.example.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("blockers do not name %q: %v", want, blockers)
		}
	}

	// Configured but nonexistent files also block, naming the path.
	c.FakeSite.Cert = "/nonexistent/fake.pem"
	c.FakeSite.Key = "/nonexistent/fake.key"
	found := false
	for _, b := range c.ApplyBlockers() {
		if strings.Contains(b, "/nonexistent/fake.pem") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing certificate file not reported: %v", c.ApplyBlockers())
	}
}

func TestApplyBlockersClearWithRealFiles(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := Default()
	c.FakeSite.Cert, c.FakeSite.Key = cert, key
	if blockers := c.ApplyBlockers(); len(blockers) != 0 {
		t.Fatalf("unexpected blockers: %v", blockers)
	}
}
