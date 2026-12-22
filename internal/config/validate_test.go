package config

import "testing"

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
