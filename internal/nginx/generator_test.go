package nginx

import (
	"strings"
	"testing"

	"github.com/xnexor/dargah/internal/config"
)

func sample() *config.Config {
	c := config.Default()
	c.ListenPorts = []int{443, 8443}
	c.SNIRoutes = []config.SNIRoute{
		{SNI: "cdn.example.com", BackendHost: "127.0.0.1", BackendPort: 10443, Ports: []int{443}},
		{SNI: "*.video.example.com", BackendHost: "127.0.0.1", BackendPort: 20530},
	}
	c.HTTPServices = []config.HTTPService{
		{Name: "sub", Domain: "sub.example.com", Path: "/sub", BackendURL: "http://127.0.0.1:2096"},
	}
	return c
}

func TestRenderStreamFrontsPortsAndRoutesSNI(t *testing.T) {
	out := RenderStream(sample())
	for _, want := range []string{
		"listen 443;",
		"listen 8443;",
		"ssl_preread on;",
		"cdn.example.com 127.0.0.1:10443;",
		"default 127.0.0.1:10444;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stream output missing %q\n---\n%s", want, out)
		}
	}
}

func TestRenderStreamWildcardBecomesRegex(t *testing.T) {
	out := RenderStream(sample())
	if !strings.Contains(out, `~^[^.]+\.video\.example\.com$`) {
		t.Errorf("wildcard SNI not rendered as regex map key\n---\n%s", out)
	}
}

func TestRenderHTTPHasFakeSiteAndService(t *testing.T) {
	out := RenderHTTP(sample())
	for _, want := range []string{
		"listen 127.0.0.1:10444 ssl;",
		"server_name sub.example.com;",
		"location /sub {",
		"proxy_pass http://127.0.0.1:2096;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("http output missing %q\n---\n%s", want, out)
		}
	}
}
