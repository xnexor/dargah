package nginx

import (
	"strings"
	"testing"

	"github.com/xnexor/dargah/internal/config"
)

func TestRenderStreamScopesRoutesPerPort(t *testing.T) {
	out := RenderStream(sample())
	// cdn.example.com is scoped to 443 only: it must appear exactly once,
	// while the unscoped wildcard appears on both ports.
	if got := strings.Count(out, "cdn.example.com 127.0.0.1:10443;"); got != 1 {
		t.Fatalf("scoped route rendered %d times, want 1\n%s", got, out)
	}
	if got := strings.Count(out, `~^[^.]+\.video\.example\.com$`); got != 2 {
		t.Fatalf("unscoped route rendered %d times, want 2\n%s", got, out)
	}
	for _, want := range []string{"$dargah_backend_443", "$dargah_backend_8443", "proxy_pass $dargah_backend_8443;"} {
		if !strings.Contains(out, want) {
			t.Errorf("stream output missing %q\n%s", want, out)
		}
	}
}

func TestRenderStreamRoutesHTTPServicesToGateway(t *testing.T) {
	out := RenderStream(sample())
	if !strings.Contains(out, "sub.example.com 127.0.0.1:10445;") {
		t.Fatalf("http service domain not spliced to the gateway\n%s", out)
	}
	httpOut := RenderHTTP(sample())
	if !strings.Contains(httpOut, "listen 127.0.0.1:10445 ssl;") {
		t.Fatalf("gateway server block missing\n%s", httpOut)
	}
	if strings.Contains(httpOut, "listen 443 ssl;") {
		t.Fatalf("http services must not bind 443 (the stream front owns it)\n%s", httpOut)
	}
}

func TestRenderStreamSkipsDisabledAndBracketsIPv6(t *testing.T) {
	c := config.Default()
	c.SNIRoutes = []config.SNIRoute{
		{SNI: "off.example.com", BackendHost: "127.0.0.1", BackendPort: 8443, Disabled: true},
		{SNI: "v6.example.com", BackendHost: "::1", BackendPort: 8443},
	}
	out := RenderStream(c)
	if strings.Contains(out, "off.example.com") {
		t.Fatalf("disabled route rendered\n%s", out)
	}
	if !strings.Contains(out, "v6.example.com [::1]:8443;") {
		t.Fatalf("IPv6 backend not bracketed\n%s", out)
	}
}

func TestSameDomainServicesShareOneServerBlock(t *testing.T) {
	c := config.Default()
	c.HTTPServices = []config.HTTPService{
		{Name: "a", Domain: "app.example.com", Path: "/a", BackendURL: "http://127.0.0.1:2001", Cert: "/etc/ssl/app.pem", Key: "/etc/ssl/app.key"},
		{Name: "b", Domain: "app.example.com", Path: "/b", BackendURL: "http://127.0.0.1:2002", Cert: "/etc/ssl/app.pem", Key: "/etc/ssl/app.key"},
	}
	stream := RenderStream(c)
	if got := strings.Count(stream, "app.example.com 127.0.0.1:10445;"); got != 1 {
		t.Fatalf("same-domain services produced %d SNI map entries, want 1\n%s", got, stream)
	}
	httpOut := RenderHTTP(c)
	if got := strings.Count(httpOut, "server_name app.example.com;"); got != 1 {
		t.Fatalf("same-domain services produced %d server blocks, want 1\n%s", got, httpOut)
	}
	for _, want := range []string{
		"location /a {", "proxy_pass http://127.0.0.1:2001;",
		"location /b {", "proxy_pass http://127.0.0.1:2002;",
	} {
		if !strings.Contains(httpOut, want) {
			t.Errorf("http output missing %q\n%s", want, httpOut)
		}
	}
}

func TestWildcardServiceDomainRendering(t *testing.T) {
	cfg := config.Default()
	cfg.ListenPorts = []int{443}
	cfg.HTTPServices = []config.HTTPService{
		{Name: "wild", Domain: "*.example.com", Path: "/w", BackendURL: "http://127.0.0.1:9002"},
		{Name: "app", Domain: "app.example.com", Path: "/a", BackendURL: "http://127.0.0.1:9001"},
	}
	stream := RenderStream(cfg)
	// Wildcard becomes a single-label regex; the exact domain stays a
	// plain key, which nginx map matches before any regex.
	if !strings.Contains(stream, `~^[^.]+\.example\.com$ 127.0.0.1:10445;`) {
		t.Errorf("wildcard regex entry missing:\n%s", stream)
	}
	if !strings.Contains(stream, "app.example.com 127.0.0.1:10445;") {
		t.Errorf("exact entry missing:\n%s", stream)
	}
	http := RenderHTTP(cfg)
	if !strings.Contains(http, "server_name *.example.com;") {
		t.Errorf("wildcard server_name missing:\n%s", http)
	}
}
