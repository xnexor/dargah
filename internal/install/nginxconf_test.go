package install

import (
	"strings"
	"testing"
)

const sampleConf = `user www-data;
worker_processes auto;
pid /run/nginx.pid;
# a comment with { braces } and "quotes"
events {
    worker_connections 768;
}
http {
    sendfile on;
    include /etc/nginx/mime.types;
    server {
        listen 80;
        server_name _;
        location / { return 301 https://$host$request_uri; }
    }
}
`

func TestAddIncludesAndRemoveRestores(t *testing.T) {
	out, changed, err := AddIncludes(sampleConf, "/etc/dargah/stream.conf", "/etc/dargah/gateway.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected change")
	}
	for _, want := range []string{
		streamBegin, "include /etc/dargah/stream.conf;", streamEnd,
		gatewayBegin, "include /etc/dargah/gateway.conf;", gatewayEnd,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	// Gateway include must be inside http, stream include outside it.
	httpClose := strings.LastIndex(out, "\n}\n")
	if strings.Index(out, gatewayBegin) > httpClose {
		t.Errorf("gateway include is not inside http block\n%s", out)
	}
	if strings.Index(out, streamBegin) < httpClose {
		t.Errorf("stream include is not at top level\n%s", out)
	}

	// Idempotent.
	out2, changed2, err := AddIncludes(out, "/etc/dargah/stream.conf", "/etc/dargah/gateway.conf")
	if err != nil {
		t.Fatal(err)
	}
	if changed2 || out2 != out {
		t.Fatal("second AddIncludes was not a no-op")
	}

	// Removal restores the original byte for byte.
	restored, removed, err := RemoveIncludes(out)
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected removal")
	}
	if restored != sampleConf {
		t.Fatalf("removal did not restore original:\n--- got ---\n%s\n--- want ---\n%s", restored, sampleConf)
	}
}

func TestAddIncludesRefusesAmbiguousConfigs(t *testing.T) {
	cases := map[string]string{
		"no http":      "events {}\n",
		"two http":     "http {}\nhttp {}\n",
		"unbalanced":   "http {\n",
		"extra close":  "http {}}\n",
		"stream block": "http {}\nstream { server { listen 8443; } }\n",
	}
	for name, conf := range cases {
		if _, _, err := AddIncludes(conf, "/etc/dargah/stream.conf", "/etc/dargah/gateway.conf"); err == nil {
			t.Errorf("%s: expected error, got none", name)
		}
	}
}

func TestAddIncludesRespectsOperatorInclude(t *testing.T) {
	conf := "http {\n    include /etc/dargah/gateway.conf;\n}\ninclude /etc/dargah/stream.conf;\n"
	out, changed, err := AddIncludes(conf, "/etc/dargah/stream.conf", "/etc/dargah/gateway.conf")
	if err != nil {
		t.Fatal(err)
	}
	if changed || out != conf {
		t.Fatalf("operator includes were duplicated:\n%s", out)
	}
}

func TestScanIgnoresBracesInQuotesAndComments(t *testing.T) {
	conf := "# http { stream {\nhttp {\n    log_format main '{\"a\":1}';\n    # } stream {\n}\n"
	out, _, err := AddIncludes(conf, "/s.conf", "/g.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "include /g.conf;") {
		t.Fatalf("gateway include missing\n%s", out)
	}
}

func TestRemoveIncludesRefusesBrokenMarkers(t *testing.T) {
	cases := map[string]string{
		"missing END": "http {\n    " + gatewayBegin + "\n    include /g.conf;\n}\n" +
			"server { listen 80; }\n",
		"END without BEGIN": "http {}\n" + streamEnd + "\n",
		"mismatched pair":   streamBegin + "\ninclude /s.conf;\n" + gatewayEnd + "\n",
		"nested BEGIN":      streamBegin + "\n" + gatewayBegin + "\n" + gatewayEnd + "\n" + streamEnd + "\n",
	}
	for name, conf := range cases {
		out, removed, err := RemoveIncludes(conf)
		if err == nil {
			t.Errorf("%s: expected error, got none", name)
		}
		if removed || out != conf {
			t.Errorf("%s: config was modified despite broken markers", name)
		}
		if _, _, err := AddIncludes(conf, "/s.conf", "/g.conf"); err == nil {
			t.Errorf("%s: AddIncludes accepted broken markers", name)
		}
	}
}
