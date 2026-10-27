package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := Default()
	c.SNIRoutes = []SNIRoute{{SNI: "cdn.example.com", BackendHost: "127.0.0.1", BackendPort: 10443}}
	if err := c.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %v, want 0600", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got.SNIRoutes) != 1 || got.SNIRoutes[0].BackendPort != 10443 {
		t.Fatalf("round trip mismatch: %+v", got.SNIRoutes)
	}
}

func TestValidateRejectsDuplicateSNI(t *testing.T) {
	c := Default()
	c.SNIRoutes = []SNIRoute{
		{SNI: "a.example.com", BackendPort: 1},
		{SNI: "a.example.com", BackendPort: 2},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected duplicate SNI to be rejected")
	}
}
