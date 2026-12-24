package install

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubNginx writes a fake nginx binary. -V reports the given configure
// arguments; -t fails while the fail-marker file exists; reload is a
// no-op success.
func stubNginx(t *testing.T, dir, configureArgs string) (bin, failMarker string) {
	t.Helper()
	failMarker = filepath.Join(dir, "fail-nginx-t")
	bin = filepath.Join(dir, "nginx-stub")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-V" ]; then
  echo "nginx version: nginx/1.26.3" >&2
  echo "configure arguments: %s" >&2
  exit 0
fi
if [ "$1" = "-t" ] && [ -f %q ]; then
  echo "nginx: [emerg] simulated config failure" >&2
  exit 1
fi
exit 0
`, configureArgs, failMarker)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, failMarker
}

const goodModules = "--with-http_ssl_module --with-stream --with-stream_ssl_preread_module"

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// testOptions builds options for an isolated DESTDIR install with a
// stub nginx and a minimal nginx.conf.
func testOptions(t *testing.T, configureArgs string) (Options, string, string) {
	t.Helper()
	root := t.TempDir()
	dest := filepath.Join(root, "root")
	nginxConf := filepath.Join(dest, "etc/nginx/nginx.conf")
	if err := os.MkdirAll(filepath.Dir(nginxConf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxConf, []byte(sampleConf), 0o644); err != nil {
		t.Fatal(err)
	}
	bin, failMarker := stubNginx(t, root, configureArgs)
	exe := filepath.Join(root, "dargah-bin")
	if err := os.WriteFile(exe, []byte("fake-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		DestDir:     dest,
		NginxBin:    bin,
		NginxConf:   nginxConf,
		ListenPort:  freePort(t),
		GatewayPort: freePort(t),
		FakePort:    freePort(t),
		PanelPort:   freePort(t),
		Stdout:      &bytes.Buffer{},
		Executable:  exe,
		EUID:        func() int { return 1000 },
	}
	return opts, dest, failMarker
}

func TestInstallDestDir(t *testing.T) {
	opts, dest, _ := testOptions(t, goodModules)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"usr/local/bin/dargah",
		"etc/dargah/dargah.json",
		"etc/dargah/stream.conf",
		"etc/dargah/gateway.conf",
		"etc/systemd/system/dargah-panel.service",
		"var/www/dargah-fake/index.html",
		"var/www/dargah-fake/about.html",
		"var/www/dargah-fake/style.css",
	} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	info, err := os.Stat(filepath.Join(dest, "etc/dargah/dargah.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %o, want 600", info.Mode().Perm())
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if !HasIncludes(string(conf)) {
		t.Errorf("includes not added:\n%s", conf)
	}
	unit, _ := os.ReadFile(filepath.Join(dest, "etc/systemd/system/dargah-panel.service"))
	if !strings.Contains(string(unit), "ExecStart=/usr/local/bin/dargah serve --config /etc/dargah/dargah.json") {
		t.Errorf("unit ExecStart wrong:\n%s", unit)
	}
	index, _ := os.ReadFile(filepath.Join(dest, "var/www/dargah-fake/index.html"))
	if strings.Contains(strings.ToLower(string(index)), "dargah") {
		t.Error("fake site mentions dargah")
	}
	backups, _ := filepath.Glob(filepath.Join(dest, "var/lib/dargah/backups/nginx.conf.*.bak"))
	if len(backups) != 1 {
		t.Errorf("expected 1 nginx.conf backup, got %v", backups)
	}
}

func TestReinstallPreservesUserFiles(t *testing.T) {
	opts, dest, _ := testOptions(t, goodModules)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dest, "etc/dargah/dargah.json")
	custom := []byte(`{"operator":"edited"}`)
	if err := os.WriteFile(configPath, custom, 0o600); err != nil {
		t.Fatal(err)
	}
	userPage := filepath.Join(dest, "var/www/dargah-fake/index.html")
	if err := os.WriteFile(userPage, []byte("my own site"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(configPath)
	if string(got) != string(custom) {
		t.Errorf("config overwritten on reinstall: %s", got)
	}
	got, _ = os.ReadFile(userPage)
	if string(got) != "my own site" {
		t.Errorf("fake site overwritten on reinstall: %s", got)
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if strings.Count(string(conf), streamBegin) != 1 || strings.Count(string(conf), gatewayBegin) != 1 {
		t.Errorf("includes duplicated on reinstall:\n%s", conf)
	}
}

func TestInstallDryRunChangesNothing(t *testing.T) {
	opts, dest, _ := testOptions(t, goodModules)
	opts.DryRun = true
	out := &bytes.Buffer{}
	opts.Stdout = out
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "dry run") {
		t.Errorf("no dry-run plan printed:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dest, "usr/local/bin/dargah")); !os.IsNotExist(err) {
		t.Error("dry run installed the binary")
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if string(conf) != sampleConf {
		t.Error("dry run modified nginx.conf")
	}
}

func TestInstallRollsBackOnNginxTestFailure(t *testing.T) {
	opts, dest, failMarker := testOptions(t, goodModules)
	if err := os.WriteFile(failMarker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Install(opts); err == nil {
		t.Fatal("expected install to fail")
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if string(conf) != sampleConf {
		t.Errorf("nginx.conf not restored:\n%s", conf)
	}
	for _, rel := range []string{
		"usr/local/bin/dargah",
		"etc/dargah/dargah.json",
		"etc/systemd/system/dargah-panel.service",
		"var/www/dargah-fake/index.html",
	} {
		if _, err := os.Stat(filepath.Join(dest, rel)); !os.IsNotExist(err) {
			t.Errorf("%s left behind after rollback", rel)
		}
	}
}

func TestInstallPreflightMissingModule(t *testing.T) {
	opts, dest, _ := testOptions(t, "--with-http_ssl_module")
	err := Install(opts)
	if err == nil || !strings.Contains(err.Error(), "stream") {
		t.Fatalf("expected stream module error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "usr/local/bin/dargah")); !os.IsNotExist(err) {
		t.Error("preflight failure still installed files")
	}
}

func TestInstallPreflightPortInUse(t *testing.T) {
	opts, _, _ := testOptions(t, goodModules)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", opts.PanelPort))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	err = Install(opts)
	if err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("expected port-in-use error, got %v", err)
	}
}

// TestInstallPreflightPortCheckerInjected proves the injected
// checker replaces the real bind check: it can report a port busy
// without anything listening, and report every port free without
// binding (so tests do not depend on the machine's free ports).
func TestInstallPreflightPortCheckerInjected(t *testing.T) {
	opts, _, _ := testOptions(t, goodModules)
	var seen []int
	opts.PortChecker = func(addr string, port int) error {
		seen = append(seen, port)
		return fmt.Errorf("bind: address already in use")
	}
	err := Install(opts)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("expected injected port-in-use error, got %v", err)
	}
	if len(seen) != 1 || seen[0] != opts.ListenPort {
		t.Errorf("checker saw %v, want [%d]", seen, opts.ListenPort)
	}

	opts2, _, _ := testOptions(t, goodModules)
	seen = nil
	opts2.PortChecker = func(addr string, port int) error {
		seen = append(seen, port)
		return nil
	}
	if err := Install(opts2); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 {
		t.Errorf("checker saw %v, want all 4 ports", seen)
	}
}

func TestUninstallKeepsDataAndPurgeRemoves(t *testing.T) {
	opts, dest, _ := testOptions(t, goodModules)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(opts); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if HasIncludes(string(conf)) {
		t.Errorf("includes left after uninstall:\n%s", conf)
	}
	if string(conf) != sampleConf {
		t.Errorf("nginx.conf not restored after uninstall:\n%s", conf)
	}
	for _, rel := range []string{"usr/local/bin/dargah", "etc/systemd/system/dargah-panel.service"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); !os.IsNotExist(err) {
			t.Errorf("%s left after uninstall", rel)
		}
	}
	for _, rel := range []string{
		"etc/dargah/dargah.json",
		"var/www/dargah-fake/index.html",
	} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err != nil {
			t.Errorf("%s should be kept after uninstall: %v", rel, err)
		}
	}

	// Purge without confirmation aborts.
	opts.Purge = true
	opts.Stdin = strings.NewReader("no\n")
	if err := Uninstall(opts); err == nil {
		t.Fatal("purge without confirmation should abort")
	}
	if _, err := os.Stat(filepath.Join(dest, "etc/dargah/dargah.json")); err != nil {
		t.Error("unconfirmed purge removed config")
	}

	// Purge with --yes removes everything.
	opts.Yes = true
	if err := Uninstall(opts); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"etc/dargah", "var/lib/dargah", "var/www/dargah-fake"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); !os.IsNotExist(err) {
			t.Errorf("%s left after purge", rel)
		}
	}
}

func TestInstallPreservesNginxConfPermissions(t *testing.T) {
	opts, _, failMarker := testOptions(t, goodModules)
	if err := os.Chmod(opts.NginxConf, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(opts.NginxConf)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("after install nginx.conf mode = %o, want 640", info.Mode().Perm())
	}
	if err := Uninstall(opts); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Stat(opts.NginxConf)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("after uninstall nginx.conf mode = %o, want 640", info.Mode().Perm())
	}

	// Rollback path: nginx -t failure must also restore 0640.
	if err := os.WriteFile(failMarker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Install(opts); err == nil {
		t.Fatal("expected install to fail")
	}
	info, _ = os.Stat(opts.NginxConf)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("after rollback nginx.conf mode = %o, want 640", info.Mode().Perm())
	}
	conf, _ := os.ReadFile(opts.NginxConf)
	if string(conf) != sampleConf {
		t.Errorf("nginx.conf content not restored after rollback:\n%s", conf)
	}
}

// The panel and nginx have independent lifecycles: restarting the
// panel must never start, stop or order against nginx. nginx holds
// the fake site and the SNI routes, so coupling the two units meant
// a panel restart could disturb the front door, and reinstalling
// restored the coupling an operator had removed by hand.
func TestUnitsDecoupledFromNginx(t *testing.T) {
	for name, unit := range map[string]string{
		"panel":      systemdUnit,
		"cert-renew": certRenewService,
	} {
		for _, line := range strings.Split(unit, "\n") {
			line = strings.TrimSpace(line)
			for _, directive := range []string{
				"Wants=", "Requires=", "BindsTo=", "PartOf=",
				"Conflicts=", "After=", "Before=", "ExecStop=",
			} {
				if strings.HasPrefix(line, directive) &&
					strings.Contains(line, "nginx") {
					t.Errorf("%s unit couples to nginx: %q", name, line)
				}
			}
		}
	}
}

// Reinstalling (upgrade/repair) rewrites the unit file; it must not
// bring back a Wants=nginx coupling, whether the previous unit was
// the old coupled one or an operator-edited decoupled one.
func TestReinstallDoesNotRestoreNginxWants(t *testing.T) {
	opts, dest, _ := testOptions(t, goodModules)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(dest, "etc/systemd/system/dargah-panel.service")
	for _, previous := range []string{
		"[Unit]\nAfter=network.target nginx.service\nWants=nginx.service\n",
		"[Unit]\nAfter=network.target\n",
	} {
		if err := os.WriteFile(unitPath, []byte(previous), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := Install(opts); err != nil {
			t.Fatal(err)
		}
		unit, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(unit), "Wants=nginx") ||
			strings.Contains(string(unit), "After=network.target nginx") {
			t.Errorf("reinstall restored nginx coupling:\n%s", unit)
		}
	}
}

// If nginx was serving before the panel restart and is not serving
// after it, the installer starts it again; if the operator had
// nginx stopped on purpose, it stays stopped.
func TestEnsureNginxStillActive(t *testing.T) {
	run := func(wasActive, activeNow bool) []string {
		var calls []string
		o := &Options{
			Stdout: &bytes.Buffer{},
			Runner: func(name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if len(args) > 0 && args[0] == "is-active" && !activeNow {
					return "inactive", fmt.Errorf("exit status 3")
				}
				return "", nil
			},
		}
		o.ensureNginxStillActive(wasActive)
		return calls
	}
	if calls := run(true, false); len(calls) != 2 ||
		calls[1] != "systemctl start nginx" {
		t.Errorf("was active, now down: calls = %v, want is-active then start", calls)
	}
	if calls := run(true, true); len(calls) != 1 {
		t.Errorf("was active, still active: calls = %v, want only is-active", calls)
	}
	if calls := run(false, false); len(calls) != 0 {
		t.Errorf("was stopped on purpose: calls = %v, want none", calls)
	}
}

func TestUnitHasNginxPathsAndRestartOnInstall(t *testing.T) {
	for _, want := range []string{
		"ReadWritePaths=/etc/dargah /var/lib/dargah -/var/www -/var/log/nginx -/var/lib/nginx -/var/cache/nginx -/run/nginx.pid",
		"ProtectSystem=strict",
	} {
		if !strings.Contains(systemdUnit, want) {
			t.Errorf("unit missing %q", want)
		}
	}
}
