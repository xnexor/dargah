// Package install implements `dargah install` and `dargah uninstall`.
//
// The installer follows the same discipline as transactional apply:
// preflight everything before touching anything, back up nginx.conf
// before editing it, validate with `nginx -t`, and roll every change
// back if validation fails. Re-running install never overwrites the
// operator's config, panel password or fake-site files. With DestDir
// set, every path lands under that prefix so the whole flow can be
// tested without root.
package install

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/fakesite"
)

// Options controls install and uninstall.
type Options struct {
	DestDir     string // prefix for every installed path; "" = real system
	DryRun      bool   // print the plan, change nothing
	NginxBin    string // default "nginx" (PATH lookup)
	NginxConf   string // default <destdir>/etc/nginx/nginx.conf
	NginxPrefix string // optional nginx -p prefix
	ListenPort  int    // public SNI front port, default 443
	GatewayPort int    // loopback HTTP gateway, default 10445
	FakePort    int    // loopback fake site, default 10444
	PanelPort   int    // loopback panel, default 18080

	Purge bool // uninstall only: also remove config, backups, fake site
	Yes   bool // uninstall --purge: skip the confirmation prompt

	Stdout io.Writer
	Stdin  io.Reader
	// Executable is the binary to install; default os.Executable().
	Executable string
	// Runner executes a command and returns combined output.
	// Injectable for tests; default exec.Command.
	Runner func(name string, args ...string) (string, error)
	// EUID is injectable for tests; default os.Geteuid.
	EUID func() int
	// PortChecker reports whether addr:port can be bound.
	// Injectable for tests so they do not depend on which ports
	// happen to be free on the test machine (CI runners may
	// already serve 443); default binds and closes for real.
	PortChecker func(addr string, port int) error
}

func (o *Options) defaults() error {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Runner == nil {
		o.Runner = func(name string, args ...string) (string, error) {
			out, err := exec.Command(name, args...).CombinedOutput()
			return string(out), err
		}
	}
	if o.EUID == nil {
		o.EUID = os.Geteuid
	}
	if o.NginxBin == "" {
		o.NginxBin = "nginx"
	}
	if o.ListenPort == 0 {
		o.ListenPort = 443
	}
	if o.GatewayPort == 0 {
		o.GatewayPort = config.DefaultGatewayPort
	}
	if o.FakePort == 0 {
		o.FakePort = config.DefaultFakeTLSPort
	}
	if o.PanelPort == 0 {
		o.PanelPort = 18080
	}
	if o.DestDir != "" {
		abs, err := filepath.Abs(o.DestDir)
		if err != nil {
			return err
		}
		o.DestDir = abs
	}
	if o.NginxConf == "" {
		o.NginxConf = o.path("/etc/nginx/nginx.conf")
	} else if abs, err := filepath.Abs(o.NginxConf); err == nil {
		o.NginxConf = abs
	}
	if o.Executable == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		o.Executable = exe
	}
	return nil
}

// path joins a system path under DestDir.
func (o *Options) path(systemPath string) string {
	if o.DestDir == "" {
		return systemPath
	}
	return filepath.Join(o.DestDir, systemPath)
}

func (o *Options) binaryPath() string  { return o.path("/usr/local/bin/dargah") }
func (o *Options) configDir() string   { return o.path("/etc/dargah") }
func (o *Options) configPath() string  { return filepath.Join(o.configDir(), "dargah.json") }
func (o *Options) streamPath() string  { return filepath.Join(o.configDir(), "stream.conf") }
func (o *Options) gatewayPath() string { return filepath.Join(o.configDir(), "gateway.conf") }
func (o *Options) backupDir() string   { return o.path("/var/lib/dargah/backups") }
func (o *Options) fakeRoot() string    { return o.path("/var/www/dargah-fake") }
func (o *Options) unitPath() string {
	return o.path("/etc/systemd/system/dargah-panel.service")
}
func (o *Options) certDir() string { return o.path("/etc/dargah/certs") }
func (o *Options) renewServicePath() string {
	return o.path("/etc/systemd/system/dargah-cert-renew.service")
}
func (o *Options) renewTimerPath() string {
	return o.path("/etc/systemd/system/dargah-cert-renew.timer")
}

func (o *Options) printf(format string, args ...any) {
	fmt.Fprintf(o.Stdout, format+"\n", args...)
}

// nginxArgs builds the shared -p/-c argument tail.
func (o *Options) nginxArgs() []string {
	var args []string
	if o.NginxPrefix != "" {
		args = append(args, "-p", o.NginxPrefix)
	}
	return append(args, "-c", o.NginxConf)
}

func (o *Options) nginxTest() (string, error) {
	return o.Runner(o.NginxBin, append([]string{"-t", "-q"}, o.nginxArgs()...)...)
}

// preflight checks everything that must hold before any change. It
// returns the current nginx.conf content and whether an earlier
// install is present.
func (o *Options) preflight(checkPorts, checkMods bool) (string, bool, error) {
	if o.DestDir == "" && o.EUID() != 0 {
		return "", false, fmt.Errorf("installing to system paths needs root; re-run with sudo, or use --destdir for an isolated prefix")
	}
	// nginx binary + modules.
	binPath, err := exec.LookPath(o.NginxBin)
	if err != nil {
		return "", false, fmt.Errorf("nginx binary %q not found; install nginx first", o.NginxBin)
	}
	o.NginxBin = binPath
	versionOut, err := o.Runner(o.NginxBin, "-V")
	if err != nil && versionOut == "" {
		return "", false, fmt.Errorf("running %s -V failed: %v", o.NginxBin, err)
	}
	confBytes, err := os.ReadFile(o.NginxConf)
	if err != nil {
		return "", false, fmt.Errorf("cannot read nginx config %s: %w", o.NginxConf, err)
	}
	conf := string(confBytes)
	if checkMods {
		if err := checkModules(versionOut, conf); err != nil {
			return "", false, err
		}
	}
	if _, err := scanStructure(conf); err != nil {
		return "", false, err
	}
	existing := HasIncludes(conf)
	if _, err := os.Stat(o.configPath()); err == nil {
		existing = true
	}
	if checkPorts {
		ports := []struct {
			name string
			port int
			addr string
		}{
			{"listen (SNI front)", o.ListenPort, ""},
			{"gateway", o.GatewayPort, "127.0.0.1"},
			{"fake site", o.FakePort, "127.0.0.1"},
			{"panel", o.PanelPort, "127.0.0.1"},
		}
		for _, p := range ports {
			if err := o.checkPort(p.addr, p.port); err != nil {
				if existing {
					o.printf("note: %s port %d is in use (existing install); continuing", p.name, p.port)
					continue
				}
				return "", false, fmt.Errorf("%s port %d is already in use; free it or choose another port before installing", p.name, p.port)
			}
		}
	}
	return conf, existing, nil
}

// checkPort binds addr:port briefly to prove it is free, unless a
// PortChecker was injected (tests).
func (o *Options) checkPort(addr string, port int) error {
	if o.PortChecker != nil {
		return o.PortChecker(addr, port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", addr, port))
	if err != nil {
		return err
	}
	return ln.Close()
}

// checkModules verifies stream + ssl_preread + http ssl, accepting
// distro builds where stream is a dynamic module loaded from
// nginx.conf (e.g. Ubuntu's libnginx-mod-stream).
func checkModules(versionOut, conf string) error {
	hasStream := strings.Contains(versionOut, "--with-stream")
	hasPreread := strings.Contains(versionOut, "stream_ssl_preread")
	if !hasStream && strings.Contains(conf, "load_module") && strings.Contains(conf, "stream") {
		// Dynamic stream module: ssl_preread ships inside it.
		hasStream = true
		hasPreread = true
	}
	if !hasStream {
		return fmt.Errorf("nginx was built without the stream module (--with-stream); Dargah needs it for SNI routing")
	}
	if !hasPreread {
		return fmt.Errorf("nginx stream module lacks ssl_preread (--with-stream_ssl_preread_module); Dargah needs it to read SNI")
	}
	if !strings.Contains(versionOut, "--with-http_ssl_module") {
		return fmt.Errorf("nginx was built without --with-http_ssl_module; Dargah needs it for the fake site and HTTP services")
	}
	return nil
}

// tx tracks filesystem changes so a failed install/uninstall can roll
// back to exactly the previous state. Only files this run created are
// removed; modified files get their original bytes back.
type fileState struct {
	data []byte
	perm os.FileMode
}

type tx struct {
	created  []string
	modified map[string]fileState
	dirs     []string
}

func newTx() *tx { return &tx{modified: map[string]fileState{}} }

func (t *tx) mkdirAll(dir string) error {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		}
		missing = append(missing, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	t.dirs = append(t.dirs, missing...)
	return nil
}

// writeFile writes data, recording creation or original content.
// Replacing an existing file keeps its original permissions: an
// operator's 0640 nginx.conf must not silently become 0644.
func (t *tx) writeFile(path string, data []byte, perm os.FileMode) error {
	if err := t.mkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		original, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		perm = info.Mode().Perm()
		if _, recorded := t.modified[path]; !recorded {
			t.modified[path] = fileState{data: original, perm: perm}
		}
	} else if os.IsNotExist(err) {
		t.created = append(t.created, path)
	} else {
		return err
	}
	tmp := path + ".dargah-tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// writeFileIfAbsent never overwrites an existing file.
func (t *tx) writeFileIfAbsent(path string, data []byte, perm os.FileMode) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	return true, t.writeFile(path, data, perm)
}

func (t *tx) rollback() {
	for path, original := range t.modified {
		if err := os.WriteFile(path, original.data, original.perm); err == nil {
			os.Chmod(path, original.perm)
		}
	}
	for _, path := range t.created {
		os.Remove(path)
	}
	// Deepest first.
	for i := len(t.dirs) - 1; i >= 0; i-- {
		os.Remove(t.dirs[i]) // only succeeds when empty
	}
}

// The panel unit deliberately has no dependency on nginx.service
// (no Wants/Requires/After): the two have independent lifecycles.
// nginx holds the fake site and the SNI routes, so restarting the
// panel must never start, stop or otherwise disturb nginx, and an
// operator who stopped nginx on purpose (staged install) must not
// have it pulled back up by a panel restart. nginx is enabled and
// started by `dargah setup` apply, or by the operator.
const systemdUnit = `[Unit]
Description=Dargah panel (loopback only)
After=network.target

[Service]
Type=simple
# Root is required so panel apply can write nginx configs and signal
# the nginx master. The panel itself binds to 127.0.0.1 only and is
# reached through nginx; it is never exposed directly.
User=root
ExecStart=/usr/local/bin/dargah serve --config /etc/dargah/dargah.json
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
# nginx -t (run by panel apply) opens the nginx error log and may
# touch temp dirs; the '-' prefix keeps a missing path from failing
# the service on distros that lay nginx out differently.
ReadWritePaths=/etc/dargah /var/lib/dargah -/var/www -/var/log/nginx -/var/lib/nginx -/var/cache/nginx -/run/nginx.pid

[Install]
WantedBy=multi-user.target
`

const certRenewService = `[Unit]
Description=Dargah certificate renewal check
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
ExecStart=/usr/local/bin/dargah cert renew --config /etc/dargah/dargah.json
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/dargah /var/lib/dargah -/var/www -/var/log/nginx -/var/lib/nginx -/var/cache/nginx -/run/nginx.pid
`

const certRenewTimer = `[Unit]
Description=Daily Dargah certificate renewal check

[Timer]
OnCalendar=daily
RandomizedDelaySec=12h
Persistent=true

[Install]
WantedBy=timers.target
`

// Install runs the installer.
func Install(opts Options) error {
	o := &opts
	if err := o.defaults(); err != nil {
		return err
	}
	conf, existing, err := o.preflight(true, true)
	if err != nil {
		return err
	}
	newConf, confChanged, err := AddIncludes(conf, o.streamPath(), o.gatewayPath())
	if err != nil {
		return err
	}

	plan := []string{
		fmt.Sprintf("install binary -> %s", o.binaryPath()),
		fmt.Sprintf("config -> %s (kept if it already exists)", o.configPath()),
		fmt.Sprintf("generated configs -> %s, %s (placeholders until first apply)", o.streamPath(), o.gatewayPath()),
		fmt.Sprintf("backups -> %s", o.backupDir()),
		fmt.Sprintf("fake site -> %s (only if empty)", o.fakeRoot()),
		fmt.Sprintf("systemd unit -> %s (panel on 127.0.0.1:%d)", o.unitPath(), o.PanelPort),
		fmt.Sprintf("certificates -> %s, daily renewal timer -> %s", o.certDir(), o.renewTimerPath()),
	}
	if confChanged {
		plan = append(plan, fmt.Sprintf("add include markers to %s (backup first, then nginx -t, rollback on failure)", o.NginxConf))
	} else {
		plan = append(plan, fmt.Sprintf("includes already present in %s; leaving it unchanged", o.NginxConf))
	}
	if existing {
		plan = append(plan, "existing install detected: config, panel password and user files are preserved")
	}
	if o.DryRun {
		o.printf("dry run — would:")
		for _, step := range plan {
			o.printf("  - %s", step)
		}
		o.printf("dry run — nothing was changed")
		return nil
	}

	t := newTx()
	fail := func(err error) error {
		t.rollback()
		return err
	}

	for _, dir := range []string{
		filepath.Dir(o.binaryPath()), o.configDir(), o.certDir(), o.backupDir(),
		o.fakeRoot(), filepath.Dir(o.unitPath()),
	} {
		if err := t.mkdirAll(dir); err != nil {
			return fail(err)
		}
	}

	// Binary.
	binary, err := os.ReadFile(o.Executable)
	if err != nil {
		return fail(fmt.Errorf("read own binary: %w", err))
	}
	if err := t.writeFile(o.binaryPath(), binary, 0o755); err != nil {
		return fail(err)
	}

	// Config: create only when absent; never overwrite the operator's.
	if _, err := os.Stat(o.configPath()); os.IsNotExist(err) {
		cfg := config.Default()
		cfg.ListenPorts = []int{o.ListenPort}
		cfg.GatewayPort = o.GatewayPort
		cfg.Panel.Port = o.PanelPort
		cfg.FakeSite.TLSPort = o.FakePort
		cfg.FakeSite.Root = o.fakeRoot()
		cfg.Nginx.StreamConfPath = o.streamPath()
		cfg.Nginx.HTTPConfPath = o.gatewayPath()
		cfg.Nginx.BackupDir = o.backupDir()
		cfg.Certs.CertDir = o.certDir()
		cfg.Nginx.TestCommand = append([]string{o.NginxBin, "-t", "-q"}, o.nginxArgs()...)
		cfg.Nginx.ReloadCommand = append([]string{o.NginxBin, "-s", "reload"}, o.nginxArgs()...)
		secret, err := auth.NewSessionSecret()
		if err != nil {
			return fail(err)
		}
		cfg.Panel.SessionSecret = secret
		if err := cfg.Validate(); err != nil {
			return fail(fmt.Errorf("generated config is invalid: %w", err))
		}
		// Save via tx so rollback can remove it again.
		tmpCfg := o.configPath() + ".dargah-tmp"
		if err := cfg.Save(tmpCfg); err != nil {
			return fail(err)
		}
		data, err := os.ReadFile(tmpCfg)
		os.Remove(tmpCfg)
		if err != nil {
			return fail(err)
		}
		if err := t.writeFile(o.configPath(), data, 0o600); err != nil {
			return fail(err)
		}
		o.printf("created config %s (0600)", o.configPath())
	} else {
		o.printf("kept existing config %s", o.configPath())
	}

	// Placeholder generated configs so nginx -t passes before the
	// first apply (which needs certificates). Apply replaces them
	// transactionally and backs the placeholders up.
	if _, err := t.writeFileIfAbsent(o.streamPath(),
		[]byte("# Dargah placeholder — replaced by the first apply.\nstream {}\n"), 0o644); err != nil {
		return fail(err)
	}
	if _, err := t.writeFileIfAbsent(o.gatewayPath(),
		[]byte("# Dargah placeholder — replaced by the first apply.\n"), 0o644); err != nil {
		return fail(err)
	}

	// Fake site: only into an empty directory.
	installedSite, err := fakesite.Install(o.fakeRoot())
	if err != nil {
		return fail(err)
	}
	if installedSite {
		if names, err := fakesite.Files(); err == nil {
			for _, name := range names {
				t.created = append(t.created, filepath.Join(o.fakeRoot(), name))
			}
		}
		o.printf("installed fake site into %s", o.fakeRoot())
	} else {
		o.printf("fake site directory %s is not empty; left untouched", o.fakeRoot())
	}

	// systemd units: panel + daily certificate renewal timer.
	if err := t.writeFile(o.unitPath(), []byte(systemdUnit), 0o644); err != nil {
		return fail(err)
	}
	if err := t.writeFile(o.renewServicePath(), []byte(certRenewService), 0o644); err != nil {
		return fail(err)
	}
	if err := t.writeFile(o.renewTimerPath(), []byte(certRenewTimer), 0o644); err != nil {
		return fail(err)
	}
	if err := os.Chmod(o.certDir(), 0o700); err != nil {
		return fail(err)
	}

	// nginx.conf includes, with a timestamped backup first.
	if confChanged {
		backupName := fmt.Sprintf("nginx.conf.%s.bak", time.Now().Format("20060102-150405"))
		backupPath := filepath.Join(o.backupDir(), backupName)
		if err := writeBackup(backupPath, o.NginxConf, conf); err != nil {
			return fail(fmt.Errorf("backup nginx.conf: %w", err))
		}
		o.printf("backed up %s -> %s", o.NginxConf, backupPath)
		if err := t.writeFile(o.NginxConf, []byte(newConf), 0o644); err != nil {
			return fail(err)
		}
	}

	// Validate the whole nginx config; roll everything back on failure.
	if out, err := o.nginxTest(); err != nil {
		return fail(fmt.Errorf("nginx -t failed after install, everything rolled back: %s", strings.TrimSpace(out)))
	}
	o.printf("nginx -t passed")

	// Remember whether nginx was serving before we touch anything:
	// restarting the panel must leave nginx exactly as it was.
	nginxWasActive := o.nginxActive()
	o.systemctl("daemon-reload")
	o.systemctl("enable", "dargah-panel")
	// restart (not enable --now): on upgrade the running panel must
	// pick up the new binary; restart also starts a stopped service.
	o.systemctl("restart", "dargah-panel")
	o.systemctl("enable", "--now", "dargah-cert-renew.timer")
	o.ensureNginxStillActive(nginxWasActive)
	o.reloadNginx()

	o.printf("installed. Next steps:")
	o.printf("  1. set the panel password: %s set-password --config %s", o.binaryPath(), o.configPath())
	o.printf("  2. configure certificates for the fake site and HTTP services (certificate management is a separate step)")
	o.printf("  3. apply: %s apply --config %s", o.binaryPath(), o.configPath())
	o.printf("panel binds to 127.0.0.1:%d only; reach it through nginx, never directly", o.PanelPort)
	return nil
}

// systemctl runs a systemctl action on real installs only. Failures
// are warnings: the files on disk are already valid.
func (o *Options) systemctl(args ...string) {
	if o.DestDir != "" {
		o.printf("note: DESTDIR install; skipping systemctl %s", strings.Join(args, " "))
		return
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		o.printf("warning: systemctl not found; enable dargah-panel manually")
		return
	}
	if out, err := o.Runner("systemctl", args...); err != nil {
		o.printf("warning: systemctl %s failed: %s", strings.Join(args, " "), strings.TrimSpace(out))
	}
}

// nginxActive reports whether nginx.service is currently active.
// Real installs only; a DESTDIR install never touches systemd.
func (o *Options) nginxActive() bool {
	if o.DestDir != "" {
		return false
	}
	_, err := o.Runner("systemctl", "is-active", "--quiet", "nginx")
	return err == nil
}

// ensureNginxStillActive restores nginx if it was serving before a
// panel restart and is not serving after it. The panel unit carries
// no nginx dependency, so this is only a safety net for state the
// restart disturbed indirectly; an nginx the operator stopped on
// purpose (wasActive=false) is left stopped.
func (o *Options) ensureNginxStillActive(wasActive bool) {
	if !wasActive || o.nginxActive() {
		return
	}
	o.printf("nginx was active before the panel restart and is not now; starting it")
	if out, err := o.Runner("systemctl", "start", "nginx"); err != nil {
		o.printf("warning: systemctl start nginx failed: %s", strings.TrimSpace(out))
	}
}

// reloadNginx best-effort reloads a running nginx so include changes
// take effect. Not running is a warning, not a failure: the on-disk
// config already passed nginx -t.
func (o *Options) reloadNginx() {
	out, err := o.Runner(o.NginxBin, append([]string{"-s", "reload"}, o.nginxArgs()...)...)
	if err != nil {
		o.printf("warning: nginx reload did not run (is nginx running?): %s", strings.TrimSpace(out))
		return
	}
	o.printf("nginx reloaded")
}

// Uninstall removes includes, the systemd unit and the binary. Config,
// certificates, backups and the fake site are kept unless Purge is set
// (which asks for confirmation unless Yes).
func Uninstall(opts Options) error {
	o := &opts
	if err := o.defaults(); err != nil {
		return err
	}
	conf, _, err := o.preflight(false, false)
	if err != nil {
		return err
	}
	newConf, confChanged, err := RemoveIncludes(conf)
	if err != nil {
		return err
	}

	plan := []string{
		fmt.Sprintf("remove include markers from %s (backup first, then nginx -t)", o.NginxConf),
		fmt.Sprintf("remove systemd units %s, %s, %s", o.unitPath(), o.renewServicePath(), o.renewTimerPath()),
		fmt.Sprintf("remove binary %s", o.binaryPath()),
	}
	if o.Purge {
		plan = append(plan, fmt.Sprintf("PURGE: remove %s, %s and %s",
			o.configDir(), o.path("/var/lib/dargah"), o.fakeRoot()))
	} else {
		plan = append(plan, fmt.Sprintf("keep config, certificates, backups and fake site (%s, %s, %s)",
			o.configDir(), o.backupDir(), o.fakeRoot()))
	}
	if o.DryRun {
		o.printf("dry run — would:")
		for _, step := range plan {
			o.printf("  - %s", step)
		}
		o.printf("dry run — nothing was changed")
		return nil
	}
	if o.Purge && !o.Yes {
		fmt.Fprintf(o.Stdout, "purge deletes config, certificates, backups and the fake site. Type 'yes' to continue: ")
		line, _ := bufio.NewReader(o.Stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) != "yes" {
			return fmt.Errorf("purge not confirmed; nothing was changed")
		}
	}

	t := newTx()
	if confChanged {
		backupName := fmt.Sprintf("nginx.conf.%s.bak", time.Now().Format("20060102-150405"))
		backupPath := filepath.Join(o.backupDir(), backupName)
		if err := t.mkdirAll(o.backupDir()); err != nil {
			return err
		}
		if err := writeBackup(backupPath, o.NginxConf, conf); err != nil {
			return fmt.Errorf("backup nginx.conf: %w", err)
		}
		o.printf("backed up %s -> %s", o.NginxConf, backupPath)
		if err := t.writeFile(o.NginxConf, []byte(newConf), 0o644); err != nil {
			t.rollback()
			return err
		}
		if out, err := o.nginxTest(); err != nil {
			t.rollback()
			return fmt.Errorf("nginx -t failed after removing includes, nginx.conf restored: %s", strings.TrimSpace(out))
		}
		o.printf("nginx -t passed")
	} else {
		o.printf("no include markers in %s; leaving it unchanged", o.NginxConf)
	}

	o.systemctl("disable", "--now", "dargah-cert-renew.timer")
	o.systemctl("disable", "--now", "dargah-panel")
	for _, path := range []string{o.unitPath(), o.renewServicePath(), o.renewTimerPath(), o.binaryPath()} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		o.printf("removed %s", path)
	}
	o.systemctl("daemon-reload")
	o.reloadNginx()

	if o.Purge {
		for _, dir := range []string{o.configDir(), o.path("/var/lib/dargah"), o.fakeRoot()} {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			o.printf("purged %s", dir)
		}
	} else {
		o.printf("kept config, certificates, backups and fake site")
	}
	o.printf("uninstalled")
	return nil
}

// writeBackup copies nginx.conf content to backupPath with the
// original file's permissions.
func writeBackup(backupPath, nginxConf, conf string) error {
	perm := os.FileMode(0o644)
	if info, err := os.Stat(nginxConf); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.WriteFile(backupPath, []byte(conf), perm); err != nil {
		return err
	}
	return os.Chmod(backupPath, perm)
}
