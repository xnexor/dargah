// Dargah (درگاه) — an nginx front panel: SNI routing and REALITY
// fronting, HTTP reverse proxying, and a decoy site, behind one config.
//
// Dargah is an original codebase. Its feature set is inspired by the
// class of panels operators use to front Xray/REALITY servers with
// nginx; no third-party panel code is included.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xnexor/dargah/internal/apply"
	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/certmgr"
	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/install"
	"github.com/xnexor/dargah/internal/nginx"
	"github.com/xnexor/dargah/internal/setup"
	"github.com/xnexor/dargah/internal/web"
)

const version = "0.5.1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Printf("Dargah v%s\n", version)
	case "init-config":
		err = cmdInitConfig(os.Args[2:])
	case "set-password":
		err = cmdSetPassword(os.Args[2:])
	case "generate":
		err = cmdGenerate(os.Args[2:])
	case "apply":
		err = cmdApply(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "uninstall":
		err = cmdUninstall(os.Args[2:])
	case "cert":
		err = cmdCert(os.Args[2:])
	case "setup":
		err = cmdSetup(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dargah:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: dargah <command> [flags]

commands:
  version       print the version
  init-config   write a default config (refuses to overwrite)
  set-password  set the panel password (DARGAH_PANEL_PASSWORD or stdin)
  generate      render nginx stream/http configs from the config file
  apply         transactionally apply: backup -> nginx -t -> reload -> rollback
  serve         run the web panel
  install       install binary, config, fake site, systemd unit, nginx includes
  uninstall     remove includes, unit and binary (keeps config; --purge removes all)
  cert          certificate issue/renew/status (ACME: dns-01 Cloudflare, http-01 webroot)
  setup         one-command install/upgrade: prompts, nginx via apt, certificates, apply
                (secrets via hidden prompt or DARGAH_PANEL_PASSWORD / CLOUDFLARE_API_TOKEN)`)
}

func cmdInitConfig(args []string) error {
	fs := flag.NewFlagSet("init-config", flag.ContinueOnError)
	path := fs.String("config", "dargah.json", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*path); err == nil {
		return fmt.Errorf("%s already exists — refusing to overwrite", *path)
	}
	cfg := config.Default()
	secret, err := auth.NewSessionSecret()
	if err != nil {
		return err
	}
	cfg.Panel.SessionSecret = secret
	if err := cfg.Save(*path); err != nil {
		return err
	}
	fmt.Println("wrote default config to", *path)
	fmt.Println("next: dargah set-password --config", *path)
	return nil
}

func cmdSetPassword(args []string) error {
	fs := flag.NewFlagSet("set-password", flag.ContinueOnError)
	path := fs.String("config", "dargah.json", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	password := os.Getenv("DARGAH_PANEL_PASSWORD")
	if password == "" {
		fmt.Fprint(os.Stderr, "panel password: ")
		line, err := readPasswordLine()
		fmt.Fprintln(os.Stderr)
		if err != nil && line == "" {
			return err
		}
		password = strings.TrimRight(line, "\r\n")
	}
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	secret, err := auth.NewSessionSecret()
	if err != nil {
		return err
	}
	cfg.Panel.PasswordHash = hash
	// Rotating the secret invalidates every existing session.
	cfg.Panel.SessionSecret = secret
	if err := cfg.Save(*path); err != nil {
		return err
	}
	fmt.Println("panel password set; existing sessions invalidated")
	return nil
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	path := fs.String("config", "dargah.json", "config file path")
	outDir := fs.String("outdir", "out", "directory for rendered nginx configs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, "stream.conf"), []byte(nginx.RenderStream(cfg)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, "gateway.conf"), []byte(nginx.RenderHTTP(cfg)), 0o644); err != nil {
		return err
	}
	fmt.Println("rendered stream.conf and gateway.conf into", *outDir)
	return nil
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	path := fs.String("config", "dargah.json", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if blockers := cfg.ApplyBlockers(); len(blockers) > 0 {
		return fmt.Errorf("apply stopped before backup/write; missing certificates: %s", strings.Join(blockers, "; "))
	}
	streamPath, httpPath, backupDir := cfg.NginxPaths()
	applier := &apply.Applier{
		TestCommand:   cfg.Nginx.TestCommand,
		ReloadCommand: cfg.Nginx.ReloadCommand,
		BackupDir:     backupDir,
		DryRun:        cfg.Nginx.DryRun,
		KeepBackups:   40,
	}
	result := applier.Apply([]apply.File{
		{Path: streamPath, Content: nginx.RenderStream(cfg)},
		{Path: httpPath, Content: nginx.RenderHTTP(cfg)},
	})
	for _, backup := range result.Backups {
		fmt.Println("backup:", backup)
	}
	if !result.OK {
		return fmt.Errorf("apply failed at %s: %s", result.Stage, result.Message)
	}
	fmt.Println(result.Message)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("config", "dargah.json", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if cfg.Panel.PasswordHash == "" {
		fmt.Fprintln(os.Stderr, "warning: no panel password set; dashboard is locked until `dargah set-password`")
	}
	listen := cfg.Panel.Listen
	if listen == "" {
		listen = "127.0.0.1"
	}
	fmt.Printf("Dargah panel on http://%s:%d%s/\n", listen, cfg.Panel.Port, cfg.Panel.BasePath)
	return web.Serve(cfg, *path)
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	opts := install.Options{}
	fs.StringVar(&opts.DestDir, "destdir", "", "install under this prefix instead of system paths (no root needed)")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "print the plan and change nothing")
	fs.StringVar(&opts.NginxBin, "nginx-bin", "nginx", "nginx binary")
	fs.StringVar(&opts.NginxConf, "nginx-conf", "", "nginx.conf path (default <destdir>/etc/nginx/nginx.conf)")
	fs.StringVar(&opts.NginxPrefix, "nginx-prefix", "", "nginx -p prefix")
	fs.IntVar(&opts.ListenPort, "listen-port", 443, "public SNI front port")
	fs.IntVar(&opts.GatewayPort, "gateway-port", config.DefaultGatewayPort, "loopback HTTP gateway port")
	fs.IntVar(&opts.FakePort, "fake-port", config.DefaultFakeTLSPort, "loopback fake site port")
	fs.IntVar(&opts.PanelPort, "panel-port", 18080, "loopback panel port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return install.Install(opts)
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	opts := install.Options{}
	fs.StringVar(&opts.DestDir, "destdir", "", "uninstall from this prefix instead of system paths")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "print the plan and change nothing")
	fs.StringVar(&opts.NginxBin, "nginx-bin", "nginx", "nginx binary")
	fs.StringVar(&opts.NginxConf, "nginx-conf", "", "nginx.conf path (default <destdir>/etc/nginx/nginx.conf)")
	fs.StringVar(&opts.NginxPrefix, "nginx-prefix", "", "nginx -p prefix")
	fs.BoolVar(&opts.Purge, "purge", false, "also remove config, certificates, backups and fake site")
	fs.BoolVar(&opts.Yes, "yes", false, "confirm --purge without prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return install.Uninstall(opts)
}

func cmdCert(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: dargah cert <issue|renew|status> [flags] [domain...]")
	}
	action := args[0]
	fs := flag.NewFlagSet("cert "+action, flag.ContinueOnError)
	configPath := fs.String("config", "dargah.json", "config file path")
	opts := certmgr.Options{}
	fs.StringVar(&opts.Method, "method", "", "challenge method: dns (Cloudflare) or http (webroot)")
	fs.BoolVar(&opts.Production, "production", false, "use Let's Encrypt production (default is staging)")
	fs.BoolVar(&opts.Staging, "staging", false, "use Let's Encrypt staging")
	fs.StringVar(&opts.DirectoryURL, "directory", "", "explicit ACME directory URL (tests)")
	fs.StringVar(&opts.CAFile, "acme-ca", "", "extra CA PEM to trust for the ACME directory (local test servers)")
	fs.StringVar(&opts.Email, "email", "", "ACME account email")
	fs.StringVar(&opts.Webroot, "webroot", "", "HTTP-01 webroot directory")
	fs.StringVar(&opts.TokenFile, "token-file", "", "Cloudflare token file (0600); or CLOUDFLARE_API_TOKEN env")
	fs.BoolVar(&opts.Force, "force", false, "issue/renew even when the certificate is not due")
	fs.BoolVar(&opts.NoApply, "no-apply", false, "write certificates only; skip nginx apply")
	dnsWait := fs.Int("dns-wait", 120, "seconds to wait for DNS TXT propagation (0 = do not wait)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *dnsWait == 0 {
		opts.PropagationWait = -1
	} else {
		opts.PropagationWait = time.Duration(*dnsWait) * time.Second
	}
	manager := &certmgr.Manager{ConfigPath: *configPath, Opts: opts}
	switch action {
	case "issue":
		return manager.Issue(fs.Args())
	case "renew":
		return manager.Renew(fs.Args())
	case "status":
		cfg, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		statuses := manager.Statuses(cfg)
		if len(statuses) == 0 {
			fmt.Println("no certificate targets: set fake_site.domain or add an HTTP service")
			return nil
		}
		for _, st := range statuses {
			if st.Exists && st.State != "invalid" {
				fmt.Printf("%s (%s): %s, env %s, expires %s (%d days left)%s\n",
					st.Domain, st.Kind, st.State, st.Env, st.NotAfter.Format("2006-01-02"), st.DaysLeft,
					map[bool]string{true: " — " + st.Detail}[st.Detail != ""])
			} else if st.State == "invalid" {
				fmt.Printf("%s (%s): invalid certificate at %s: %s\n", st.Domain, st.Kind, st.CertPath, st.Detail)
			} else {
				fmt.Printf("%s (%s): missing (expected at %s)\n", st.Domain, st.Kind, st.CertPath)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown cert action %q (want issue, renew or status)", action)
	}
}

// cmdSetup is the interactive one-line-installer flow. Secrets are
// never flags: the password and Cloudflare token come from hidden
// prompts or the environment, so they cannot land in shell history,
// process lists or logs.
func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	opts := setup.Options{}
	fs.BoolVar(&opts.NonInteractive, "non-interactive", false, "no prompts; answers from flags and environment")
	fs.BoolVar(&opts.Yes, "yes", false, "confirm the setup summary without prompting")
	fs.StringVar(&opts.FakeDomain, "fake-domain", "", "fake-site domain, e.g. www.example.com")
	fs.StringVar(&opts.PanelDomain, "panel-domain", "", "panel domain (default panel.<fake domain>)")
	fs.IntVar(&opts.ListenPort, "listen-port", 0, "public SNI front port (default 443)")
	fs.IntVar(&opts.GatewayPort, "gateway-port", 0, "loopback gateway port (default 10445)")
	fs.IntVar(&opts.FakePort, "fake-port", 0, "loopback fake-site port (default 10444)")
	fs.IntVar(&opts.PanelPort, "panel-port", 0, "loopback panel port (default 18080)")
	fs.StringVar(&opts.CertMethod, "cert-method", "", "certificate method: dns (Cloudflare) or http (webroot)")
	fs.StringVar(&opts.Email, "email", "", "ACME account email (optional)")
	fs.StringVar(&opts.Webroot, "webroot", "", "HTTP-01 webroot (default /var/www/html)")
	fs.StringVar(&opts.DestDir, "destdir", "", "isolated prefix for testing (no root, no apt, no systemctl)")
	fs.StringVar(&opts.NginxBin, "nginx-bin", "nginx", "nginx binary")
	fs.StringVar(&opts.NginxConf, "nginx-conf", "", "nginx.conf path")
	fs.StringVar(&opts.NginxPrefix, "nginx-prefix", "", "nginx -p prefix")
	fs.BoolVar(&opts.Staging, "staging", false, "use Let's Encrypt staging (testing only)")
	fs.StringVar(&opts.DirectoryURL, "directory", "", "explicit ACME directory URL (tests)")
	fs.StringVar(&opts.CAFile, "acme-ca", "", "extra CA PEM to trust for the ACME directory (tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.ReadSecret = func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		line, err := readPasswordLine()
		fmt.Fprintln(os.Stderr)
		return line, err
	}
	return setup.Run(opts)
}
