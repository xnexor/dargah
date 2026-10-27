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

	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/nginx"
	"github.com/xnexor/dargah/internal/web"
)

const version = "0.1.0"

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
	case "generate":
		err = cmdGenerate(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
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
  generate      render nginx stream/http configs from the config file
  serve         run the web panel`)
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
	if err := os.MkdirAll(filepath.Dir(*path), 0o755); err != nil && filepath.Dir(*path) != "." {
		return err
	}
	if err := config.Default().Save(*path); err != nil {
		return err
	}
	fmt.Println("wrote default config to", *path)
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
	fmt.Printf("Dargah panel on http://%s:%d%s/\n", cfg.Panel.Listen, cfg.Panel.Port, cfg.Panel.BasePath)
	return web.Serve(cfg)
}
