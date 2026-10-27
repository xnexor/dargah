// Package web is Dargah's panel HTTP server. v0.1 is a skeleton: a
// health endpoint and a placeholder page under the configured base
// path. Authentication lands in the next milestone — until then the
// panel binds to loopback only (see config.Panel) and must not be
// exposed directly.
package web

import (
	"fmt"
	"net/http"

	"github.com/xnexor/dargah/internal/config"
)

// Server serves the panel on cfg.Panel.Listen:cfg.Panel.Port.
func Serve(cfg *config.Config) error {
	base := cfg.Panel.BasePath
	if base == "" {
		base = "/"
	}
	mux := http.NewServeMux()
	mux.HandleFunc(base+"/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	})
	mux.HandleFunc(base+"/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>Dargah</title></head><body><h1>درگاه</h1><p>پنل در حال ساخت است — نسخه ۰٫۱٫۰</p></body></html>`)
	})
	addr := fmt.Sprintf("%s:%d", cfg.Panel.Listen, cfg.Panel.Port)
	return http.ListenAndServe(addr, mux)
}
