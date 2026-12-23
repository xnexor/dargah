// Package web is Dargah's panel HTTP server: a small bilingual
// (English/Persian) dashboard in the spirit of the panels operators already know —
// password login, services and SNI routes at a glance, add/delete with
// buttons, and a transactional "save & apply" that backs up, validates
// with `nginx -t`, reloads, and rolls back on any failure.
//
// The panel binds to loopback by default (see config.Panel) and is
// meant to be reached through nginx over TLS or an SSH tunnel. Without
// a configured password hash the dashboard stays locked: run
// `dargah set-password` first.
package web

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xnexor/dargah/internal/apply"
	"github.com/xnexor/dargah/internal/auth"
	"github.com/xnexor/dargah/internal/certmgr"
	"github.com/xnexor/dargah/internal/config"
	"github.com/xnexor/dargah/internal/nginx"
)

const sessionCookie = "dargah_session"

// Server serves the panel for one config file. The config is reloaded
// on every request so CLI edits are visible immediately, and every
// mutation is saved back atomically through config.Save.
type Server struct {
	ConfigPath string
	// Applier overrides the transactional applier (tests inject a fake
	// command runner). Nil builds one from the config on each apply.
	Applier *apply.Applier
	// Checker probes a backend for the dashboard's status column.
	Checker func(host string, port int) bool
	Now     func() time.Time

	mu       sync.Mutex // serialises config mutations and login attempts
	failures map[string][]time.Time
}

// NewServer builds a panel server for the config at path.
func NewServer(configPath string) *Server {
	return &Server{ConfigPath: configPath, failures: map[string][]time.Time{}}
}

// Serve runs the panel on cfg.Panel.Listen:cfg.Panel.Port, reading and
// writing the config file at configPath.
func Serve(cfg *config.Config, configPath string) error {
	listen := cfg.Panel.Listen
	if listen == "" {
		listen = "127.0.0.1"
	}
	addr := net.JoinHostPort(strings.Trim(listen, "[]"), strconv.Itoa(cfg.Panel.Port))
	server := &http.Server{
		Addr:              addr,
		Handler:           NewServer(configPath).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server.ListenAndServe()
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) checker() func(host string, port int) bool {
	if s.Checker != nil {
		return s.Checker
	}
	return func(host string, port int) bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port)), 400*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
}

// Handler returns the panel's HTTP handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.route)
}

func basePath(cfg *config.Config) string {
	base := cfg.Panel.BasePath
	if base == "" {
		return "/"
	}
	return base
}

// route dispatches under the configured base path. The base path is
// read from the config on each request so it can be changed without
// recompiling; an unreadable config yields a plain 500.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		http.Error(w, "config error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	base := basePath(cfg)
	path := r.URL.Path
	if base != "/" {
		if path == base {
			http.Redirect(w, r, base+"/", http.StatusSeeOther)
			return
		}
		if !strings.HasPrefix(path, base+"/") {
			http.NotFound(w, r)
			return
		}
		path = strings.TrimPrefix(path, base)
	}
	setSecurityHeaders(w)

	switch {
	case (path == "/lang/en" || path == "/lang/fa") && r.Method == http.MethodGet:
		value := strings.TrimPrefix(path, "/lang/")
		http.SetCookie(w, &http.Cookie{
			Name: langCookie, Value: value, Path: cookiePath(base),
			MaxAge:   int((365 * 24 * time.Hour).Seconds()),
			SameSite: http.SameSiteLaxMode,
			Secure:   cfg.Panel.SecureCookie || r.Header.Get("X-Forwarded-Proto") == "https",
		})
		back := base + "/"
		if ref := r.Referer(); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.Host == r.Host &&
				(base == "/" || u.Path == base || strings.HasPrefix(u.Path, base+"/")) {
				back = u.RequestURI()
			}
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
	case path == "/healthz" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	case path == "/login" && r.Method == http.MethodGet:
		if _, ok := s.session(cfg, r); ok {
			http.Redirect(w, r, base+"/", http.StatusSeeOther)
			return
		}
		s.renderLogin(w, r, cfg, "", http.StatusOK)
	case path == "/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r, cfg, base)
	default:
		session, ok := s.session(cfg, r)
		if !ok {
			http.Redirect(w, r, base+"/login", http.StatusSeeOther)
			return
		}
		s.routeAuthed(w, r, cfg, base, path, session)
	}
}

func (s *Server) routeAuthed(w http.ResponseWriter, r *http.Request, cfg *config.Config, base, path string, session *auth.Session) {
	if r.Method == http.MethodGet && (path == "/" || path == "") {
		msg := ""
		if key, ok := flashMessages[r.URL.Query().Get("msg")]; ok {
			msg = langFromRequest(r).t(key)
		}
		s.renderDashboard(w, r, cfg, base, session, msg, "", r.URL.Query().Get("check") == "1", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(session.CSRF)) != 1 {
		s.renderDashboard(w, r, cfg, base, session, "", langFromRequest(r).t("err_session_expired"), false, http.StatusForbidden)
		return
	}
	switch path {
	case "/logout":
		http.SetCookie(w, &http.Cookie{
			Name: sessionCookie, Value: "", Path: cookiePath(base),
			MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, base+"/login", http.StatusSeeOther)
	case "/routes/add":
		s.handleAddRoute(w, r, base, session)
	case "/routes/delete":
		s.handleDeleteRoute(w, r, base, session)
	case "/services/add":
		s.handleAddService(w, r, base, session)
	case "/services/delete":
		s.handleDeleteService(w, r, base, session)
	case "/apply":
		s.handleApply(w, r, base, session)
	case "/cert/issue":
		s.handleCert(w, r, base, session, false)
	case "/cert/renew":
		s.handleCert(w, r, base, session, true)
	default:
		http.NotFound(w, r)
	}
}

var flashMessages = map[string]string{
	"route-added":     "flash_route_added",
	"route-deleted":   "flash_route_deleted",
	"service-added":   "flash_service_added",
	"service-deleted": "flash_service_deleted",
	"applied":         "flash_applied",
	"cert-done":       "flash_cert_done",
}

// --- authentication -------------------------------------------------------

func (s *Server) sessions(cfg *config.Config) (*auth.Sessions, bool) {
	if cfg.Panel.PasswordHash == "" || cfg.Panel.SessionSecret == "" {
		return nil, false
	}
	sessions, err := auth.NewSessions(cfg.Panel.SessionSecret, 12*time.Hour)
	return sessions, err == nil
}

func (s *Server) session(cfg *config.Config, r *http.Request) (*auth.Session, bool) {
	sessions, ok := s.sessions(cfg)
	if !ok {
		return nil, false
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, false
	}
	return sessions.Verify(cookie.Value, s.now())
}

func cookiePath(base string) string {
	if base == "/" {
		return "/"
	}
	return base
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, base string) {
	sessions, ok := s.sessions(cfg)
	if !ok {
		s.renderLogin(w, r, cfg, langFromRequest(r).t("err_no_password"), http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	client := clientIP(r)
	now := s.now()

	s.mu.Lock()
	if s.failures == nil {
		s.failures = map[string][]time.Time{}
	}
	s.pruneFailuresLocked(now)
	locked := len(s.failures[client]) >= 5
	s.mu.Unlock()
	if locked {
		s.renderLogin(w, r, cfg, langFromRequest(r).t("err_locked_out"), http.StatusTooManyRequests)
		return
	}

	if !auth.VerifyPassword(r.PostFormValue("password"), cfg.Panel.PasswordHash) {
		s.mu.Lock()
		s.failures[client] = append(s.failures[client], now)
		s.mu.Unlock()
		s.renderLogin(w, r, cfg, langFromRequest(r).t("err_wrong_password"), http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	delete(s.failures, client)
	s.mu.Unlock()
	token, _, err := sessions.Create("admin", now)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     cookiePath(base),
		MaxAge:   int((12 * time.Hour).Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   cfg.Panel.SecureCookie || r.Header.Get("X-Forwarded-Proto") == "https",
	})
	http.Redirect(w, r, base+"/", http.StatusSeeOther)
}

// clientIP identifies the caller for the login lockout. Behind nginx
// every request arrives from loopback, so keying the lockout on
// RemoteAddr alone would let one attacker's failures lock the operator
// out too. Forwarded headers are therefore honoured — but only when
// the direct connection really is loopback (our own nginx); from any
// other peer they are attacker-controlled and ignored, so a spoofed
// header cannot dodge the lockout. For X-Forwarded-For the last entry
// is used: nginx appends the address it actually saw, while earlier
// entries may have been supplied by the client.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return host
	}
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if parsed := net.ParseIP(last); parsed != nil {
			return parsed.String()
		}
	}
	if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); real != "" {
		if parsed := net.ParseIP(real); parsed != nil {
			return parsed.String()
		}
	}
	return host
}

// pruneFailuresLocked drops expired lockout entries for every client,
// so the map cannot grow without bound. Caller must hold s.mu.
func (s *Server) pruneFailuresLocked(now time.Time) {
	for client, times := range s.failures {
		recent := times[:0]
		for _, t := range times {
			if now.Sub(t) < 5*time.Minute {
				recent = append(recent, t)
			}
		}
		if len(recent) == 0 {
			delete(s.failures, client)
		} else {
			s.failures[client] = recent
		}
	}
}

// --- mutations ------------------------------------------------------------

// mutate reloads the config under lock, applies fn, validates and saves.
// It returns the fresh config for rendering on error.
func (s *Server) mutate(fn func(cfg *config.Config) error) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	if err := fn(cfg); err != nil {
		return cfg, err
	}
	if err := cfg.Save(s.ConfigPath); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("backend_port")))
	var ports []int
	for _, part := range strings.Split(r.PostFormValue("ports"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			s.fail(w, r, base, session, langFromRequest(r).t("err_ports_numeric"))
			return
		}
		ports = append(ports, p)
	}
	route := config.SNIRoute{
		Name:        strings.TrimSpace(r.PostFormValue("name")),
		SNI:         strings.ToLower(strings.TrimSpace(r.PostFormValue("sni"))),
		BackendHost: strings.ToLower(strings.TrimSpace(r.PostFormValue("backend_host"))),
		BackendPort: port,
		Ports:       ports,
		Disabled:    r.PostFormValue("enabled") != "1",
	}
	if route.BackendHost == "" {
		route.BackendHost = "127.0.0.1"
	}
	cfg, err := s.mutate(func(cfg *config.Config) error {
		cfg.SNIRoutes = append(cfg.SNIRoutes, route)
		return cfg.Validate()
	})
	if err != nil {
		s.renderDashboard(w, r, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, base+"/?msg=route-added", http.StatusSeeOther)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	sni := strings.ToLower(strings.TrimSpace(r.PostFormValue("sni")))
	l := langFromRequest(r)
	cfg, err := s.mutate(func(cfg *config.Config) error {
		for i, route := range cfg.SNIRoutes {
			if strings.ToLower(route.SNI) == sni {
				cfg.SNIRoutes = append(cfg.SNIRoutes[:i], cfg.SNIRoutes[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("%s", l.t("err_route_not_found"))
	})
	if err != nil {
		s.renderDashboard(w, r, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, base+"/?msg=route-deleted", http.StatusSeeOther)
}

func (s *Server) handleAddService(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	service := config.HTTPService{
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		Domain:     strings.ToLower(strings.TrimSpace(r.PostFormValue("domain"))),
		Path:       strings.TrimSpace(r.PostFormValue("path")),
		BackendURL: strings.TrimSpace(r.PostFormValue("backend_url")),
		Cert:       strings.TrimSpace(r.PostFormValue("cert")),
		Key:        strings.TrimSpace(r.PostFormValue("key")),
	}
	if service.Path == "" {
		service.Path = "/"
	}
	cfg, err := s.mutate(func(cfg *config.Config) error {
		cfg.HTTPServices = append(cfg.HTTPServices, service)
		return cfg.Validate()
	})
	if err != nil {
		s.renderDashboard(w, r, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, base+"/?msg=service-added", http.StatusSeeOther)
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	domain := strings.ToLower(strings.TrimSpace(r.PostFormValue("domain")))
	path := strings.TrimSpace(r.PostFormValue("path"))
	if path == "" {
		path = "/"
	}
	l := langFromRequest(r)
	cfg, err := s.mutate(func(cfg *config.Config) error {
		for i, service := range cfg.HTTPServices {
			servicePath := service.Path
			if servicePath == "" {
				servicePath = "/"
			}
			if strings.ToLower(service.Domain) == domain && servicePath == path {
				cfg.HTTPServices = append(cfg.HTTPServices[:i], cfg.HTTPServices[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("%s", l.t("err_service_not_found"))
	})
	if err != nil {
		s.renderDashboard(w, r, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, base+"/?msg=service-deleted", http.StatusSeeOther)
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	s.mu.Lock()
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		s.mu.Unlock()
		http.Error(w, "config error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if blockers := cfg.ApplyBlockers(); len(blockers) > 0 {
		s.mu.Unlock()
		s.renderDashboard(w, r, cfg, base, session, "",
			langFromRequest(r).t("err_apply_blocked")+strings.Join(blockers, "; "),
			false, http.StatusUnprocessableEntity)
		return
	}
	result := s.applierFor(cfg).Apply(renderedFiles(cfg))
	s.mu.Unlock()
	if result.OK {
		http.Redirect(w, r, base+"/?msg=applied", http.StatusSeeOther)
		return
	}
	s.renderDashboard(w, r, cfg, base, session, "", result.Message, false, http.StatusBadGateway)
}

func (s *Server) applierFor(cfg *config.Config) *apply.Applier {
	if s.Applier != nil {
		return s.Applier
	}
	_, _, backupDir := cfg.NginxPaths()
	return &apply.Applier{
		TestCommand:   cfg.Nginx.TestCommand,
		ReloadCommand: cfg.Nginx.ReloadCommand,
		BackupDir:     backupDir,
		DryRun:        cfg.Nginx.DryRun,
		KeepBackups:   40,
	}
}

func renderedFiles(cfg *config.Config) []apply.File {
	streamPath, httpPath, _ := cfg.NginxPaths()
	return []apply.File{
		{Path: streamPath, Content: nginx.RenderStream(cfg)},
		{Path: httpPath, Content: nginx.RenderHTTP(cfg)},
	}
}

// pending reports whether the on-disk nginx files differ from what the
// current config would render.
func pending(cfg *config.Config) bool {
	for _, f := range renderedFiles(cfg) {
		current, err := os.ReadFile(f.Path)
		if err != nil || string(current) != f.Content {
			return true
		}
	}
	return false
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, base string, session *auth.Session, message string) {
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		http.Error(w, "config error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderDashboard(w, r, cfg, base, session, "", message, false, http.StatusBadRequest)
}

func cfgOrLoad(s *Server, cfg *config.Config) *config.Config {
	if cfg != nil {
		// Re-load so a failed mutation never renders unsaved state.
		if fresh, err := config.Load(s.ConfigPath); err == nil {
			return fresh
		}
		return cfg
	}
	fresh, _ := config.Load(s.ConfigPath)
	return fresh
}

// --- rendering ------------------------------------------------------------

type serviceRow struct {
	Name, Domain, Path, BackendURL, Status string
}

type backendRow struct {
	Name, Addr, Status string
	Routes, Enabled    int
}

// handleCert issues or renews one domain's certificate from the
// dashboard. CSRF was already verified by routeAuthed. Renewal from
// the panel is an explicit operator action, so it forces even when
// the certificate is not yet due.
func (s *Server) handleCert(w http.ResponseWriter, r *http.Request, base string, session *auth.Session, renew bool) {
	domain := r.PostFormValue("domain")
	var log bytes.Buffer
	manager := &certmgr.Manager{
		ConfigPath: s.ConfigPath,
		Opts:       certmgr.Options{Force: renew, Stdout: &log},
	}
	s.mu.Lock()
	var err error
	if renew {
		err = manager.Renew([]string{domain})
	} else {
		err = manager.Issue([]string{domain})
	}
	s.mu.Unlock()
	if err != nil {
		cfg, _ := config.Load(s.ConfigPath)
		s.renderDashboard(w, r, cfg, base, session, "", langFromRequest(r).t("err_cert_prefix")+domain+": "+err.Error(), false, http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, base+"/?msg=cert-done", http.StatusSeeOther)
}

type routeRow struct {
	Name, SNI, Backend, Ports string
	Disabled                  bool
}

type dashboardData struct {
	Base        string
	Lang        string
	Dir         string
	T           map[string]string
	CSRF        string
	Message     string
	Error       string
	Pending     bool
	DryRun      bool
	ListenPorts string
	FakeSite    string
	Gateway     string
	Routes      []routeRow
	Services    []serviceRow
	Backends    []backendRow
	Certs       []certRow
	CertEnv     string
}

type certRow struct {
	Domain   string
	Kind     string
	State    string
	DaysLeft int
	Expiry   string
}

func (s *Server) renderDashboard(w http.ResponseWriter, r *http.Request, cfg *config.Config, base string, session *auth.Session, message, errText string, check bool, status int) {
	if cfg == nil {
		http.Error(w, "config error", http.StatusInternalServerError)
		return
	}
	l := langFromRequest(r)
	checker := s.checker()
	probe := func(host string, port int) string {
		if !check {
			return l.t("not_checked")
		}
		if checker(host, port) {
			return l.t("reachable")
		}
		return l.t("not_responding")
	}

	services := make([]serviceRow, 0, len(cfg.HTTPServices))
	for _, service := range cfg.HTTPServices {
		path := service.Path
		if path == "" {
			path = "/"
		}
		statusText := l.t("not_checked")
		if check {
			if u, err := url.Parse(service.BackendURL); err == nil {
				port := 80
				if u.Scheme == "https" {
					port = 443
				}
				if p := u.Port(); p != "" {
					port, _ = strconv.Atoi(p)
				}
				statusText = probe(u.Hostname(), port)
			}
		}
		services = append(services, serviceRow{
			Name: service.Name, Domain: service.Domain, Path: path,
			BackendURL: service.BackendURL, Status: statusText,
		})
	}

	routes := make([]routeRow, 0, len(cfg.SNIRoutes))
	backendMap := map[string]*backendRow{}
	for _, route := range cfg.SNIRoutes {
		host := route.BackendHost
		if host == "" {
			host = "127.0.0.1"
		}
		addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(route.BackendPort))
		portsText := l.t("all_ports")
		if len(route.Ports) > 0 {
			parts := make([]string, len(route.Ports))
			for i, p := range route.Ports {
				parts[i] = strconv.Itoa(p)
			}
			portsText = strings.Join(parts, ", ")
		}
		routes = append(routes, routeRow{
			Name: route.Name, SNI: route.SNI, Backend: addr,
			Ports: portsText, Disabled: route.Disabled,
		})
		row := backendMap[addr]
		if row == nil {
			row = &backendRow{Addr: addr, Status: probe(host, route.BackendPort)}
			backendMap[addr] = row
		}
		row.Routes++
		if !route.Disabled {
			row.Enabled++
		}
		if route.Name != "" {
			if row.Name != "" {
				row.Name += ", "
			}
			row.Name += route.Name
		}
	}
	backends := make([]backendRow, 0, len(backendMap))
	for _, row := range backendMap {
		if row.Name == "" {
			row.Name = "—"
		}
		backends = append(backends, *row)
	}
	sort.Slice(backends, func(i, j int) bool { return backends[i].Addr < backends[j].Addr })

	ports := make([]string, len(cfg.ListenPorts))
	for i, p := range cfg.ListenPorts {
		ports[i] = strconv.Itoa(p)
	}
	fakeHost := cfg.FakeSite.TLSHost
	if fakeHost == "" {
		fakeHost = "127.0.0.1"
	}

	manager := &certmgr.Manager{ConfigPath: s.ConfigPath}
	var certRows []certRow
	for _, st := range manager.Statuses(cfg) {
		kind := l.t("kind_http_service")
		if st.Kind == "fake_site" {
			kind = l.t("kind_fake_site")
		}
		state := l.t("cert_" + strings.ReplaceAll(st.State, "-", "_"))
		if st.Env != "" {
			state += " (" + st.Env + ")"
		}
		expiry := "—"
		if st.Exists && st.State != "invalid" {
			expiry = st.NotAfter.Format("2006-01-02")
		}
		certRows = append(certRows, certRow{
			Domain: st.Domain, Kind: kind, State: state,
			DaysLeft: st.DaysLeft, Expiry: expiry,
		})
	}
	certEnv := l.t("cert_env_staging")
	if cfg.Certs.Production {
		certEnv = "production"
	}

	data := dashboardData{
		Base:        base,
		Lang:        string(l),
		Dir:         l.dir(),
		T:           l.strings(),
		CSRF:        session.CSRF,
		Message:     message,
		Error:       errText,
		Pending:     pending(cfg),
		DryRun:      cfg.Nginx.DryRun,
		ListenPorts: strings.Join(ports, ", "),
		FakeSite:    net.JoinHostPort(strings.Trim(fakeHost, "[]"), strconv.Itoa(cfg.EffectiveFakeTLSPort())),
		Gateway:     net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.EffectiveGatewayPort())),
		Routes:      routes,
		Services:    services,
		Backends:    backends,
		Certs:       certRows,
		CertEnv:     certEnv,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = dashboardTemplate.Execute(w, data)
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, errText string, status int) {
	base := basePath(cfg)
	l := langFromRequest(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginTemplate.Execute(w, map[string]any{
		"Base": base, "Error": errText,
		"Lang": string(l), "Dir": l.dir(), "T": l.strings(),
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
}

const panelCSS = `
*{box-sizing:border-box}body{margin:0;font-family:Tahoma,Arial,sans-serif;background:#0f172a;color:#e2e8f0}
a{color:#38bdf8}header{background:#111827;border-bottom:1px solid #1f2937;padding:16px 24px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:20px;margin:0}h2{font-size:16px}main{max-width:1080px;margin:24px auto;padding:0 16px 40px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.card,.panel{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:16px}.card b{font-size:20px;display:block;margin-top:6px}
.panel{margin-bottom:16px}table{width:100%;border-collapse:collapse}th,td{padding:9px 8px;border-bottom:1px solid #1f2937;text-align:start}
input,button{font:inherit;border-radius:8px;border:1px solid #334155;padding:9px 11px}
input{background:#0b1220;color:#e2e8f0;width:100%}button{background:#0284c7;color:#fff;cursor:pointer;border:0}
button.danger{background:#b91c1c}button.ghost{background:#1f2937}form.inline{display:inline}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end}
label{font-size:13px;color:#94a3b8;display:block;margin-bottom:5px}
.notice{background:#082f49;border:1px solid #0369a1;padding:12px;border-radius:10px;margin-bottom:14px}
.error{background:#450a0a;border:1px solid #b91c1c;padding:12px;border-radius:10px;margin-bottom:14px}
.warn{color:#fbbf24}.ok{color:#4ade80}.muted{color:#94a3b8}.login{max-width:380px;margin:10vh auto}
.langs{display:flex;gap:8px;align-items:center}.langs a{border:1px solid #334155;border-radius:8px;padding:7px 11px;text-decoration:none;color:#e2e8f0}
.langs a.active{background:#0284c7;color:#fff;border-color:#0284c7}
code{direction:ltr;unicode-bidi:embed}
`

const langSwitcher = `<nav class="langs"><a href="{{.Base}}/lang/fa"{{if eq .Lang "fa"}} class="active"{{end}}>فارسی</a><a href="{{.Base}}/lang/en"{{if eq .Lang "en"}} class="active"{{end}}>English</a></nav>`

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.T.login_title}}</title><style>` + panelCSS + `</style></head><body>
<main class="login"><div class="panel"><h1>{{.T.app_name}}</h1>
<p>` + langSwitcher + `</p>
<p class="muted">{{.T.login_prompt}}</p>
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
<form method="post" action="{{.Base}}/login">
<label for="password">{{.T.password}}</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<p><button type="submit" style="width:100%">{{.T.sign_in}}</button></p>
</form></div></main></body></html>`))

var dashboardTemplate = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.T.dashboard_title}}</title><style>` + panelCSS + `</style></head><body>
<header><h1>{{.T.panel_title}}</h1>` + langSwitcher + `
<form class="inline" method="post" action="{{.Base}}/logout">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="ghost" type="submit">{{.T.sign_out}}</button></form></header>
<main>
{{if .Message}}<div class="notice">{{.Message}}</div>{{end}}
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
{{if .DryRun}}<div class="error">{{.T.dry_run_warning}}</div>{{end}}
<section class="cards">
<div class="card"><span class="muted">{{.T.public_ports}}</span><b><code>{{.ListenPorts}}</code></b></div>
<div class="card"><span class="muted">{{.T.sni_routes}}</span><b>{{len .Routes}}</b></div>
<div class="card"><span class="muted">{{.T.http_services}}</span><b>{{len .Services}}</b></div>
<div class="card"><span class="muted">{{.T.fake_site}}</span><b><code>{{.FakeSite}}</code></b></div>
<div class="card"><span class="muted">{{.T.http_gateway}}</span><b><code>{{.Gateway}}</code></b></div>
<div class="card"><span class="muted">{{.T.config_state}}</span><b>{{if .Pending}}<span class="warn">{{.T.pending_changes}}</span>{{else}}<span class="ok">{{.T.in_sync}}</span>{{end}}</b></div>
</section>

<section class="panel"><h2>{{.T.services}}</h2>
<p><a href="{{.Base}}/?check=1">{{.T.check_reachable}}</a></p>
<table><thead><tr><th>{{.T.name}}</th><th>{{.T.domain_path}}</th><th>{{.T.destination}}</th><th>{{.T.status}}</th><th></th></tr></thead><tbody>
{{range .Services}}<tr>
<td>{{.Name}}</td><td><code>{{.Domain}}{{.Path}}</code></td><td><code>{{.BackendURL}}</code></td><td>{{.Status}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/services/delete">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<input type="hidden" name="path" value="{{.Path}}">
<button class="danger" type="submit">{{$.T.delete}}</button></form></td></tr>
{{else}}<tr><td colspan="5" class="muted">{{.T.no_services}}</td></tr>{{end}}
</tbody></table>
<h2>{{.T.sni_destinations}}</h2>
<table><thead><tr><th>{{.T.name}}</th><th>{{.T.address}}</th><th>{{.T.active_routes}}</th><th>{{.T.status}}</th></tr></thead><tbody>
{{range .Backends}}<tr><td>{{.Name}}</td><td><code>{{.Addr}}</code></td><td>{{.Enabled}} {{$.T.of}} {{.Routes}}</td><td>{{.Status}}</td></tr>
{{else}}<tr><td colspan="4" class="muted">{{.T.no_destinations}}</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>{{.T.sni_routes}}</h2>
<table><thead><tr><th>{{.T.name}}</th><th>{{.T.sni}}</th><th>{{.T.destination}}</th><th>{{.T.public_port}}</th><th>{{.T.status}}</th><th></th></tr></thead><tbody>
{{range .Routes}}<tr>
<td>{{if .Name}}{{.Name}}{{else}}—{{end}}</td><td><code>{{.SNI}}</code></td><td><code>{{.Backend}}</code></td>
<td><code>{{.Ports}}</code></td><td>{{if .Disabled}}{{$.T.disabled}}{{else}}{{$.T.enabled}}{{end}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/routes/delete">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="sni" value="{{.SNI}}">
<button class="danger" type="submit">{{$.T.delete}}</button></form></td></tr>
{{else}}<tr><td colspan="6" class="muted">{{.T.no_routes}}</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>{{.T.certificates}}</h2>
<p class="muted">{{.T.cert_env_label}} {{.CertEnv}} — {{.T.cert_note}}</p>
<table><thead><tr><th>{{.T.domain}}</th><th>{{.T.kind}}</th><th>{{.T.status}}</th><th>{{.T.expiry}}</th><th>{{.T.days_left}}</th><th></th></tr></thead><tbody>
{{range .Certs}}<tr>
<td><code>{{.Domain}}</code></td><td>{{.Kind}}</td><td>{{.State}}</td><td><code>{{.Expiry}}</code></td><td>{{.DaysLeft}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/cert/issue">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<button type="submit">{{$.T.issue}}</button></form>
<form class="inline" method="post" action="{{$.Base}}/cert/renew">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<button class="ghost" type="submit">{{$.T.renew}}</button></form></td></tr>
{{else}}<tr><td colspan="6" class="muted">{{.T.no_cert_domains}}</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>{{.T.new_sni_route}}</h2>
<form method="post" action="{{.Base}}/routes/add">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="grid">
<div><label>{{.T.name}}</label><input name="name" placeholder="{{.T.route_name_ph}}"></div>
<div><label>{{.T.sni}}</label><input name="sni" placeholder="example.com" required></div>
<div><label>{{.T.service_address}}</label><input name="backend_host" value="127.0.0.1" required></div>
<div><label>{{.T.service_port}}</label><input name="backend_port" type="number" min="1" max="65535" placeholder="10443" required></div>
<div><label>{{.T.public_ports_hint}}</label><input name="ports" placeholder="443, 8443"></div>
<div><label><input type="checkbox" name="enabled" value="1" checked style="width:auto"> {{.T.enabled_label}}</label></div>
<div><button type="submit">{{.T.add_route}}</button></div>
</div></form></section>

<section class="panel"><h2>{{.T.new_http_service}}</h2>
<form method="post" action="{{.Base}}/services/add">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="grid">
<div><label>{{.T.name}}</label><input name="name" placeholder="{{.T.service_name_ph}}" required></div>
<div><label>{{.T.domain}}</label><input name="domain" placeholder="sub.example.com" required></div>
<div><label>{{.T.path}}</label><input name="path" value="/"></div>
<div><label>{{.T.destination_url}}</label><input name="backend_url" placeholder="http://127.0.0.1:2096" required></div>
<div><label>{{.T.cert_optional}}</label><input name="cert" placeholder="/etc/letsencrypt/live/.../fullchain.pem"></div>
<div><label>{{.T.key_optional}}</label><input name="key" placeholder="/etc/letsencrypt/live/.../privkey.pem"></div>
<div><button type="submit">{{.T.add_service}}</button></div>
</div></form></section>

<section class="panel"><h2>{{.T.save_apply}}</h2>
<p class="muted">{{.T.apply_note}}</p>
<form method="post" action="{{.Base}}/apply">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">{{.T.apply_button}}</button></form></section>
</main></body></html>`))
