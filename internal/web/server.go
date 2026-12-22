// Package web is Dargah's panel HTTP server: a small Persian RTL
// dashboard in the spirit of the panels operators already know —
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
	case path == "/healthz" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	case path == "/login" && r.Method == http.MethodGet:
		if _, ok := s.session(cfg, r); ok {
			http.Redirect(w, r, base+"/", http.StatusSeeOther)
			return
		}
		s.renderLogin(w, cfg, "", http.StatusOK)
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
		msg := flashMessages[r.URL.Query().Get("msg")]
		s.renderDashboard(w, cfg, base, session, msg, "", r.URL.Query().Get("check") == "1", http.StatusOK)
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
		s.renderDashboard(w, cfg, base, session, "", "نشست منقضی شده؛ صفحه را تازه کن و دوباره تلاش کن.", false, http.StatusForbidden)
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
	"route-added":     "مسیر اضافه شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
	"route-deleted":   "مسیر حذف شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
	"service-added":   "سرویس اضافه شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
	"service-deleted": "سرویس حذف شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
	"applied":         "اعمال شد: بکاپ گرفته شد، کانفیگ تست شد و nginx ریلود شد.",
	"cert-done":       "گواهی صادر/تمدید و اعمال شد.",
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
		s.renderLogin(w, cfg, "برای پنل هنوز رمز تنظیم نشده؛ اول روی سرور دستور set-password را اجرا کن.", http.StatusServiceUnavailable)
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
		s.renderLogin(w, cfg, "تلاش‌های ناموفق زیاد شده؛ پنج دقیقه صبر کن و دوباره تلاش کن.", http.StatusTooManyRequests)
		return
	}

	if !auth.VerifyPassword(r.PostFormValue("password"), cfg.Panel.PasswordHash) {
		s.mu.Lock()
		s.failures[client] = append(s.failures[client], now)
		s.mu.Unlock()
		s.renderLogin(w, cfg, "رمز درست نیست.", http.StatusUnauthorized)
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
			s.fail(w, base, session, "پورت‌های عمومی باید عدد باشند و با ویرگول جدا شوند.")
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
		s.renderDashboard(w, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, base+"/?msg=route-added", http.StatusSeeOther)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request, base string, session *auth.Session) {
	sni := strings.ToLower(strings.TrimSpace(r.PostFormValue("sni")))
	cfg, err := s.mutate(func(cfg *config.Config) error {
		for i, route := range cfg.SNIRoutes {
			if strings.ToLower(route.SNI) == sni {
				cfg.SNIRoutes = append(cfg.SNIRoutes[:i], cfg.SNIRoutes[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("مسیر پیدا نشد")
	})
	if err != nil {
		s.renderDashboard(w, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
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
		s.renderDashboard(w, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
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
		return fmt.Errorf("سرویس پیدا نشد")
	})
	if err != nil {
		s.renderDashboard(w, cfgOrLoad(s, cfg), base, session, "", err.Error(), false, http.StatusBadRequest)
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
		s.renderDashboard(w, cfg, base, session, "",
			"اعمال متوقف شد و هیچ فایلی تغییر نکرد؛ گواهی این بخش‌ها کامل نیست: "+strings.Join(blockers, "؛ "),
			false, http.StatusUnprocessableEntity)
		return
	}
	result := s.applierFor(cfg).Apply(renderedFiles(cfg))
	s.mu.Unlock()
	if result.OK {
		http.Redirect(w, r, base+"/?msg=applied", http.StatusSeeOther)
		return
	}
	s.renderDashboard(w, cfg, base, session, "", result.Message, false, http.StatusBadGateway)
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

func (s *Server) fail(w http.ResponseWriter, base string, session *auth.Session, message string) {
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		http.Error(w, "config error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderDashboard(w, cfg, base, session, "", message, false, http.StatusBadRequest)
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
		s.renderDashboard(w, cfg, base, session, "", "گواهی "+domain+": "+err.Error(), false, http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, base+"/?msg=cert-done", http.StatusSeeOther)
}

type dashboardData struct {
	Base        string
	CSRF        string
	Message     string
	Error       string
	Pending     bool
	DryRun      bool
	ListenPorts string
	FakeSite    string
	Gateway     string
	Routes      []config.SNIRoute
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

func (s *Server) renderDashboard(w http.ResponseWriter, cfg *config.Config, base string, session *auth.Session, message, errText string, check bool, status int) {
	if cfg == nil {
		http.Error(w, "config error", http.StatusInternalServerError)
		return
	}
	checker := s.checker()
	probe := func(host string, port int) string {
		if !check {
			return "بررسی نشده"
		}
		if checker(host, port) {
			return "در دسترس"
		}
		return "پاسخ نمی‌دهد"
	}

	services := make([]serviceRow, 0, len(cfg.HTTPServices))
	for _, service := range cfg.HTTPServices {
		path := service.Path
		if path == "" {
			path = "/"
		}
		statusText := "بررسی نشده"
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

	backendMap := map[string]*backendRow{}
	for _, route := range cfg.SNIRoutes {
		host := route.BackendHost
		if host == "" {
			host = "127.0.0.1"
		}
		addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(route.BackendPort))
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
				row.Name += "، "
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
		kind := "سرویس HTTP"
		if st.Kind == "fake_site" {
			kind = "سایت جعلی"
		}
		state := map[string]string{
			"missing": "ندارد", "ok": "معتبر", "expiring": "نزدیک انقضا",
			"expired": "منقضی", "invalid": "نامعتبر", "wrong-env": "محیط اشتباه",
		}[st.State]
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
	certEnv := "staging (تستی)"
	if cfg.Certs.Production {
		certEnv = "production"
	}

	data := dashboardData{
		Base:        base,
		CSRF:        session.CSRF,
		Message:     message,
		Error:       errText,
		Pending:     pending(cfg),
		DryRun:      cfg.Nginx.DryRun,
		ListenPorts: strings.Join(ports, ", "),
		FakeSite:    net.JoinHostPort(strings.Trim(fakeHost, "[]"), strconv.Itoa(cfg.EffectiveFakeTLSPort())),
		Gateway:     net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.EffectiveGatewayPort())),
		Routes:      cfg.SNIRoutes,
		Services:    services,
		Backends:    backends,
		Certs:       certRows,
		CertEnv:     certEnv,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = dashboardTemplate.Execute(w, data)
}

func (s *Server) renderLogin(w http.ResponseWriter, cfg *config.Config, errText string, status int) {
	base := basePath(cfg)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginTemplate.Execute(w, map[string]string{"Base": base, "Error": errText})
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
a{color:#38bdf8}header{background:#111827;border-bottom:1px solid #1f2937;padding:16px 24px;display:flex;justify-content:space-between;align-items:center}
h1{font-size:20px;margin:0}h2{font-size:16px}main{max-width:1080px;margin:24px auto;padding:0 16px 40px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.card,.panel{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:16px}.card b{font-size:20px;display:block;margin-top:6px}
.panel{margin-bottom:16px}table{width:100%;border-collapse:collapse}th,td{padding:9px 8px;border-bottom:1px solid #1f2937;text-align:right}
input,button{font:inherit;border-radius:8px;border:1px solid #334155;padding:9px 11px}
input{background:#0b1220;color:#e2e8f0;width:100%}button{background:#0284c7;color:#fff;cursor:pointer;border:0}
button.danger{background:#b91c1c}button.ghost{background:#1f2937}form.inline{display:inline}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end}
label{font-size:13px;color:#94a3b8;display:block;margin-bottom:5px}
.notice{background:#082f49;border:1px solid #0369a1;padding:12px;border-radius:10px;margin-bottom:14px}
.error{background:#450a0a;border:1px solid #b91c1c;padding:12px;border-radius:10px;margin-bottom:14px}
.warn{color:#fbbf24}.ok{color:#4ade80}.muted{color:#94a3b8}.login{max-width:380px;margin:10vh auto}
code{direction:ltr;unicode-bidi:embed}
`

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ورود | درگاه</title><style>` + panelCSS + `</style></head><body>
<main class="login"><div class="panel"><h1>درگاه</h1>
<p class="muted">برای ورود به پنل، رمز را وارد کن.</p>
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
<form method="post" action="{{.Base}}/login">
<label for="password">رمز عبور</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<p><button type="submit" style="width:100%">ورود</button></p>
</form></div></main></body></html>`))

var dashboardTemplate = template.Must(template.New("dashboard").Funcs(template.FuncMap{
	"backend": func(r config.SNIRoute) string {
		host := r.BackendHost
		if host == "" {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(r.BackendPort))
	},
	"ports": func(r config.SNIRoute) string {
		if len(r.Ports) == 0 {
			return "همه"
		}
		parts := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			parts[i] = strconv.Itoa(p)
		}
		return strings.Join(parts, ", ")
	},
}).Parse(`<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>داشبورد | درگاه</title><style>` + panelCSS + `</style></head><body>
<header><h1>پنل درگاه</h1>
<form class="inline" method="post" action="{{.Base}}/logout">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="ghost" type="submit">خروج</button></form></header>
<main>
{{if .Message}}<div class="notice">{{.Message}}</div>{{end}}
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
{{if .DryRun}}<div class="error">حالت dry-run فعال است: هنگام اعمال، nginx تست و ریلود نمی‌شود. این حالت فقط برای تست محلی است.</div>{{end}}
<section class="cards">
<div class="card"><span class="muted">پورت‌های عمومی</span><b><code>{{.ListenPorts}}</code></b></div>
<div class="card"><span class="muted">مسیرهای SNI</span><b>{{len .Routes}}</b></div>
<div class="card"><span class="muted">سرویس‌های HTTP</span><b>{{len .Services}}</b></div>
<div class="card"><span class="muted">سایت جعلی</span><b><code>{{.FakeSite}}</code></b></div>
<div class="card"><span class="muted">دروازهٔ HTTP</span><b><code>{{.Gateway}}</code></b></div>
<div class="card"><span class="muted">وضعیت کانفیگ</span><b>{{if .Pending}}<span class="warn">تغییر اعمال‌نشده دارد</span>{{else}}<span class="ok">با کانفیگ فعلی یکی است</span>{{end}}</b></div>
</section>

<section class="panel"><h2>سرویس‌ها</h2>
<p><a href="{{.Base}}/?check=1">بررسی در دسترس بودن سرویس‌ها</a></p>
<table><thead><tr><th>نام</th><th>دامنه / مسیر</th><th>مقصد</th><th>وضعیت</th><th></th></tr></thead><tbody>
{{range .Services}}<tr>
<td>{{.Name}}</td><td><code>{{.Domain}}{{.Path}}</code></td><td><code>{{.BackendURL}}</code></td><td>{{.Status}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/services/delete">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<input type="hidden" name="path" value="{{.Path}}">
<button class="danger" type="submit">حذف</button></form></td></tr>
{{else}}<tr><td colspan="5" class="muted">هنوز سرویس HTTP ساخته نشده.</td></tr>{{end}}
</tbody></table>
<h2>مقصدهای SNI</h2>
<table><thead><tr><th>نام</th><th>آدرس</th><th>مسیر فعال</th><th>وضعیت</th></tr></thead><tbody>
{{range .Backends}}<tr><td>{{.Name}}</td><td><code>{{.Addr}}</code></td><td>{{.Enabled}} از {{.Routes}}</td><td>{{.Status}}</td></tr>
{{else}}<tr><td colspan="4" class="muted">هنوز مقصدی نیست.</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>مسیرهای SNI</h2>
<table><thead><tr><th>نام</th><th>SNI</th><th>مقصد</th><th>پورت عمومی</th><th>وضعیت</th><th></th></tr></thead><tbody>
{{range .Routes}}<tr>
<td>{{if .Name}}{{.Name}}{{else}}—{{end}}</td><td><code>{{.SNI}}</code></td><td><code>{{backend .}}</code></td>
<td><code>{{ports .}}</code></td><td>{{if .Disabled}}غیرفعال{{else}}فعال{{end}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/routes/delete">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="sni" value="{{.SNI}}">
<button class="danger" type="submit">حذف</button></form></td></tr>
{{else}}<tr><td colspan="6" class="muted">هنوز مسیری ساخته نشده.</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>گواهی‌ها</h2>
<p class="muted">محیط صدور: {{.CertEnv}} — گواهی مسیرهای SNI مال بک‌اند خودشان است و اینجا مدیریت نمی‌شود.</p>
<table><thead><tr><th>دامنه</th><th>نوع</th><th>وضعیت</th><th>انقضا</th><th>روز مانده</th><th></th></tr></thead><tbody>
{{range .Certs}}<tr>
<td><code>{{.Domain}}</code></td><td>{{.Kind}}</td><td>{{.State}}</td><td><code>{{.Expiry}}</code></td><td>{{.DaysLeft}}</td>
<td><form class="inline" method="post" action="{{$.Base}}/cert/issue">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<button type="submit">صدور</button></form>
<form class="inline" method="post" action="{{$.Base}}/cert/renew">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="domain" value="{{.Domain}}">
<button class="ghost" type="submit">تمدید</button></form></td></tr>
{{else}}<tr><td colspan="6" class="muted">دامنه‌ای برای گواهی تعریف نشده؛ دامنهٔ سایت جعلی یا سرویس HTTP اضافه کن.</td></tr>{{end}}
</tbody></table></section>

<section class="panel"><h2>مسیر SNI جدید</h2>
<form method="post" action="{{.Base}}/routes/add">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="grid">
<div><label>نام</label><input name="name" placeholder="ریلیتی"></div>
<div><label>SNI</label><input name="sni" placeholder="example.com" required></div>
<div><label>آدرس سرویس</label><input name="backend_host" value="127.0.0.1" required></div>
<div><label>پورت سرویس</label><input name="backend_port" type="number" min="1" max="65535" placeholder="10443" required></div>
<div><label>پورت‌های عمومی (خالی = همه)</label><input name="ports" placeholder="443, 8443"></div>
<div><label><input type="checkbox" name="enabled" value="1" checked style="width:auto"> فعال باشد</label></div>
<div><button type="submit">اضافه‌کردن مسیر</button></div>
</div></form></section>

<section class="panel"><h2>سرویس HTTP جدید</h2>
<form method="post" action="{{.Base}}/services/add">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="grid">
<div><label>نام</label><input name="name" placeholder="اشتراک" required></div>
<div><label>دامنه</label><input name="domain" placeholder="sub.example.com" required></div>
<div><label>مسیر</label><input name="path" value="/"></div>
<div><label>آدرس مقصد</label><input name="backend_url" placeholder="http://127.0.0.1:2096" required></div>
<div><label>گواهی (اختیاری)</label><input name="cert" placeholder="/etc/letsencrypt/live/.../fullchain.pem"></div>
<div><label>کلید (اختیاری)</label><input name="key" placeholder="/etc/letsencrypt/live/.../privkey.pem"></div>
<div><button type="submit">اضافه‌کردن سرویس</button></div>
</div></form></section>

<section class="panel"><h2>ذخیره و اعمال امن</h2>
<p class="muted">اول از کانفیگ فعلی بکاپ گرفته می‌شود، بعد کانفیگ جدید نوشته و با
<code>nginx -t</code> تست می‌شود و فقط در صورت موفقیت ریلود انجام می‌شود.
اگر هر مرحله خطا بدهد، خودکار به حالت قبلی برمی‌گردد.</p>
<form method="post" action="{{.Base}}/apply">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">ذخیره و اعمال</button></form></section>
</main></body></html>`))
