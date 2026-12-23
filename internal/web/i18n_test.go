package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Every key must exist, non-empty, in both languages.
func TestCatalogCoverage(t *testing.T) {
	for key, en := range catalog[langEN] {
		if strings.TrimSpace(en) == "" {
			t.Errorf("en[%q] is empty", key)
		}
		fa, ok := catalog[langFA][key]
		if !ok || strings.TrimSpace(fa) == "" {
			t.Errorf("fa[%q] missing or empty", key)
		}
	}
	for key := range catalog[langFA] {
		if _, ok := catalog[langEN][key]; !ok {
			t.Errorf("fa has extra key %q with no en entry", key)
		}
	}
	if len(catalog[langEN]) != len(catalog[langFA]) {
		t.Fatalf("catalog sizes differ: en=%d fa=%d", len(catalog[langEN]), len(catalog[langFA]))
	}
}

func requestWithLang(f *panelFixture, method, path string, form url.Values, langValue, acceptLanguage string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.RemoteAddr = "127.0.0.1:12345"
	if acceptLanguage != "" {
		req.Header.Set("Accept-Language", acceptLanguage)
	}
	if langValue != "" {
		req.AddCookie(&http.Cookie{Name: langCookie, Value: langValue})
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

// Default is English even when the browser asks for Persian.
func TestDefaultLanguageIsEnglish(t *testing.T) {
	f := newFixture(t)
	rec := requestWithLang(f, http.MethodGet, "/dargah/login", nil, "", "fa-IR,fa;q=0.9")
	body := rec.Body.String()
	for _, want := range []string{`lang="en" dir="ltr"`, "Sign in", "فارسی", "English"} {
		if !strings.Contains(body, want) {
			t.Errorf("login page missing %q", want)
		}
	}
	// A bogus cookie value also falls back to English.
	rec = requestWithLang(f, http.MethodGet, "/dargah/login", nil, "de", "")
	if !strings.Contains(rec.Body.String(), `lang="en" dir="ltr"`) {
		t.Error("bogus lang cookie did not fall back to English")
	}
}

func TestPersianCookieRTL(t *testing.T) {
	f := newFixture(t)
	rec := requestWithLang(f, http.MethodGet, "/dargah/login", nil, "fa", "")
	body := rec.Body.String()
	for _, want := range []string{`lang="fa" dir="rtl"`, "ورود", "رمز عبور"} {
		if !strings.Contains(body, want) {
			t.Errorf("fa login page missing %q", want)
		}
	}
	f.login(t)
	rec = requestWithLang(f, http.MethodGet, "/dargah/", nil, "fa", "")
	body = rec.Body.String()
	for _, want := range []string{`lang="fa" dir="rtl"`, "پنل درگاه", "مسیرهای SNI", "گواهی‌ها", "ذخیره و اعمال"} {
		if !strings.Contains(body, want) {
			t.Errorf("fa dashboard missing %q", want)
		}
	}
	rec = requestWithLang(f, http.MethodGet, "/dargah/", nil, "", "")
	body = rec.Body.String()
	for _, want := range []string{`lang="en" dir="ltr"`, "Dargah panel", "SNI routes", "Certificates", "Save &amp; apply"} {
		if !strings.Contains(body, want) {
			t.Errorf("en dashboard missing %q", want)
		}
	}
}

func TestLanguageSwitchSetsCookie(t *testing.T) {
	f := newFixture(t)
	rec := requestWithLang(f, http.MethodGet, "/dargah/lang/fa", nil, "", "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("lang switch status = %d", rec.Code)
	}
	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == langCookie {
			found = c
		}
	}
	if found == nil || found.Value != "fa" || found.Path != "/dargah" || found.MaxAge <= 0 {
		t.Fatalf("lang cookie = %+v", found)
	}
	// Unknown language is not a route.
	rec = requestWithLang(f, http.MethodGet, "/dargah/lang/de", nil, "", "")
	if rec.Code == http.StatusOK {
		t.Fatal("unknown language route returned 200")
	}
}

func TestLocalizedErrorsAndFlash(t *testing.T) {
	f := newFixture(t)
	rec := requestWithLang(f, http.MethodPost, "/dargah/login", url.Values{"password": {"nope"}}, "fa", "")
	if !strings.Contains(rec.Body.String(), "رمز درست نیست.") {
		t.Error("fa wrong-password error missing")
	}
	rec = requestWithLang(f, http.MethodPost, "/dargah/login", url.Values{"password": {"nope"}}, "", "")
	if !strings.Contains(rec.Body.String(), "Wrong password.") {
		t.Error("en wrong-password error missing")
	}
	f.login(t)
	rec = requestWithLang(f, http.MethodGet, "/dargah/?msg=applied", nil, "fa", "")
	if !strings.Contains(rec.Body.String(), "اعمال شد") {
		t.Error("fa flash message missing")
	}
	rec = requestWithLang(f, http.MethodGet, "/dargah/?msg=applied", nil, "", "")
	if !strings.Contains(rec.Body.String(), "Applied:") {
		t.Error("en flash message missing")
	}
}
