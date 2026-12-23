package web

import "net/http"

// The panel speaks English and Persian. English is the default — the
// browser's Accept-Language is deliberately ignored — and the choice
// is stored in a cookie when the operator clicks فارسی or English.
const langCookie = "dargah_lang"

type lang string

const (
	langEN lang = "en"
	langFA lang = "fa"
)

func (l lang) dir() string {
	if l == langFA {
		return "rtl"
	}
	return "ltr"
}

func langFromRequest(r *http.Request) lang {
	if cookie, err := r.Cookie(langCookie); err == nil && cookie.Value == string(langFA) {
		return langFA
	}
	return langEN
}

// t returns one catalog string; a missing key falls back to English,
// then to the key itself so gaps are visible rather than blank.
func (l lang) t(key string) string {
	if s, ok := catalog[l][key]; ok && s != "" {
		return s
	}
	if s, ok := catalog[langEN][key]; ok && s != "" {
		return s
	}
	return key
}

// strings returns the whole catalog for templates as .T.key.
func (l lang) strings() map[string]string {
	out := make(map[string]string, len(catalog[langEN]))
	for key := range catalog[langEN] {
		out[key] = l.t(key)
	}
	return out
}

var catalog = map[lang]map[string]string{
	langEN: {
		"app_name":              "Dargah",
		"login_title":           "Sign in | Dargah",
		"login_prompt":          "Enter the panel password to sign in.",
		"password":              "Password",
		"sign_in":               "Sign in",
		"dashboard_title":       "Dashboard | Dargah",
		"panel_title":           "Dargah panel",
		"sign_out":              "Sign out",
		"dry_run_warning":       "Dry-run mode is on: apply will not test or reload nginx. This mode is for local testing only.",
		"public_ports":          "Public ports",
		"sni_routes":            "SNI routes",
		"http_services":         "HTTP services",
		"fake_site":             "Fake site",
		"http_gateway":          "HTTP gateway",
		"config_state":          "Config state",
		"pending_changes":       "Unapplied changes",
		"in_sync":               "Matches the live config",
		"services":              "Services",
		"check_reachable":       "Check whether services are reachable",
		"name":                  "Name",
		"domain_path":           "Domain / path",
		"destination":           "Destination",
		"status":                "Status",
		"delete":                "Delete",
		"no_services":           "No HTTP service yet.",
		"sni_destinations":      "SNI destinations",
		"address":               "Address",
		"active_routes":         "Active routes",
		"of":                    "of",
		"no_destinations":       "No destination yet.",
		"sni":                   "SNI",
		"public_port":           "Public port",
		"enabled":               "Enabled",
		"disabled":              "Disabled",
		"no_routes":             "No route yet.",
		"certificates":          "Certificates",
		"cert_env_label":        "Issuing environment:",
		"cert_note":             "SNI route backends keep their own certificates; they are not managed here.",
		"domain":                "Domain",
		"kind":                  "Kind",
		"expiry":                "Expiry",
		"days_left":             "Days left",
		"issue":                 "Issue",
		"renew":                 "Renew",
		"no_cert_domains":       "No certificate domain is defined; add a fake-site domain or an HTTP service.",
		"new_sni_route":         "New SNI route",
		"route_name_ph":         "reality",
		"service_address":       "Service address",
		"service_port":          "Service port",
		"public_ports_hint":     "Public ports (empty = all)",
		"enabled_label":         "Enabled",
		"add_route":             "Add route",
		"new_http_service":      "New HTTP service",
		"service_name_ph":       "subscription",
		"path":                  "Path",
		"destination_url":       "Destination URL",
		"cert_optional":         "Certificate (optional)",
		"key_optional":          "Key (optional)",
		"add_service":           "Add service",
		"save_apply":            "Save & apply safely",
		"apply_note":            "The current config is backed up first, the new config is written and tested with nginx -t, and nginx is reloaded only on success. Any failure rolls back automatically.",
		"apply_button":          "Save & apply",
		"all_ports":             "all",
		"not_checked":           "Not checked",
		"reachable":             "Reachable",
		"not_responding":        "Not responding",
		"kind_http_service":     "HTTP service",
		"kind_fake_site":        "Fake site",
		"cert_missing":          "Missing",
		"cert_ok":               "Valid",
		"cert_expiring":         "Expiring soon",
		"cert_expired":          "Expired",
		"cert_invalid":          "Invalid",
		"cert_wrong_env":        "Wrong environment",
		"cert_env_staging":      "staging (test)",
		"err_session_expired":   "Your session expired; refresh the page and try again.",
		"err_no_password":       "No panel password is set yet; run set-password on the server first.",
		"err_locked_out":        "Too many failed attempts; wait five minutes and try again.",
		"err_wrong_password":    "Wrong password.",
		"err_ports_numeric":     "Public ports must be numbers separated by commas.",
		"err_route_not_found":   "Route not found.",
		"err_service_not_found": "Service not found.",
		"err_apply_blocked":     "Apply stopped and no file was changed; certificates are incomplete for: ",
		"err_cert_prefix":       "Certificate ",
		"flash_route_added":     "Route added; press \"Save & apply\" to activate it.",
		"flash_route_deleted":   "Route deleted; press \"Save & apply\" to activate it.",
		"flash_service_added":   "Service added; press \"Save & apply\" to activate it.",
		"flash_service_deleted": "Service deleted; press \"Save & apply\" to activate it.",
		"flash_applied":         "Applied: backup taken, config tested and nginx reloaded.",
		"flash_cert_done":       "Certificate issued/renewed and applied.",
	},
	langFA: {
		"app_name":              "درگاه",
		"login_title":           "ورود | درگاه",
		"login_prompt":          "برای ورود به پنل، رمز را وارد کن.",
		"password":              "رمز عبور",
		"sign_in":               "ورود",
		"dashboard_title":       "داشبورد | درگاه",
		"panel_title":           "پنل درگاه",
		"sign_out":              "خروج",
		"dry_run_warning":       "حالت dry-run فعال است: هنگام اعمال، nginx تست و ریلود نمی‌شود. این حالت فقط برای تست محلی است.",
		"public_ports":          "پورت‌های عمومی",
		"sni_routes":            "مسیرهای SNI",
		"http_services":         "سرویس‌های HTTP",
		"fake_site":             "سایت جعلی",
		"http_gateway":          "دروازهٔ HTTP",
		"config_state":          "وضعیت کانفیگ",
		"pending_changes":       "تغییر اعمال‌نشده دارد",
		"in_sync":               "با کانفیگ فعلی یکی است",
		"services":              "سرویس‌ها",
		"check_reachable":       "بررسی در دسترس بودن سرویس‌ها",
		"name":                  "نام",
		"domain_path":           "دامنه / مسیر",
		"destination":           "مقصد",
		"status":                "وضعیت",
		"delete":                "حذف",
		"no_services":           "هنوز سرویس HTTP ساخته نشده.",
		"sni_destinations":      "مقصدهای SNI",
		"address":               "آدرس",
		"active_routes":         "مسیر فعال",
		"of":                    "از",
		"no_destinations":       "هنوز مقصدی نیست.",
		"sni":                   "SNI",
		"public_port":           "پورت عمومی",
		"enabled":               "فعال",
		"disabled":              "غیرفعال",
		"no_routes":             "هنوز مسیری ساخته نشده.",
		"certificates":          "گواهی‌ها",
		"cert_env_label":        "محیط صدور:",
		"cert_note":             "گواهی مسیرهای SNI مال بک‌اند خودشان است و اینجا مدیریت نمی‌شود.",
		"domain":                "دامنه",
		"kind":                  "نوع",
		"expiry":                "انقضا",
		"days_left":             "روز مانده",
		"issue":                 "صدور",
		"renew":                 "تمدید",
		"no_cert_domains":       "دامنه‌ای برای گواهی تعریف نشده؛ دامنهٔ سایت جعلی یا سرویس HTTP اضافه کن.",
		"new_sni_route":         "مسیر SNI جدید",
		"route_name_ph":         "ریلیتی",
		"service_address":       "آدرس سرویس",
		"service_port":          "پورت سرویس",
		"public_ports_hint":     "پورت‌های عمومی (خالی = همه)",
		"enabled_label":         "فعال باشد",
		"add_route":             "اضافه‌کردن مسیر",
		"new_http_service":      "سرویس HTTP جدید",
		"service_name_ph":       "اشتراک",
		"path":                  "مسیر",
		"destination_url":       "آدرس مقصد",
		"cert_optional":         "گواهی (اختیاری)",
		"key_optional":          "کلید (اختیاری)",
		"add_service":           "اضافه‌کردن سرویس",
		"save_apply":            "ذخیره و اعمال امن",
		"apply_note":            "اول از کانفیگ فعلی بکاپ گرفته می‌شود، بعد کانفیگ جدید نوشته و با nginx -t تست می‌شود و فقط در صورت موفقیت ریلود انجام می‌شود. اگر هر مرحله خطا بدهد، خودکار به حالت قبلی برمی‌گردد.",
		"apply_button":          "ذخیره و اعمال",
		"all_ports":             "همه",
		"not_checked":           "بررسی نشده",
		"reachable":             "در دسترس",
		"not_responding":        "پاسخ نمی‌دهد",
		"kind_http_service":     "سرویس HTTP",
		"kind_fake_site":        "سایت جعلی",
		"cert_missing":          "ندارد",
		"cert_ok":               "معتبر",
		"cert_expiring":         "نزدیک انقضا",
		"cert_expired":          "منقضی",
		"cert_invalid":          "نامعتبر",
		"cert_wrong_env":        "محیط اشتباه",
		"cert_env_staging":      "staging (تستی)",
		"err_session_expired":   "نشست منقضی شده؛ صفحه را تازه کن و دوباره تلاش کن.",
		"err_no_password":       "برای پنل هنوز رمز تنظیم نشده؛ اول روی سرور دستور set-password را اجرا کن.",
		"err_locked_out":        "تلاش‌های ناموفق زیاد شده؛ پنج دقیقه صبر کن و دوباره تلاش کن.",
		"err_wrong_password":    "رمز درست نیست.",
		"err_ports_numeric":     "پورت‌های عمومی باید عدد باشند و با ویرگول جدا شوند.",
		"err_route_not_found":   "مسیر پیدا نشد.",
		"err_service_not_found": "سرویس پیدا نشد.",
		"err_apply_blocked":     "اعمال متوقف شد و هیچ فایلی تغییر نکرد؛ گواهی این بخش‌ها کامل نیست: ",
		"err_cert_prefix":       "گواهی ",
		"flash_route_added":     "مسیر اضافه شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
		"flash_route_deleted":   "مسیر حذف شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
		"flash_service_added":   "سرویس اضافه شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
		"flash_service_deleted": "سرویس حذف شد؛ برای فعال‌شدن «ذخیره و اعمال» را بزن.",
		"flash_applied":         "اعمال شد: بکاپ گرفته شد، کانفیگ تست شد و nginx ریلود شد.",
		"flash_cert_done":       "گواهی صادر/تمدید و اعمال شد.",
	},
}
