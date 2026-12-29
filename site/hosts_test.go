package site

import (
	"context"
	"kitty/database"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDomainLifecycle(t *testing.T) {
	t.Setenv("KITTY_DB_PATH", filepath.Join(t.TempDir(), "test.db"))
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Setenv("KITTY_APP_URL", "https://app.example.org")
	t.Setenv("KITTY_SITE_SUFFIX", "k.example.org")
	t.Setenv("KITTY_DOMAIN_IPS", "192.0.2.1")
	t.Cleanup(database.CloseDB)
	if err := database.Register(&database.User{Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	router := HostRouter(http.NotFoundHandler())
	proxy := httptest.NewTLSServer(router)
	defer proxy.Close()
	var txt string
	checks := domainChecks{
		txt: func(ctx context.Context, name string) ([]string, error) {
			if name != "_kitty.example.com." {
				t.Fatal(name)
			}
			return []string{txt}, nil
		},
		ips: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		},
		proxy: proxy.Listener.Addr().String(),
	}
	load := func() database.Site {
		var s database.Site
		if err := database.GetDB().First(&s).Error; err != nil {
			t.Fatal(err)
		}
		return s
	}
	action := func(name string, success bool) {
		t.Helper()
		r := httptest.NewRequest("POST", "/dashboard/domain", nil)
		r.Form = url.Values{"action": {name}, "domain": {"example.com"}}
		if err := checks.action(r, load()); (err == nil) != success {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ask := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/internal/allow-domain?domain=example.com", nil)
		r.RemoteAddr = "127.0.0.1:2345"
		AllowDomain(w, r)
		if w.Code != status {
			t.Fatalf("certificate permission: %d", w.Code)
		}
	}
	get := func(addr string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", addr, nil))
		if w.Code != status {
			t.Fatalf("%s: %d", addr, w.Code)
		}
		return w
	}
	const short = "https://alice.k.example.org"
	action("connect", true)
	action("verify", false)
	ask(404)
	txt = load().Challenge
	action("verify", true)
	ask(204)
	get("https://example.com/", 404)
	action("activate", false)
	pending := load()
	if Origin(&pending) != short {
		t.Fatal("activated before valid HTTPS")
	}
	checks.tlsConfig = proxy.Client().Transport.(*http.Transport).TLSClientConfig
	action("activate", true)
	if w := get(short+"/entry/?a=b", 307); w.Header().Get("Location") != "https://example.com/entry/?a=b" {
		t.Fatal(w.Header())
	}
	if !strings.Contains(get("https://example.com/", 200).Body.String(), `rel="canonical" href="https://example.com/"`) {
		t.Fatal("stale canonical URL")
	}
	txt = ""
	expired := time.Now().UTC().Add(-49 * time.Hour)
	if err := database.GetDB().Model(&database.Site{}).Where("handle=?", "alice").Update("domain_checked", expired).Error; err != nil {
		t.Fatal(err)
	}
	if err := checks.recheck(t.Context(), load()); err != nil {
		t.Fatal(err)
	}
	ask(404)
	get("https://example.com/", 404)
	get(short+"/", 200)
}
