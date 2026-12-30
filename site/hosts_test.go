package site

import (
	"context"
	"io"
	"kitty/database"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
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
	list := func(forwarded bool, status int, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/internal/domains", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		if forwarded {
			r.Header.Set("X-Forwarded-For", "192.0.2.1")
		}
		ApprovedDomains(w, r)
		if w.Code != status || strings.TrimSpace(w.Body.String()) != body {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	list(true, 404, "404 page not found")
	list(false, 200, `["example.com"]`)
	suspended := database.Suspension{UserID: load().UserID}
	if err := database.GetDB().Create(&suspended).Error; err != nil {
		t.Fatal(err)
	}
	ask(404)
	list(false, 200, `[]`)
	get("https://example.com/.well-known/kitty", 404)
	if err := database.GetDB().Delete(&suspended).Error; err != nil {
		t.Fatal(err)
	}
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
	list(false, 200, `[]`)
	ask(404)
	get("https://example.com/", 404)
	get(short+"/", 200)
	if err := checks.recheck(t.Context(), load()); err != nil {
		t.Fatal(err)
	}
	ask(404)
	get("https://example.com/", 404)
	get(short+"/", 200)
}

func TestDomainAddresses(t *testing.T) {
	const origin = "192.0.2.1"
	for _, addresses := range [][]string{
		{"127.0.0.1"}, {"::ffff:10.0.0.1"}, {"169.254.169.254"}, {"::1"},
		{"104.21.17.103", origin}, {"104.21.17.103", "2001:db8::1"}, {"8.8.8.8"},
	} {
		var ips []netip.Addr
		for _, addr := range addresses {
			ips = append(ips, netip.MustParseAddr(addr))
		}
		if _, err := proxyAddresses(ips, origin); err == nil {
			t.Errorf("accepted unexpected or mixed addresses: %v", addresses)
		}
	}
}

func TestProxiedDomain(t *testing.T) {
	t.Setenv("KITTY_DB_PATH", filepath.Join(t.TempDir(), "test.db"))
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Setenv("KITTY_APP_URL", "https://app.example.org")
	t.Setenv("KITTY_SITE_SUFFIX", "k.example.org")
	t.Setenv("KITTY_DOMAIN_IPS", "192.0.2.1")
	t.Cleanup(database.CloseDB)
	if err := database.Register(&database.User{Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	load := func() database.Site {
		var s database.Site
		if err := database.GetDB().First(&s).Error; err != nil {
			t.Fatal(err)
		}
		return s
	}
	origin := httptest.NewTLSServer(HostRouter(http.NotFoundHandler()))
	defer origin.Close()
	upstream, _ := url.Parse(origin.URL)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = origin.Client().Transport
	paths := make(chan string, 8)
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != r.Host || !strings.HasPrefix(r.URL.Path, routePrefix) {
			t.Errorf("wrong public request: %s %s %s", r.Host, r.TLS.ServerName, r.URL.Path)
		}
		paths <- r.URL.Path
		proxy.ServeHTTP(w, r)
	}))
	defer edge.Close()
	checks := defaultChecks()
	checks.proxy = origin.Listener.Addr().String()
	checks.tlsConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig
	checks.txt = func(context.Context, string) ([]string, error) { return []string{load().Challenge}, nil }
	checks.ips = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2606:4700:3037::6815:1167"), netip.MustParseAddr("104.21.17.103")}, nil
	}
	routeTo := func(server *httptest.Server) {
		checks.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "[2606:4700:3037::6815:1167]:443" {
				return nil, net.ErrClosed // No IPv6 connectivity at the origin.
			}
			if addr != "104.21.17.103:443" {
				t.Errorf("unexpected destination: %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		}
	}
	routeTo(edge)
	action := func(name string) error {
		r := httptest.NewRequest("POST", "/dashboard/domain", nil)
		r.Form = url.Values{"action": {name}, "domain": {"example.com"}}
		return checks.action(r, load())
	}
	for _, name := range []string{"connect", "verify"} {
		if err := action(name); err != nil {
			t.Fatal(err)
		}
	}
	if s := load(); !s.Approved || s.Verified || len(paths) != 0 {
		t.Fatal("DNS should allow certificate issuance but not activate or contact the public site")
	}
	redirect := httptest.NewTLSServer(http.RedirectHandler("https://example.com/", http.StatusFound))
	defer redirect.Close()
	routeTo(redirect)
	if err := action("activate"); err == nil || load().Verified {
		t.Fatal("accepted a redirect instead of the one-time response")
	}
	routeTo(edge)
	if err := action("activate"); err != nil {
		t.Fatal(err)
	}
	s := load()
	if !s.Verified || len(paths) != 1 {
		t.Fatal("expected activation through the public proxy")
	}
	first := <-paths
	req, _ := http.NewRequest("GET", origin.URL+first, nil)
	req.Host = "example.com"
	res, err := origin.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("route proof remained available after use")
	}
	stale := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, s.Challenge)
	}))
	defer stale.Close()
	routeTo(stale)
	if err := action("verify"); err == nil {
		t.Fatal("a live DNS check accepted the public TXT value as proof of routing")
	}
	if err := checks.recheck(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if current := load(); !current.Verified || current.DomainError == "" || !current.DomainChecked.Equal(s.DomainChecked) {
		t.Fatal("a failed recheck should preserve the site without extending verification")
	}
	routeTo(edge)
	if err := checks.recheck(t.Context(), load()); err != nil {
		t.Fatal(err)
	}
	if load().DomainError != "" || len(paths) != 1 || <-paths == first {
		t.Fatal("recheck did not use a fresh route proof")
	}
}
