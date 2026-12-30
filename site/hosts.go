package site

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"kitty/constants"
	"kitty/database"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func AppURL() string {
	if raw := os.Getenv("KITTY_APP_URL"); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	if constants.DEBUG_MODE {
		return "http://localhost:6835"
	}
	return constants.PUBLIC_URL
}

func suffix() string {
	if h := os.Getenv("KITTY_SITE_SUFFIX"); h != "" {
		return h
	}
	if constants.DEBUG_MODE {
		return "localhost"
	}
	return "k.meadow.cafe"
}

func sitePrefix() string { return os.Getenv("KITTY_SITE_PREFIX") }

func maxHandleLength() int { return 63 - len(sitePrefix()) }

func shortOrigin(s *database.Site) string {
	base, _ := url.Parse(AppURL())
	host := sitePrefix() + s.Handle + "." + suffix()
	if port := base.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	return base.Scheme + "://" + host
}

func Origin(s *database.Site) string {
	if s.Domain != nil && s.Verified {
		return "https://" + *s.Domain
	}
	return shortOrigin(s)
}

func HostRouter(app http.Handler) http.Handler {
	if !database.ValidHandle(sitePrefix() + "a") {
		panic("invalid KITTY_SITE_PREFIX")
	}
	base, err := url.Parse(AppURL())
	if err != nil || base.Hostname() == "" || base.Path != "" || base.RawQuery != "" || base.User != nil || base.Fragment != "" || base.Scheme != "https" && !(constants.DEBUG_MODE && base.Scheme == "http") {
		panic("invalid KITTY_APP_URL")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(strings.TrimSuffix((&url.URL{Host: r.Host}).Hostname(), "."))
		if host == base.Hostname() || constants.DEBUG_MODE && base.Hostname() == "localhost" && host == "127.0.0.1" {
			app.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		var result struct {
			database.Site
			PermalinkPath string
		}
		const fields = "id, handle, domain, approved, verified, challenge, domain_checked"
		q := database.ActiveSites(database.GetDB()).Model(&database.Site{}).Select(fields)
		id, isPermalink := strings.CutPrefix(r.URL.Path, "/_/")
		if isPermalink {
			id = strings.TrimSuffix(id, "/")
			if parsed, err := uuid.Parse(id); err != nil || parsed.String() != id {
				http.NotFound(w, r)
				return
			}
			// Read just the live path, including for sites built before permalinks.
			q = q.Select(fields+", json_extract(source, ?) AS permalink_path", `$.Entries."`+id+`".Live.Path`)
		}
		label, underSuffix := strings.CutSuffix(host, "."+suffix())
		handle, prefixed := strings.CutPrefix(label, sitePrefix())
		if underSuffix && prefixed && len(label) <= 63 && database.ValidHandle(handle) {
			q = q.Where("handle=?", handle)
		} else {
			q = approvedDomains(q).Where("domain=?", host)
		}
		if q.First(&result).Error != nil {
			http.NotFound(w, r)
			return
		}
		s := result.Site
		if s.Domain != nil && host == *s.Domain {
			if strings.HasPrefix(r.URL.Path, routePrefix) {
				serveRouteCheck(w, r, s)
				return
			}
			if r.URL.Path == "/.well-known/kitty" {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "text/plain")
				io.WriteString(w, s.Challenge)
				return
			}
			if !s.Verified {
				http.NotFound(w, r)
				return
			}
		}
		redirectDomain := s.Verified && s.Domain != nil && host != *s.Domain && s.DomainChecked.After(time.Now().Add(-48*time.Hour))
		if isPermalink {
			w.Header().Set("Cache-Control", "no-store")
			if result.PermalinkPath == "" {
				http.NotFound(w, r)
				return
			}
			to := &url.URL{Path: "/" + result.PermalinkPath + "/", RawQuery: r.URL.RawQuery}
			destination := to.String()
			if redirectDomain {
				destination = Origin(&s) + destination
			}
			http.Redirect(w, r, destination, http.StatusTemporaryRedirect)
			return
		}
		if redirectDomain {
			http.Redirect(w, r, Origin(&s)+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}
		name := "html" + r.URL.Path
		if path.Ext(name) == "" {
			if !strings.HasSuffix(name, "/") {
				name += "/"
			}
			name += "index.html"
		}
		var file database.File
		if database.GetDB().Where("site_id=? AND name=?", s.ID, name).First(&file).Error != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(file.Data)
	})
}

func localProxy(r *http.Request) bool {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return r.Method == "GET" && net.ParseIP(ip).IsLoopback() && r.Header.Get("X-Forwarded-For") == ""
}

func approvedDomains(q *gorm.DB) *gorm.DB {
	return q.Where("domain IS NOT NULL AND approved AND domain_checked>?", time.Now().UTC().Add(-48*time.Hour))
}

func ApprovedDomains(w http.ResponseWriter, r *http.Request) {
	if !localProxy(r) {
		http.NotFound(w, r)
		return
	}
	domains := []string{}
	if err := approvedDomains(database.ActiveSites(database.GetDB()).Model(&database.Site{})).Order("domain").Pluck("domain", &domains).Error; err != nil {
		http.Error(w, "Domain list unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, domains)
}

func AllowDomain(w http.ResponseWriter, r *http.Request) {
	if !localProxy(r) {
		http.NotFound(w, r)
		return
	}
	domain := strings.ToLower(r.URL.Query().Get("domain"))
	var count int64
	q := approvedDomains(database.ActiveSites(database.GetDB()).Model(&database.Site{}))
	if q.Where("domain=?", domain).Count(&count).Error != nil || count != 1 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

type domainChecks struct {
	txt       func(context.Context, string) ([]string, error)
	ips       func(context.Context, string, string) ([]netip.Addr, error)
	dial      func(context.Context, string, string) (net.Conn, error)
	proxy     string
	tlsConfig *tls.Config
}

func defaultChecks() domainChecks {
	return domainChecks{
		txt: net.DefaultResolver.LookupTXT, ips: net.DefaultResolver.LookupNetIP,
		dial: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, proxy: "127.0.0.1:443",
	}
}

func (d domainChecks) ownership(ctx context.Context, s database.Site) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	txt, err := d.txt(ctx, "_kitty."+*s.Domain+".")
	if err != nil || s.Challenge == "" || !slices.Contains(txt, s.Challenge) {
		return nil, errors.New("TXT challenge not found; check DNS and retry")
	}
	addresses, err := d.ips(ctx, "ip", *s.Domain+".")
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("domain has no address; check DNS")
	}
	return proxyAddresses(addresses, os.Getenv("KITTY_DOMAIN_IPS"))
}

func (d domainChecks) check(ctx context.Context, s database.Site, routing bool) error {
	edges, err := d.ownership(ctx, s)
	if err != nil || !routing {
		return err
	}
	if err := d.https(ctx, s); err != nil || len(edges) == 0 {
		return err
	}
	return d.checkRoute(ctx, s, edges)
}

// Check the origin certificate and routing before asking Cloudflare to connect.
func (d domainChecks) https(ctx context.Context, s database.Site) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+*s.Domain+"/.well-known/kitty", nil)
	if err != nil {
		return err
	}
	tr := &http.Transport{TLSClientConfig: d.tlsConfig, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", d.proxy)
	}}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return errors.New("HTTPS is not ready at the origin yet. Wait for the certificate and retry. If using Cloudflare, make sure HTTP requests to /.well-known/acme-challenge/ reach Kitty on port 80")
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 128))
	if err != nil || res.StatusCode != 200 || string(body) != s.Challenge {
		return errors.New("HTTPS did not reach this site; check proxy routing")
	}
	return nil
}

func (d domainChecks) action(r *http.Request, s database.Site) error {
	host := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
	action := r.FormValue("action")
	switch action {
	case "connect":
		if os.Getenv("KITTY_DOMAIN_IPS") == "" {
			return errors.New("ask the operator to configure custom domain addresses")
		}
		app, _ := url.Parse(AppURL())
		tld := host[strings.LastIndex(host, ".")+1:]
		if s.Domain != nil || host == app.Hostname() || host == suffix() || strings.HasSuffix(host, "."+suffix()) ||
			len(host) > 253 || tld == host || strings.Trim(tld, "0123456789") == "" {
			return errors.New("choose another domain")
		}
		for _, label := range strings.Split(host, ".") {
			if label != "www" && !database.ValidHandle(label) {
				return errors.New("invalid DNS label")
			}
		}
		res := database.GetDB().Model(&s).Where("domain IS NULL").Updates(map[string]any{"domain": host, "challenge": uuid.NewString(), "domain_checked": time.Now().UTC(), "domain_error": ""})
		if res.Error != nil || res.RowsAffected != 1 {
			return errors.New("domain already in use or unavailable")
		}
		return nil
	case "verify", "activate":
		if s.Domain == nil {
			return errors.New("no pending domain")
		}
		if action == "activate" && !s.Approved {
			return errors.New("check DNS before activation")
		}
		if err := d.check(r.Context(), s, action == "activate" || s.Verified); err != nil {
			return err
		}
		if action == "verify" {
			return database.GetDB().Model(&s).Where("challenge=?", s.Challenge).Updates(map[string]any{"approved": true, "domain_checked": time.Now().UTC(), "domain_error": ""}).Error
		}
	case "disconnect":
	default:
		return errors.New("unknown domain action")
	}
	return change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
		if current.Challenge != s.Challenge || current.Approved != s.Approved {
			return "", false, database.ErrConflict
		}
		current.Verified = action == "activate"
		current.DomainChecked = time.Now().UTC()
		current.DomainError = ""
		if !current.Verified {
			current.Domain = nil
			current.Approved = false
			current.Challenge = ""
		}
		return "Change site address", true, nil
	})
}

func (d domainChecks) recheck(ctx context.Context, s database.Site) error {
	now := time.Now().UTC()
	if s.Approved {
		err := d.check(ctx, s, s.Verified)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			return database.GetDB().Model(&s).Where("challenge=?", s.Challenge).Updates(map[string]any{"domain_checked": now, "domain_error": ""}).Error
		}
		if now.Sub(s.DomainChecked) < 48*time.Hour {
			return database.GetDB().Model(&s).Where("challenge=?", s.Challenge).Update("domain_error", err.Error()).Error
		}
	} else if now.Sub(s.DomainChecked) < 7*24*time.Hour {
		return nil
	}
	return change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
		if current.Challenge != s.Challenge || !current.DomainChecked.Equal(s.DomainChecked) {
			return "", false, database.ErrConflict
		}
		rebuild := current.Verified
		current.Domain = nil
		current.Approved, current.Verified = false, false
		current.Challenge = ""
		current.DomainError = "Domain released after verification expired. Connect it again to retry."
		return "", rebuild, nil
	})
}

func domainWorker(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		var sites []database.Site
		if err := database.ActiveSites(database.GetDB()).Omit("source").Where("domain IS NOT NULL AND domain_checked<?", time.Now().Add(-12*time.Hour)).Find(&sites).Error; err != nil {
			log.Print(err)
		}
		for _, s := range sites {
			if ctx.Err() != nil {
				return
			}
			if err := defaultChecks().recheck(ctx, s); err != nil {
				log.Printf("site %d domain: %v", s.ID, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
