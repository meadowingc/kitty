package site

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"kitty/database"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/
var cloudflareNetworks = func() []netip.Prefix {
	var networks []netip.Prefix
	for _, block := range strings.Fields(`
		173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
		141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
		197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
		104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
		2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
		2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
	`) {
		networks = append(networks, netip.MustParsePrefix(block))
	}
	return networks
}()

// Direct records need only the local Caddy check. Never dial a user-selected
// origin, even if its owner can publish the TXT record.
func proxyAddresses(addresses []netip.Addr, configured string) ([]netip.Addr, error) {
	if configured == "" {
		return nil, errors.New("custom domain addresses are not configured")
	}
	allowed := strings.Split(configured, ",")
	var edges []netip.Addr
	for _, addr := range addresses {
		ip := addr.Unmap()
		if slices.Contains(allowed, ip.String()) {
			continue
		}
		if !slices.ContainsFunc(cloudflareNetworks, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			return nil, fmt.Errorf("unexpected address %s: point all A and AAAA records to Kitty, directly or through Cloudflare", ip)
		}
		edges = append(edges, ip)
	}
	if len(edges) != 0 && len(edges) != len(addresses) {
		return nil, errors.New("use either Cloudflare proxying or direct DNS for all addresses, not both")
	}
	return edges, nil
}

const routePrefix = "/.well-known/kitty/"

type routeKey struct{ domain, challenge, path string }

var pendingRoutes sync.Map

func serveRouteCheck(w http.ResponseWriter, r *http.Request, s database.Site) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		key := routeKey{*s.Domain, s.Challenge, r.URL.Path}
		if response, ok := pendingRoutes.LoadAndDelete(key); ok {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, response.(string))
			return
		}
	}
	http.NotFound(w, r)
}

func (d domainChecks) checkRoute(ctx context.Context, s database.Site, edges []netip.Addr) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Neither the URL nor the public TXT value reveals the expected response.
	key := routeKey{*s.Domain, s.Challenge, routePrefix + rand.Text()}
	want := rand.Text()
	pendingRoutes.Store(key, want)
	defer pendingRoutes.Delete(key)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+key.domain+key.path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cache-Control", "no-store")
	tr := &http.Transport{
		TLSClientConfig: d.tlsConfig, DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 32 << 10,
		// Pin the checked DNS answers while preserving the custom Host and TLS SNI.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			for _, ip := range edges {
				conn, err := d.dial(ctx, "tcp", netip.AddrPortFrom(ip, 443).String())
				if err == nil {
					return conn, nil
				}
			}
			return nil, errors.New("no reachable Cloudflare address")
		},
	}
	// RoundTrip performs exactly one request, without following redirects.
	res, err := tr.RoundTrip(req)
	if err != nil {
		return errors.New("could not reach your domain through Cloudflare over HTTPS. Check the origin address and SSL/TLS mode, then retry")
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(len(want)+1)))
	if err != nil || res.StatusCode != http.StatusOK || string(body) != want {
		return errors.New("the Cloudflare proxy did not return Kitty's verification response. Point the record to Kitty and allow /.well-known/kitty/ through without redirects, caching or challenges")
	}
	return nil
}
