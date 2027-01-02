package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io/fs"
	"kitty/database"
	"kitty/site"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fixture struct {
	t       *testing.T
	router  http.Handler
	host    string
	cookies map[string]*http.Cookie
	token   string
}

func newFixture(t *testing.T) *fixture {
	testDatabase(t)
	t.Setenv("CSRF_AUTH_KEY", "disposable-application-test-key-32")
	t.Setenv("KITTY_APP_URL", "https://app.example.org")
	t.Setenv("KITTY_SITE_SUFFIX", "k.example.org")
	t.Setenv("KITTY_SITE_PREFIX", "")
	t.Setenv("KITTY_INVITE", "")
	t.Setenv("KITTY_INVITE_ONLY", "")
	t.Setenv("KITTY_ADMIN_IDS", "")
	return &fixture{t: t, router: initRouter(), host: "app.example.org", cookies: map[string]*http.Cookie{}}
}

func TestReleaseAssets(t *testing.T) {
	previous := buildRevision
	t.Cleanup(func() { buildRevision = previous })
	buildRevision = strings.Repeat("a", 40)
	f := newFixture(t)
	base := "/assets/" + buildRevision + "/"
	f.signup("writer")
	editor := f.request(f.host, "/dashboard/entry/new", nil, 200).Body.String()
	for _, name := range []string{"css/workspace.css", "js/widgets.js", "icons.svg", "kitty.webmanifest"} {
		if !strings.Contains(editor, base+name) {
			t.Fatalf("missing release URL for %s", name)
		}
		asset := f.request(f.host, base+name, nil, 200)
		if !strings.Contains(asset.Header().Get("Cache-Control"), "immutable") || asset.Header().Get("Set-Cookie") != "" {
			t.Fatalf("unexpected release asset headers: %v", asset.Header())
		}
	}
	worker := f.request(f.host, "/dashboard-worker.js", nil, 200)
	if !strings.Contains(worker.Body.String(), buildRevision) || !strings.Contains(worker.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("worker must refresh and load the current revision")
	}
	buildRevision = strings.Repeat("b", 40)
	f.router = initRouter()
	f.request(f.host, base+"js/widgets.js", nil, 404)
	if strings.Contains(f.request(f.host, "/assets/js/widgets.js", nil, 200).Header().Get("Cache-Control"), "immutable") {
		t.Fatal("unversioned URLs must remain revalidatable")
	}
}

func TestHedgewitchSync(t *testing.T) {
	f := newFixture(t)
	f.signup("alice")
	var s database.Site
	if err := database.GetDB().First(&s).Error; err != nil {
		t.Fatal(err)
	}
	const path = "/dashboard/hedgewitch"
	desk, phone, run := uuid.NewString(), uuid.NewString(), uuid.NewString()
	save := func(device string, sequence int, actions string, status int) database.Hedgewitch {
		t.Helper()
		form := url.Values{"batch": {`{"sequence":` + strconv.Itoa(sequence) + `,"actions":[` + actions + `]}`}}
		response := f.requestForSite(f.host, path+"?device="+device, form, status, s.Repository)
		var result struct{ State database.Hedgewitch }
		if status == 200 {
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result.State
	}
	f.request(f.host, path, nil, 409)
	f.requestForSite(f.host, path, url.Values{}, 409, uuid.NewString())
	f.request(f.host, "/dashboard/entry/"+uuid.NewString(), url.Values{
		"action": {"save"}, "version": {"0"}, "type": {"post"}, "title": {"Evening pages"},
	}, 200)
	write := `{"kind":"write","run":"` + run + `","letters":7500}`
	save(desk, 1, `{"kind":"start","value":"Letter to the coven","run":"`+run+`"},`+write, 200)
	if got := save(desk, 1, write, 200); got.Letters != 7500 || got.Balance != 0 {
		t.Fatalf("retry counted twice: %+v", got)
	}
	if got := save(phone, 1, write, 200); got.Project != "" || got.Balance != 5 {
		t.Fatalf("second device failed to finish project: %+v", got)
	}
	buy := `{"kind":"ink","value":"Blackberry"}`
	save(desk, 2, write+`,`+buy, 200)
	if got := save(phone, 2, buy, 200); got.Balance != 0 || got.Colors != "Blackberry" || len(got.Owned) != 2 {
		t.Fatalf("stale completion or repeated purchase: %+v", got)
	}
	save(desk, 3, `{"kind":"art","value":"Moonrise"},{"kind":"write","letters":-5}`, 400)
	if got := save(desk, 3, `{"kind":"ink","value":"Midnight"}`, 200); got.Art == "Moonrise" || got.Colors != "Blackberry" {
		t.Fatalf("accepted a partial batch or overspent: %+v", got)
	}
	legacy := `{"kind":"import","legacy":{"colors":"Midnight","owned":["Sage","Midnight"],"balance":3,"art":"One Line"}}`
	tablet := uuid.NewString()
	save(tablet, 1, legacy, 200)
	if got := save(tablet, 1, legacy, 200); got.Balance != 3 || got.Colors != "Blackberry" || len(got.Owned) != 3 {
		t.Fatalf("lost an earlier purchase or duplicated an import: %+v", got)
	}
	save(tablet, 2, legacy, 400)
	var latest database.Change
	if err := database.GetDB().Where("site_id=?", s.ID).Last(&latest).Error; err != nil ||
		latest.Message != "Edit draft: Evening pages" || latest.Source.Hedgewitch == nil {
		t.Fatalf("coalesced checkpoint lost draft title or game: %q, %v", latest.Message, err)
	}
}

func TestInstanceAdministration(t *testing.T) {
	f := newFixture(t)
	f.signup("operator")
	t.Setenv("KITTY_ADMIN_IDS", "1")
	t.Setenv("KITTY_INVITE_ONLY", "true")
	const admin = "/dashboard/admin"
	if !strings.Contains(f.request(f.host, admin, nil, 200).Body.String(), "Create invitation") {
		t.Fatal("missing administration form")
	}
	create := func() string {
		res := f.request(f.host, admin, url.Values{"action": {"invite"}, "days": {"7"}, "uses": {"1"}}, 201)
		var invite struct{ Code, Link string }
		if json.Unmarshal(res.Body.Bytes(), &invite) != nil || invite.Code == "" || invite.Link != "https://app.example.org/signup#invite="+invite.Code {
			t.Fatal("missing share link")
		}
		return invite.Code
	}
	code := create()
	g := &fixture{t: t, router: f.router, host: f.host, cookies: map[string]*http.Cookie{}}
	g.request(g.host, "/signup", nil, 200)
	signup := url.Values{"username": {"operator"}, "password": {"test"}, "invite": {code}}
	g.request(g.host, "/signup", signup, 409)
	signup.Set("username", "friend")
	g.request(g.host, "/signup", signup, 303)
	g.request(g.host, admin, nil, 403)
	g.request(g.host, admin, url.Values{"action": {"invite"}}, 403)
	g.request(g.host, "/dashboard/settings", url.Values{"title": {"Friend"}}, 303)
	g.request("friend.k.example.org", "/", nil, 200)
	history := f.request(f.host, admin, nil, 200).Body.String()
	if strings.Contains(history, code) || !strings.Contains(history, "@friend ·") || strings.Contains(history, ">0 KiB") {
		t.Fatal("invitation history or disk usage missing")
	}
	signup.Set("username", "another")
	g.request(g.host, "/signup", signup, 403)
	signup.Set("invite", create())
	f.request(f.host, admin, url.Values{"action": {"revoke"}, "id": {"2"}}, 303)
	g.request(g.host, "/signup", signup, 403)
	f.request(f.host, admin, url.Values{"action": {"suspend"}, "id": {"1"}}, 403)
	f.request(f.host, admin, url.Values{"action": {"suspend"}, "id": {"2"}}, 303)
	g.request(g.host, "/dashboard", nil, 303)
	g.request("friend.k.example.org", "/", nil, 404)
	signup.Set("username", "friend")
	g.request(g.host, "/signin", signup, 401)
	f.request(f.host, admin, url.Values{"action": {"resume"}, "id": {"2"}}, 303)
	g.request("friend.k.example.org", "/", nil, 200)
	g.request(g.host, "/signin", signup, 303)
}

func TestPrefixedSiteAddresses(t *testing.T) {
	f := newFixture(t)
	t.Setenv("KITTY_SITE_SUFFIX", "example.org")
	t.Setenv("KITTY_SITE_PREFIX", "kty-")
	form := f.request(f.host, "/signup", nil, 200).Body.String()
	if !strings.Contains(form, ">kty-</span>") || !strings.Contains(form, `maxlength="59"`) {
		t.Fatal("signup doesn't show the configured site address and handle limit")
	}
	f.request(f.host, "/signup", url.Values{"username": {strings.Repeat("a", 60)}, "password": {"test"}}, 400)
	f.signup("alice")
	path := "/dashboard/entry/" + uuid.NewString()
	f.request(f.host, path, url.Values{"action": {"save"}, "version": {"0"}, "type": {"post"}, "title": {"First"}, "body": {"Hello"}}, 200)
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"1"}}, 200)
	page := f.request("kty-alice.example.org", "/first/", nil, 200).Body.String()
	if !strings.Contains(page, `rel="canonical" href="https://kty-alice.example.org/first/"`) {
		t.Fatal("missing prefixed canonical URL")
	}
	f.request("alice.example.org", "/first/", nil, 404)
	f.request("kty-alice.example.org", "/dashboard", nil, 404)
}

func TestPublicationBoundaries(t *testing.T) {
	f := newFixture(t)
	f.signup("alice")
	const host = "alice.k.example.org"
	for _, path := range []string{"/", "/dashboard/settings", "/dashboard/history", "/dashboard/entry/new"} {
		f.request(f.host, path, nil, 200)
	}
	f.request(f.host, "/u/alice", nil, 404)
	f.request(host, "/dashboard", nil, 404)
	path := "/dashboard/entry/" + uuid.NewString()
	save := url.Values{"action": {"save"}, "version": {"0"}, "type": {"post"}, "title": {"First"}, "language": {"it"}, "tags": {"go, code"}, "body": {"Private work"}}
	f.request(f.host, path, save, 200)
	f.request(f.host, path, save, 409)
	f.request(host, "/first/", nil, 404)
	f.request(f.host, path, url.Values{"version": {"1"}, "action": {"publish"}}, 200)
	save.Set("version", "2")
	save.Set("body", "Secret draft")
	f.request(f.host, path, save, 200)
	for _, route := range []string{"/", "/feed.xml", "/archive/", "/tags/go/", "/first/"} {
		html := f.request(host, route, nil, 200).Body.String()
		if strings.Contains(html, "Secret draft") || !strings.Contains(html, "First") {
			t.Fatal(route, html)
		}
	}
	if !strings.Contains(f.request(f.host, strings.Replace(path, "entry", "preview", 1), nil, 200).Body.String(), "Secret draft") {
		t.Fatal("missing private preview")
	}
	for _, kind := range []string{"source", "published"} {
		body := f.request(f.host, "/dashboard/download/"+kind, nil, 200).Body.Bytes()
		archive, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		var draft bool
		for _, file := range archive.File {
			content, err := fs.ReadFile(archive, file.Name)
			if err != nil {
				t.Fatal(err)
			}
			draft = draft || bytes.Contains(content, []byte("Secret draft"))
		}
		if draft != (kind == "source") {
			t.Fatalf("wrong draft visibility: %s", kind)
		}
	}
	other := *f
	f.signup("bob")
	f.request(f.host, path, nil, 404)
	f.request(f.host, "/dashboard/download/published", nil, 404)
	bpath := "/dashboard/entry/" + uuid.NewString()
	save.Set("version", "0")
	save.Set("body", "[reference](https://alice.k.example.org/first/) ` [example](https://alice.k.example.org/first/) `")
	f.request(f.host, bpath, save, 200)
	f.request(f.host, bpath, url.Values{"action": {"publish"}, "version": {"1"}}, 200)
	if !strings.Contains(f.request(host, "/first/", nil, 200).Body.String(), "https://bob.k.example.org/first/") {
		t.Fatal("missing backlink")
	}
	f.request(f.host, bpath, url.Values{"action": {"unpublish"}, "version": {"2"}}, 200)
	if strings.Contains(f.request(host, "/first/", nil, 200).Body.String(), "bob.k.example.org") {
		t.Fatal("stale backlink")
	}
	other.request(other.host, path, url.Values{"version": {"3"}, "action": {"trash"}}, 200)
	f.request(host, "/first/", nil, 404)
}

func TestBacklinksFollowEntry(t *testing.T) {
	alice := newFixture(t)
	alice.signup("alice")
	bob := &fixture{t: t, router: alice.router, host: alice.host}
	bob.signup("bob")
	// A restored copy can have the same entry ID on a different site.
	id := uuid.NewString()
	entry := "/dashboard/entry/" + id
	permalink := "/_/" + id + "/"
	publish := func(f *fixture, version int, path, body string) {
		t.Helper()
		f.request(f.host, entry, url.Values{
			"action": {"save"}, "version": {strconv.Itoa(version)}, "type": {"post"},
			"title": {path}, "path": {path}, "body": {body},
		}, 200)
		f.request(f.host, entry, url.Values{"action": {"publish"}, "version": {strconv.Itoa(version + 1)}}, 200)
	}
	const short = "alice.k.example.org"
	const custom = "alice.example.net"
	const original = "[old](https://alice.k.example.org/first/#intro)"
	const backlink = `href="https://bob.k.example.org/reading/"`
	publish(alice, 0, "first", "Hello")
	publish(bob, 0, "reading", original)
	publish(alice, 2, "second", "Hello")
	if !strings.Contains(alice.request(short, "/second/", nil, 200).Body.String(), backlink) {
		t.Fatal("backlink lost after rename")
	}
	if err := database.GetDB().Model(&database.Site{}).Where("handle=?", "alice").Updates(map[string]any{
		"domain": custom, "verified": true, "approved": true, "domain_checked": time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	publish(alice, 4, "third", "[my old address](/first/)")
	if got := alice.request(short, permalink+"?via=notes", nil, 307).Header().Get("Location"); got != "https://"+custom+"/third/?via=notes" {
		t.Fatalf("permalink after rename and domain change: %q", got)
	}
	if !strings.Contains(alice.request(alice.host, entry, nil, 200).Body.String(), `value="https://`+short+permalink+`"`) {
		t.Fatal("writer permalink should use the stable short address")
	}
	check := func(want int) {
		t.Helper()
		page := alice.request(custom, "/third/", nil, 200).Body.String()
		if strings.Count(page, backlink) != want || strings.Contains(page, `href="https://alice.example.net/third/">third</a>`) {
			t.Fatalf("expected %d backlink(s) from Bob and no self-reference: %s", want, page)
		}
	}
	check(1)
	publish(bob, 2, "reading", original+" [new](https://alice.example.net/third/) [middle](https://alice.example.net/second)")
	check(1)
	publish(bob, 4, "reading", "[permanent](https://"+short+permalink+")")
	check(1)
	bob.request(bob.host, entry, url.Values{"action": {"unpublish"}, "version": {"6"}}, 200)
	check(0)
}

func TestBacklinkScope(t *testing.T) {
	alice := newFixture(t)
	alice.signup("alice")
	bob := &fixture{t: t, router: alice.router, host: alice.host}
	bob.signup("bob")
	publish := func(f *fixture, title, body string) {
		t.Helper()
		path := "/dashboard/entry/" + uuid.NewString()
		f.request(f.host, path, url.Values{
			"action": {"save"}, "version": {"0"}, "type": {"post"}, "title": {title}, "body": {body},
		}, 200)
		f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"1"}}, 200)
	}
	const settings = "/dashboard/settings"
	publish(alice, "Garden", "Hello")
	publish(alice, "Plants", "[[Garden]]")
	// Bob's preference must not suppress outgoing references to Alice.
	bob.request(bob.host, settings, url.Values{"section": {"site"}, "title": {"Bob"}, "backlinks": {"off"}}, 303)
	publish(bob, "Reading", "[Garden](https://alice.k.example.org/garden/)")
	for _, tc := range []struct {
		scope         string
		local, remote bool
	}{
		{"local", true, false},
		{"off", false, false},
		{"all", true, true},
	} {
		alice.request(alice.host, settings, url.Values{"section": {"site"}, "title": {"Alice"}, "backlinks": {tc.scope}}, 303)
		if !strings.Contains(alice.request(alice.host, settings, nil, 200).Body.String(), `value="`+tc.scope+`" selected`) {
			t.Fatalf("settings did not retain %q", tc.scope)
		}
		data := alice.request(alice.host, "/dashboard/download/published", nil, 200).Body.Bytes()
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"html/garden/index.html", "gemini/garden/index.gmi"} {
			page, err := fs.ReadFile(archive, name)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(page, []byte("https://alice.k.example.org/plants/")) != tc.local ||
				bytes.Contains(page, []byte("https://bob.k.example.org/reading/")) != tc.remote {
				t.Fatalf("wrong backlinks in %s with scope %q", name, tc.scope)
			}
		}
	}
}

func TestPermalinkVisibility(t *testing.T) {
	f := newFixture(t)
	f.signup("alice")
	const host = "alice.k.example.org"
	id := uuid.NewString()
	entry, permalink := "/dashboard/entry/"+id, "/_/"+id+"/"
	f.request(f.host, entry, url.Values{"action": {"save"}, "version": {"0"}, "type": {"page"}, "title": {"Notes"}}, 200)
	f.request(host, permalink, nil, 404)
	if strings.Contains(f.request(f.host, entry, nil, 200).Body.String(), `id="copyPermalink"`) {
		t.Fatal("draft offered a permalink")
	}
	action := func(name, version string) {
		t.Helper()
		f.request(f.host, entry, url.Values{"action": {name}, "version": {version}}, 200)
	}
	action("publish", "1")
	f.request(host, permalink, nil, 307)
	f.request(f.host, entry, url.Values{"action": {"save"}, "version": {"2"}, "type": {"page"}, "title": {"Notes"}, "path": {"new/notes"}}, 200)
	if got := f.request(host, permalink, nil, 307).Header().Get("Location"); got != "/notes/" {
		t.Fatalf("draft path affected live permalink: %q", got)
	}
	action("unpublish", "3")
	f.request(host, permalink, nil, 404)
	action("publish", "4")
	if got := f.request(host, permalink, nil, 307).Header().Get("Location"); got != "/new/notes/" {
		t.Fatalf("republished permalink: %q", got)
	}
	action("trash", "5")
	f.request(host, permalink, nil, 404)
}

func (f *fixture) request(host, path string, form url.Values, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.requestForSite(host, path, form, status, "")
}

func (f *fixture) requestForSite(host, path string, form url.Values, status int, repository string) *httptest.ResponseRecorder {
	f.t.Helper()
	method, body := "GET", ""
	if form != nil {
		method, body = "POST", form.Encode()
	}
	r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	if repository != "" {
		r.Header.Set("X-Kitty-Site", repository)
	}
	if host == f.host {
		for _, c := range f.cookies {
			r.AddCookie(c)
		}
		r.Header.Set("X-CSRF-Token", f.token)
		r.Header.Set("Referer", "https://"+host+"/")
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	if w.Code != status {
		f.t.Fatalf("%s %s%s: %d, want %d: %.240s", method, host, path, w.Code, status, w.Body.String())
	}
	if host == f.host {
		for _, c := range w.Result().Cookies() {
			f.cookies[c.Name] = c
		}
		if m := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindStringSubmatch(w.Body.String()); m != nil {
			f.token = html.UnescapeString(m[1])
		}
	}
	return w
}

func (f *fixture) signup(name string) {
	f.t.Helper()
	f.cookies = map[string]*http.Cookie{}
	f.request(f.host, "/signup", nil, 200)
	f.request(f.host, "/signup", url.Values{"username": {name}, "password": {"disposable-password"}}, 303)
	f.request(f.host, "/dashboard", nil, 200)
}

func TestAccountBoundary(t *testing.T) {
	f := newFixture(t)
	f.request(f.host, "/signup", nil, 200)
	f.token = ""
	f.request(f.host, "/signup", url.Values{}, 403)
	f.signup("alice")
	phone := &fixture{t: t, router: f.router, host: f.host, cookies: map[string]*http.Cookie{}}
	phone.request(phone.host, "/signin", nil, 200)
	phone.request(phone.host, "/signin", url.Values{"username": {"alice"}, "password": {"disposable-password"}}, 303)
	phone.request(phone.host, "/dashboard", nil, 200)
	f.request(f.host, "/dashboard/passkeys/password-login?disable=true", url.Values{}, 400)
	f.request(f.host, "/dashboard/passkeys/register/begin", url.Values{}, 200)
	cookies := f.cookies
	f.cookies = make(map[string]*http.Cookie)
	for k, v := range cookies {
		f.cookies[k] = v
	}
	f.request(f.host, "/logout", url.Values{}, 303)
	phone.request(phone.host, "/dashboard", nil, 200)
	f.cookies = cookies
	f.request(f.host, "/dashboard", nil, 303)
	f.request(f.host, "/signin", url.Values{"username": {"alice"}, "password": {"disposable-password"}}, 303)
	f.request(f.host, "/dashboard", nil, 200)
	token := phone.cookies[string(site.AuthenticatedUserTokenCookieName)].Value
	if err := database.GetDB().Model(&database.Login{}).Where("digest = ?", database.TokenDigest(token)).Update("expires_at", time.Now().UTC().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	phone.request(phone.host, "/dashboard/library", nil, 303)
	f.request(f.host, "/dashboard/library", nil, 200)
	f.signup("bob")
}

func TestRemoveUnusedMedia(t *testing.T) {
	f := newFixture(t)
	f.signup("alice")
	var s database.Site
	db := database.GetDB()
	if err := db.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	image := func() string {
		name := uuid.NewString() + ".webp"
		s.Source.Media = append(s.Source.Media, name)
		if err := db.Create(&database.Media{SiteID: s.ID, Name: name, Data: []byte("image")}).Error; err != nil {
			t.Fatal(err)
		}
		return name
	}
	live, draft, scheduled, trash, starter, unused := image(), image(), image(), image(), image(), image()
	s.Source.Entries["one"] = &database.Entry{
		Live:      &database.Revision{Body: "![photo](/media/" + live + ")"},
		Draft:     &database.Revision{Image: "/media/" + draft},
		Scheduled: &database.Revision{Fields: map[string]string{"cover": "/media/" + scheduled}},
	}
	s.Source.Entries["two"] = &database.Entry{Trashed: true, Draft: &database.Revision{Body: "/media/" + trash}}
	s.Source.Types["book"] = database.EntryType{Starter: "/media/" + starter}
	if err := db.Save(&s).Error; err != nil {
		t.Fatal(err)
	}
	const remove = "/dashboard/media/remove"
	for _, used := range []string{live, draft, scheduled, trash, starter, uuid.NewString() + ".webp"} {
		f.request(f.host, remove, url.Values{"name": {unused, used}}, 409)
	}
	f.request(f.host, "/dashboard/media/"+unused, nil, 200)
	f.request(f.host, remove, url.Values{"name": {unused}}, 204)
	f.request(f.host, "/dashboard/media/"+unused, nil, 404)
	if got := f.request(f.host, "/dashboard/media", nil, 200).Body.String(); strings.Contains(got, unused) || !strings.Contains(got, live) {
		t.Fatalf("unexpected image list: %s", got)
	}
}

func TestWritingLibrary(t *testing.T) {
	f := newFixture(t)
	const path = "/dashboard/library"
	f.request(f.host, path, nil, 303)
	f.signup("alice")
	id := uuid.NewString()
	save := url.Values{"action": {"save"}, "version": {"0"}, "type": {"post"}, "title": {"Private"}, "body": {"old version"}}
	f.request(f.host, "/dashboard/entry/"+id, save, 200)
	trash := "/dashboard/entry/" + uuid.NewString()
	f.request(f.host, trash, save, 200)
	f.request(f.host, trash, url.Values{"action": {"trash"}, "version": {"1"}}, 200)
	save.Set("version", "1")
	save.Set("body", "latest")
	f.request(f.host, "/dashboard/entry/"+id, save, 200)
	index := f.request(f.host, path, nil, 200)
	if !strings.Contains(index.Body.String(), id) || !strings.Contains(index.Body.String(), `"bytes":`) ||
		strings.Contains(index.Body.String(), "latest") || strings.Contains(index.Body.String(), strings.TrimPrefix(trash, "/dashboard/entry/")) {
		t.Fatal("expected a compact index without bodies or trash")
	}
	res := f.request(f.host, path+"?id="+id+"&id="+strings.TrimPrefix(trash, "/dashboard/entry/"), nil, 200)
	var snapshot struct {
		Site, CSRF string
		Entries    map[string]struct {
			Version int
			Data    map[string]string
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	entry := snapshot.Entries[id]
	if snapshot.Site == "" || snapshot.CSRF == "" || len(snapshot.Entries) != 1 || entry.Version != 2 || entry.Data["body"] != "latest" ||
		strings.Contains(res.Body.String(), "old version") || !strings.Contains(res.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("expected only the current private working copy, not trash or history")
	}
	f.signup("bob")
	save.Set("version", "0")
	f.requestForSite(f.host, "/dashboard/entry/"+id, save, 409, snapshot.Site)
	f.requestForSite(f.host, path+"?id="+id, nil, 409, snapshot.Site)
	if strings.Contains(f.request(f.host, path, nil, 200).Body.String(), id) {
		t.Fatal("another account's writing in library")
	}
}

func TestIndependentSettingsSections(t *testing.T) {
	f := newFixture(t)
	f.signup("river")
	id := uuid.NewString()
	path := "/dashboard/entry/" + id
	f.request(f.host, path, url.Values{"version": {"0"}, "action": {"save"}, "type": {"page"}, "title": {"About"}}, 200)
	f.request(f.host, path, url.Values{"version": {"1"}, "action": {"publish"}}, 200)
	const settings = "/dashboard/settings"
	f.request(f.host, settings, url.Values{"section": {"site"}, "title": {"Journal"}, "nav": {id}}, 303)
	f.request(f.host, settings, url.Values{"section": {"themes"}, "theme": {"garden"}, "css": {"h1{color:salmon}"}}, 303)
	home := f.request("river.k.example.org", "/", nil, 200).Body.String()
	if !strings.Contains(home, "Journal") || !strings.Contains(home, `href="/about/"`) {
		t.Fatal("publishing a theme lost site settings")
	}
	f.request(f.host, settings, url.Values{"section": {"site"}, "title": {"Notebook"}}, 303)
	home = f.request("river.k.example.org", "/", nil, 200).Body.String()
	if strings.Contains(home, `href="/about/"`) || !strings.Contains(home, "#eff5e8") || !strings.Contains(home, "salmon") {
		t.Fatal("site settings should clear unchecked navigation links but retain the theme and custom CSS")
	}
}

func TestTemplatePublicationBoundary(t *testing.T) {
	f := newFixture(t)
	f.signup("river")
	path := "/dashboard/entry/" + uuid.NewString()
	f.request(f.host, "/dashboard/snippets", url.Values{"lua": {"on"}, "name": {"welcome"}, "code": {`return "Good morning"`}, "javascript": {"on"}, "script": {"document.title = 'Reader'"}}, 303)
	f.request(f.host, path, url.Values{"version": {"0"}, "action": {"save"}, "type": {"post"}, "title": {"Morning"}, "body": {"<%= snippets.welcome() %>"}}, 200)
	preview := f.request(f.host, strings.Replace(path, "entry", "preview", 1), nil, 200).Body.String()
	if !strings.Contains(preview, "Good morning") || strings.Contains(preview, "site.js") {
		t.Fatal("private preview must render Lua without author JavaScript")
	}
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"1"}}, 200)
	f.request(f.host, path, url.Values{"version": {"2"}, "action": {"save"}, "type": {"post"}, "title": {"Morning"}, "body": {"<%= snippets.missing() %>"}}, 200)
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"3"}}, 400)
	if !strings.Contains(f.request("river.k.example.org", "/morning/", nil, 200).Body.String(), "Good morning") || !strings.Contains(f.request(f.host, path, nil, 200).Body.String(), "snippets.missing()") {
		t.Fatal("failed build lost the live generation or draft")
	}
}

func TestHistoryAndOfflineBackup(t *testing.T) {
	f := newFixture(t)
	t.Setenv("KITTY_HISTORY_DIR", t.TempDir())
	t.Setenv("KITTY_GIT_HOSTS", "git.example.org")
	f.signup("writer")
	id := uuid.NewString()
	path := "/dashboard/entry/" + id
	f.request(f.host, path, url.Values{"action": {"save"}, "version": {"0"}, "title": {"Journal"}, "body": {"First text"}, "type": {"post"}}, 200)
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"1"}}, 200)
	remote := url.Values{"remote": {"git@git.example.org:author/backup.git"}}
	f.request(f.host, "/dashboard/backup", remote, 400)
	remote.Set("ack", "on")
	f.request(f.host, "/dashboard/backup", remote, 400)
	// A previously connected remote may be offline when the worker starts.
	if err := database.GetDB().Model(&database.Site{}).Where("handle=?", "writer").Update("remote", remote.Get("remote")).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); site.Workers(ctx) }()
	defer func() { cancel(); <-done }()
	var s database.Site
	deadline := time.Now().Add(12 * time.Second)
	for {
		var count int64
		if err := database.GetDB().Model(&database.Change{}).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("offline push blocked local checkpoints")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := database.GetDB().First(&s).Error; err != nil || s.LastCommit == "" || s.LastPush != "" || s.BackupError == "" {
		t.Fatal("incorrect backup status", err)
	}
	f.request(f.host, "/dashboard/backup", url.Values{"remote": {""}}, 303)
	entryHistory := "/dashboard/history?entry=" + id
	if got := f.request(f.host, entryHistory, nil, 200).Body.String(); !strings.Contains(got, "Published: Journal") || strings.Contains(got, "Create site") {
		t.Fatal("entry history should only list revisions of this entry", got)
	}
	if got := f.request(f.host, entryHistory+"&file=entries%2Fjournal.md&commit="+s.LastCommit, nil, 200).Body.String(); !strings.Contains(got, "First text") {
		t.Fatal("entry snapshot did not display the historical body")
	}
	result := f.request(f.host, "/dashboard/history?commit="+s.LastCommit, nil, 200)
	if !strings.Contains(result.Body.String(), "entries/journal.md") || !strings.Contains(result.Body.String(), "Published: Journal") {
		t.Fatal("missing historical revision")
	}
	f.request(f.host, path, url.Values{"action": {"save"}, "version": {"2"}, "title": {"Journal"}, "path": {"journal"}, "body": {"Later text"}, "type": {"post"}}, 200)
	if !strings.Contains(f.request(f.host, "/dashboard/history", nil, 200).Body.String(), "waiting for a snapshot") {
		t.Fatal("history does not distinguish saved drafts from completed snapshots")
	}
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"3"}}, 200)
	f.request(f.host, "/dashboard/history", url.Values{"hash": {s.LastCommit}, "file": {"entries/journal.md"}}, 303)
	if !strings.Contains(f.request(f.host, path, nil, 200).Body.String(), "First text") || !strings.Contains(f.request("writer.k.example.org", "/journal/", nil, 200).Body.String(), "Later text") {
		t.Fatal("history restore changed live content")
	}
}

func TestScheduleAndVisibility(t *testing.T) {
	f := newFixture(t)
	f.signup("writer")
	const host = "writer.k.example.org"
	id := uuid.NewString()
	path := "/dashboard/entry/" + id
	save := url.Values{"action": {"save"}, "version": {"0"}, "title": {"Quiet"}, "type": {"post"}, "path": {"notes/quiet"}, "body": {"Private note"}, "tags": {"hidden"}, "discover": {"on"}, "unlisted": {"on"}}
	f.request(f.host, path, save, 200)
	f.request(f.host, path, url.Values{"action": {"schedule"}, "version": {"1"}, "at": {time.Now().Add(time.Hour).Format(time.RFC3339)}}, 200)
	var scheduled database.Site
	if err := database.GetDB().First(&scheduled).Error; err != nil || scheduled.NextPublish == nil || !scheduled.NextPublish.Equal(scheduled.Source.Entries[id].Scheduled.Published) {
		t.Fatal("schedule missing from work queue", err)
	}
	f.request(host, "/notes/quiet/", nil, 404)
	f.request(f.host, path, url.Values{"action": {"cancel"}, "version": {"2"}}, 200)
	var s database.Site
	if err := database.GetDB().First(&s).Error; err != nil || s.NextPublish != nil || s.Source.Entries[id].Scheduled != nil {
		t.Fatal("schedule not cancelled", err)
	}
	f.request(f.host, path, url.Values{"action": {"publish"}, "version": {"3"}}, 200)
	f.request(host, "/notes/quiet/", nil, 200)
	f.request(host, "/tags/hidden/", nil, 404)
	for _, p := range []string{"/", "/archive/", "/sitemap.xml", "/feed.xml"} {
		if strings.Contains(strings.ToLower(f.request(host, p, nil, 200).Body.String()), "quiet") {
			t.Fatal(p)
		}
	}
	if strings.Contains(f.request(f.host, "/", nil, 200).Body.String(), "Quiet") {
		t.Fatal("unlisted discovery")
	}
	f.request(f.host, path, url.Values{"action": {"trash"}, "version": {"4"}}, 200)
	f.request(f.host, path, url.Values{"action": {"restore"}, "version": {"5"}}, 303)
	f.request(host, "/notes/quiet/", nil, 404)
	f.request(f.host, path, nil, 200)
}
