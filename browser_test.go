//go:build !release

package main

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// Use the actual router, host dispatch and CSRF middleware, not a parallel
// test-only implementation. The browser resolves *.localhost on loopback.
func writingBrowser(t *testing.T) (*rod.Page, string, string) {
	t.Helper()
	return browserWithNetwork(t, nil)
}

func browserWithNetwork(t *testing.T, disconnected *atomic.Bool) (*rod.Page, string, string) {
	t.Helper()
	if testing.Short() {
		t.Skip("headless browser")
	}
	testDatabase(t)
	t.Setenv("CSRF_AUTH_KEY", "browser-test-key-for-ephemeral-users")
	t.Setenv("KITTY_INVITE", "")
	t.Setenv("KITTY_INVITE_ONLY", "")
	t.Setenv("KITTY_SITE_PREFIX", "")
	t.Setenv("KITTY_SITE_SUFFIX", "localhost")
	t.Setenv("KITTY_UPLOADS", "1")
	srv := httptest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	port := strings.Split(srv.Listener.Addr().String(), ":")[1]
	app := "http://localhost:" + port
	t.Setenv("KITTY_APP_URL", app)
	router := initRouter()
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// DevTools' offline emulation only affects the page, not its service worker.
		if disconnected != nil && disconnected.Load() {
			panic(http.ErrAbortHandler)
		}
		router.ServeHTTP(w, r)
	})
	srv.Start()
	// Keep Rod on the active document during rapid dashboard/editor navigation.
	// This does not disable the service worker or its offline caches.
	l := launcher.New().Headless(true).Set("disable-back-forward-cache")
	browser := rod.New().ControlURL(l.MustLaunch()).MustConnect()
	t.Cleanup(browser.MustClose)
	p := browser.MustPage().Timeout(25 * time.Second)
	p.MustNavigate(app + "/signup")
	p.MustElement("#username").MustInput("alice")
	p.MustElement("#password").MustInput("hello-browser")
	p.MustElement("button[type=submit]").MustClick()
	p.MustElement(".new-entry")
	p.MustWaitLoad()
	return p, app, "http://alice.localhost:" + port
}

func offlineBrowser(t *testing.T) (*rod.Page, string, func(bool)) {
	t.Helper()
	var disconnected atomic.Bool
	p, app, _ := browserWithNetwork(t, &disconnected)
	p.MustNavigate(app + "/dashboard/settings#workspace")
	p.MustElement("#offlineToggle").MustClick()
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent !== '' && !document.querySelector('#offlineToggle').disabled`)
	if !strings.Contains(p.MustElement("#offlineStatus").MustText(), "Available offline") {
		t.Fatal(p.MustElement("#offlineStatus").MustText())
	}
	p.MustWait(`() => !!navigator.serviceWorker.controller`)
	return p, app, func(offline bool) {
		t.Helper()
		disconnected.Store(offline)
		if err := (proto.NetworkEmulateNetworkConditions{Offline: offline, DownloadThroughput: -1, UploadThroughput: -1}).Call(p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvitationLinkInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	t.Setenv("KITTY_ADMIN_IDS", "1")
	t.Setenv("KITTY_INVITE_ONLY", "true")
	p.MustNavigate(app + "/dashboard/admin")
	p.MustElement("#newInvite button").MustClick()
	link := p.MustElement("#inviteLink").MustWaitVisible().MustProperty("value").Str()
	code := p.MustElement("#inviteCode").MustProperty("value").Str()
	guest := p.Browser().MustIncognito().MustPage().Timeout(15 * time.Second)
	guest.MustNavigate(link).MustWaitLoad()
	check := func() {
		t.Helper()
		if code == "" || guest.MustElement(`input[name=invite]`).MustProperty("value").Str() != code {
			t.Fatal("signup did not prefill the invitation code")
		}
		if guest.MustInfo().URL != app+"/signup" {
			t.Fatal("signup left the invitation in the address bar")
		}
	}
	check()
	// A link to an already open signup page navigates only the fragment.
	guest.MustElement("#username").MustInput("friend")
	guest.MustEval(`link => new Promise(resolve => {
		document.querySelector('input[name=invite]').value = 'old';
		window.addEventListener('hashchange', () => resolve(true), {once: true});
		const a = document.createElement('a');
		a.href = link;
		a.click();
	})`, link)
	check()
	guest.MustElement("#password").MustInput("hello-browser")
	guest.MustElement("button[type=submit]").MustClick()
	guest.MustElement(".new-entry")
}

func TestOfflineAssetUpgradeInBrowser(t *testing.T) {
	previous := buildRevision
	t.Cleanup(func() { buildRevision = previous })
	buildRevision = strings.Repeat("b", 40)
	p, app, _ := writingBrowser(t)
	p.MustEval(`async () => {
		const old = 'a'.repeat(40);
		const device = await caches.open('kitty-device');
		const path = '/dashboard/offline/editor';
		const html = await (await fetch(path)).text();
		const before = html.replaceAll('b'.repeat(40), old);
		await device.put(path, new Response(before));
		const cache = await caches.open('kitty-assets-' + old);
		await cache.put('/assets/' + old + '/js/editor.js', new Response('old editor'));
		await caches.open('kitty-assets-unused');
		await navigator.serviceWorker.register('/dashboard-worker.js', {scope:'/dashboard'});
	}`)
	p.MustWait(`() => !!navigator.serviceWorker.controller`)
	if !p.MustEval(`async () => {
		const old = await fetch('/assets/' + 'a'.repeat(40) + '/js/editor.js');
		const current = await fetch('/assets/' + 'b'.repeat(40) + '/js/editor.js');
		return (await old.text()) === 'old editor' && (await current.text()).includes('editorReady') &&
			!(await caches.has('kitty-assets-unused'));
	}`).Bool() {
		t.Fatal("worker discarded an active shell's assets or served the wrong release")
	}
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	p.MustWait(`() => document.querySelector('#widgetDock aside')?.shadowRoot?.querySelector('#scene')?.offsetWidth > 0`)
}

func TestOfflineWelcomeInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(390, 844, 1, true)
	if p.MustElement("#offlineWelcome").MustProperty("open").Bool() {
		t.Fatal("unexpected install prompt in a browser tab")
	}
	p.MustEvalOnNewDocument(`Object.defineProperty(navigator, 'standalone', {value: true})`)
	p.MustNavigate(app + "/dashboard").MustWaitLoad()
	p.MustElement("#offlineWelcome").MustWaitVisible()
	if p.MustEval(`() => document.documentElement.scrollWidth > innerWidth || !!localStorage.getItem('kitty-offline')`).Bool() {
		t.Fatal("prompt overflows or downloaded writing before permission")
	}
	p.MustElement("#welcomeLater").MustClick()
	p.MustReload().MustWaitLoad()
	if p.MustElement("#offlineWelcome").MustProperty("open").Bool() {
		t.Fatal("repeated a dismissed prompt")
	}
	p.MustElement("#deviceLink").MustClick()
	p.MustElement("#offlineToggle").MustWaitVisible()
	p.MustWait(`() => {
		const rect = document.querySelector('#offlineToggle').getBoundingClientRect();
		return rect.top > document.querySelector('#sectionPicker').getBoundingClientRect().bottom && rect.bottom <= innerHeight;
	}`)
}

func TestOfflineNavigationInBrowser(t *testing.T) {
	p, app, disconnect := offlineBrowser(t)
	p.MustSetViewport(390, 844, 1, true)
	p.MustNavigate(app + "/dashboard").MustWaitLoad()
	disconnect(true)
	p.MustElement(`nav a[href="/dashboard/history"]`).MustClick()
	p.MustElementR("#libraryNotice", "History needs a connection").MustWaitVisible()
	if p.MustInfo().URL != app+"/dashboard" || p.MustElement("#reopenDashboard").MustVisible() {
		t.Fatal("offline fallback should identify itself as Writing and wait for reconnection")
	}
	disconnect(false)
	p.MustElementR("#reopenDashboard", "Open History").MustClick()
	p.MustElement(`nav a[aria-current=page][href="/dashboard/history"]`).MustWaitVisible()
	disconnect(true)
	p.MustNavigate(app + "/dashboard")
	p.MustElement("#localEntries")
	disconnect(false)
	p.MustElementR("#reopenDashboard", "Reopen online").MustClick()
	p.MustElement(".new-entry").MustWaitVisible()
}

func TestOfflineDownloadResumeInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustNavigate(app + "/dashboard/settings#offline-writing").MustWaitLoad()
	p.MustEval(`async () => {
		for (const title of ['First', 'Second']) {
			const response = await fetch('/dashboard/entry/' + crypto.randomUUID(), {
				method:'POST', headers:{'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content},
				body:new URLSearchParams({action:'save', version:0, title, type:'post', body:'a'.repeat(550000)})
			});
			if (!response.ok) throw new Error(await response.text());
		}
		const send = window.fetch;
		let batches = 0;
		window.fetch = (url, options) => {
			if (url.startsWith('/dashboard/library?id=') && ++batches > 1) throw new TypeError('Disconnected');
			return send(url, options);
		};
	}`)
	p.MustElement("#offlineToggle").MustClick()
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent.includes('Download paused')`)
	if got := p.MustEval(`async () => (await library.store.summary()).length`).Int(); got != 1 {
		t.Fatal("expected one completed batch, got", got)
	}
	p.MustReload().MustWaitLoad()
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent.includes('Available offline · 2 entries')`)
	wait, handle := p.MustHandleDialog()
	p.MustElement("#offlineToggle").MustClick()
	wait()
	handle(true, "")
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent.includes('Offline copy removed')`)
	if p.MustEval(`async () => !!localStorage.getItem('kitty-offline') || await caches.has('kitty-device') || (await library.store.summary()).length > 0`).Bool() {
		t.Fatal("downloaded writing retained after removal")
	}
}

func TestOfflineStoragePressureInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustEval(`async () => {
		for (const title of ['Old', 'Middle', 'Newest']) {
			const response = await fetch('/dashboard/entry/' + crypto.randomUUID(), {
				method: 'POST', headers: {'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content},
				body: new URLSearchParams({action:'save', version:0, title, type:'post', body:'a'.repeat(32000)})
			});
			if (!response.ok) throw new Error(await response.text());
		}
	}`)
	p.MustEvalOnNewDocument(`Object.defineProperty(navigator, 'standalone', {value:true});
		if (location.pathname === '/dashboard') navigator.storage.estimate = async () => ({quota:1000000, usage:850000});`)
	p.MustNavigate(app + "/dashboard").MustWaitLoad()
	p.MustElement("#welcomeEnable").MustClick()
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent.includes('Recent entries offline')`)
	p.MustElement("#storageWarning").MustWaitVisible()
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#paper textarea")
	if got := p.MustEval(`async () => (await library.store.all()).map(row => row.data.title).join(',')`).Str(); got != "Newest" {
		t.Fatal("expected only the latest entry, got", got)
	}
	p.MustEval(`() => {
		const send = window.fetch;
		window.fetch = (url, options) => options?.method === 'POST' ? Promise.reject(new TypeError()) : send(url, options);
	}`)
	p.MustElement("#title").MustInput("Unsynced")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	if !p.MustEval(`async () => {
		const id = crypto.randomUUID();
		await library.store.addImage({id, file:new Blob(['pending'])});
		navigator.storage.estimate = async () => ({quota:1000000, usage:990000});
		await library.sync.pull();
		const rows = await library.store.all();
		return rows.length === 1 && rows[0].dirty && rows[0].data.title === 'Unsynced' && !!await library.store.image(id);
	}`).Bool() {
		t.Fatal("storage pressure evicted pending work")
	}
	// Even a generous estimate can be followed by an actual transaction
	// rejection. Abort the write containing the oldest entry, not the read.
	if got := p.MustEval(`async () => {
		const put = IDBObjectStore.prototype.put;
		IDBObjectStore.prototype.put = function(row) {
			if (this.name === 'entries' && row.data.title === 'Old') {
				Object.defineProperty(this.transaction, 'error', {value:new DOMException('Full', 'QuotaExceededError')});
				this.transaction.abort();
				return;
			}
			return put.apply(this, arguments);
		};
		try {
			delete navigator.storage.estimate;
			await library.sync.pull();
			return (await library.store.all()).map(row => row.data.title).sort().join(',');
		} finally { IDBObjectStore.prototype.put = put; }
	}`).Str(); got != "Middle,Newest,Unsynced" {
		t.Fatal("a failed batch lost earlier saves or skipped the newest entries:", got)
	}
	p.MustNavigate(app + "/dashboard/settings#workspace")
	p.MustElement("#offlineUsage").MustWaitVisible()
	p.MustWait(`() => document.querySelector('#offlineStatus').textContent.includes('Available offline')`)
	if !p.MustEval(`async () => (await library.store.all()).length === 4`).Bool() {
		t.Fatal("did not restore the full library after space became available")
	}
	if !p.MustEval(`async () => {
		const store = library.store;
		navigator.storage.estimate = async () => ({quota:100000, usage:81000});
		const photo = new Blob([new Uint8Array(1024)]);
		await store.cachePhoto('a', photo);
		await store.cachePhoto('b', photo);
		await new Promise(requestAnimationFrame);
		await store.photo('a');
		await store.cachePhoto('c', photo);
		return !!await store.photo('a') && !await store.photo('b') && !!await store.photo('c');
	}`).Bool() {
		t.Fatal("expected the least recently viewed photo to be evicted first")
	}
}

func TestOfflineWritingInBrowser(t *testing.T) {
	p, app, disconnect := offlineBrowser(t)
	p.MustSetViewport(390, 844, 1, true)
	disconnect(true)
	p.MustNavigate(app + "/dashboard")
	p.MustElement("#newOffline").MustClick()
	p.MustElement("#title").MustInput("Train notes")
	p.MustElement("#paper textarea").MustInput("A rainy morning")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	if _, err := exec.LookPath("magick"); err == nil {
		p.MustElement("#imageButton").MustClick()
		p.MustElement("#upload").MustSetFiles("assets/kitty-192.png")
		p.MustElement("#alt").MustInput("Kitty")
		p.MustElement("#insertFile").MustClick()
		p.MustWait(`() => document.querySelector('#body').value.includes('![Kitty](/media/') && document.querySelector('#status').textContent === 'Saved locally'`)
	}
	text := p.MustElement("#paper textarea").MustProperty("value").Str()
	p.MustReload()
	p.MustWait(`text => document.querySelector('#paper textarea')?.value === text`, text)
	p.MustNavigate(app + "/dashboard")
	p.MustElement("#filter").MustInput("rainy")
	p.MustElementR("#localEntries a", "Train notes").MustClick()
	p.MustElement("#paper textarea")
	if !p.MustElement("[data-action=publish]").MustProperty("disabled").Bool() {
		t.Fatal("offline publishing enabled")
	}
	// Lose the first acknowledgement for each kind of write, after the
	// server has committed it. Retrying must not create another revision.
	p.MustEval(`() => {
		const send = window.fetch;
		const lost = new Set();
		window.fetch = async (url, options) => {
			const response = await send(url, options);
			if (options?.method === 'POST' && response.ok && !lost.has(url)) {
				lost.add(url);
				throw new TypeError('Connection lost');
			}
			return response;
		};
		window.lost = lost;
	}`)
	disconnect(false)
	for i := 1; i <= 2; i++ {
		p.MustWait(`i => window.lost.size === i && document.querySelector('#status').textContent === 'Saved locally'`, i)
		p.MustElement("[data-action=save]").MustClick()
		if !strings.Contains(text, "/media/") {
			break
		}
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustElement("#reopenEntry").MustWaitVisible()
	p.MustReload()
	p.MustWait(`text => document.querySelector('#paper textarea')?.value === text`, text)
	if strings.Contains(text, "/media/") {
		p.MustElement("#imageButton").MustClick()
		p.MustWait(`() => document.querySelectorAll('.gallery img').length === 1 && document.querySelector('.gallery img').naturalWidth > 0`)
	}
	if !p.MustEval(`() => document.querySelector('#writer').dataset.version === '1' && !document.querySelector('meta[data-shell]')`).Bool() {
		t.Fatal("draft did not reach the server exactly once")
	}
	if strings.Contains(text, "/media/") {
		disconnect(true)
		p.MustReload()
		p.MustElement("#paper textarea")
		p.MustElement("#imageButton").MustClick()
		p.MustWait(`() => !!document.querySelector('meta[data-shell]') && document.querySelector('.gallery img')?.naturalWidth > 0`)
	}
}

func TestOfflineReusedPhotoInBrowser(t *testing.T) {
	if _, err := exec.LookPath("magick"); err != nil {
		t.Skip("optional ImageMagick not installed")
	}
	var cut atomic.Bool
	p, app, _ := browserWithNetwork(t, &cut)
	path := p.MustEval(`async () => {
		const body = new FormData();
		body.append('image', await (await fetch('/assets/kitty-192.png')).blob(), 'kitty.png');
		const res = await fetch('/dashboard/media', {method:'POST', body,
			headers:{'X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content}});
		return (await res.json()).url;
	}`).Str()
	p.MustNavigate(app + "/dashboard/settings#workspace")
	p.MustElement("#offlineToggle").MustClick()
	p.MustElementR("#offlineStatus", "Available offline").MustWaitVisible()
	p.MustWait(`() => !!navigator.serviceWorker.controller`)
	p.MustNavigate(app + "/dashboard/settings#media")
	p.MustWait(`() => document.querySelector('#mediaGrid img')?.naturalWidth > 0`)
	p.MustEval(`() => library.sync.locked(() => {})`)
	network := func(offline bool) {
		t.Helper()
		if err := (proto.NetworkEmulateNetworkConditions{Offline: offline, DownloadThroughput: -1, UploadThroughput: -1}).Call(p); err != nil {
			t.Fatal(err)
		}
	}
	cut.Store(true)
	network(true)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#title").MustInput("Train notes")
	p.MustElement("#imageButton").MustClick()
	p.MustElement("#alt").MustInput("Kitty")
	p.MustElement(".gallery button").MustClick()
	p.MustWait(`path => document.querySelector('#body').value.includes(path) && document.querySelector('#status').textContent === 'Saved locally'`, path)

	// A separate browser profile cannot see the offline draft.
	cut.Store(false)
	other := p.Browser().MustIncognito()
	defer other.MustClose()
	q := other.MustPage().Timeout(15 * time.Second)
	q.MustNavigate(app + "/signin")
	q.MustElement("#username").MustInput("alice")
	q.MustElement("#password").MustInput("hello-browser")
	q.MustElement("button[type=submit]").MustClick()
	q.MustElement(".new-entry")
	q.MustNavigate(app + "/dashboard/settings#media")
	q.MustElement("#unusedImages").MustClick()
	q.MustEval(`() => { window.confirm = () => true }`)
	q.MustElement("#removeUnused").MustClick()
	q.MustElementR("#mediaStatus", "No images").MustWaitVisible()

	p.MustActivate()
	// The first attempt to restore the image fails. A library refresh and
	// cache pressure must not evict it before the writer can retry.
	p.MustEval(`() => {
		const send = window.fetch;
		window.fetch = (url, options) => {
			if (url === '/dashboard/media' && options?.method === 'POST') {
				window.fetch = send;
				return Promise.resolve(new Response('site storage quota reached', {status:400}));
			}
			return send(url, options);
		};
	}`)
	network(false)
	p.MustElementR("#writerError", "site storage quota reached").MustWaitVisible()
	if !p.MustEval(`async path => {
		await library.sync.pull();
		const store = library.store;
		navigator.storage.estimate = async () => ({quota:100000, usage:86000});
		await store.cachePhoto('unrelated', new Blob([new Uint8Array(1200)]));
		delete navigator.storage.estimate;
		return (await store.all())[0].dirty && !!await store.photo(path.slice(7, -5)) &&
			document.querySelector('#status').textContent === 'Saved locally';
	}`, path).Bool() {
		t.Fatal("failed recovery did not preserve the local draft and its photo")
	}
	p.MustElement("[data-action=save]").MustClick()
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	q.MustActivate().MustReload().MustWaitLoad()
	q.MustWait(`path => document.querySelector('#mediaGrid img')?.naturalWidth > 0 &&
		document.querySelector('#mediaGrid img').getAttribute('src') === '/dashboard' + path`, path)
	q.MustElement("#mediaGrid button").MustClick()
	q.MustElementR("#mediaDetails li", "Train notes · Draft").MustWaitVisible()
}

func TestOfflineTypingDuringSyncInBrowser(t *testing.T) {
	p, app, _ := offlineBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	input := p.MustElement("#paper textarea")
	p.MustEval(`() => {
		const send = window.fetch;
		window.fetch = async (url, options) => {
			const response = await send(url, options);
			if (options?.method === 'POST') {
				window.fetch = send;
				await new Promise(resolve => window.releaseSave = resolve);
			}
			return response;
		};
	}`)
	input.MustInput("First line")
	p.MustElement("[data-action=save]").MustClick()
	p.MustWait(`() => !!window.releaseSave`)
	input.MustSelectAllText().MustInput("First line\nStill typing")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	p.MustEval(`() => window.releaseSave()`)
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#writer')?.dataset.version === '2' &&
		document.querySelector('#paper textarea')?.value === 'First line\nStill typing'`)
}

func TestOfflineBackgroundMergeInBrowser(t *testing.T) {
	p, app, _ := offlineBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	input := p.MustElement("#paper textarea")
	input.MustInput("Morning\n\nNight")
	p.MustElement("[data-action=save]").MustClick()
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	url := p.MustInfo().URL
	p.MustEval(`() => Object.defineProperty(navigator, 'onLine', {configurable:true, value:false})`)
	input.MustSelectAllText().MustInput("Sunrise\n\nNight")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	// Another device changes the last paragraph. A second tab syncs the
	// local draft while this editor still displays the old last paragraph.
	p.MustEval(`async () => {
		const res = await fetch(location.pathname, {
			method: 'POST', headers: library.sync.headers(),
			body: new URLSearchParams({action:'save', version:1, type:'post', title:'Notebook', body:'Morning\n\nSunset'})
		});
		if (!res.ok) throw new Error(await res.text());
	}`)
	desk := p.Browser().MustPage(app + "/dashboard").Timeout(20 * time.Second)
	desk.MustWait(`() => document.querySelector('.entry[data-body]')?.dataset.body === 'Sunrise\n\nSunset'`)
	p.MustActivate()
	input.MustSelectAllText().MustInput("Dawn\n\nNight")
	p.MustEval(`() => { delete navigator.onLine; window.dispatchEvent(new Event('online')); }`)
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustNavigate(url).MustWaitLoad()
	if got := p.MustElement("#paper textarea").MustProperty("value").Str(); got != "Dawn\n\nSunset" {
		t.Fatalf("typing after a background merge overwrote the other device's change: %q", got)
	}
	// Losing a publish race must not disable autosave for subsequent edits.
	p.MustEval(`async () => {
		const version = document.querySelector('#writer').dataset.version;
		const res = await fetch(location.pathname, {
			method: 'POST', headers: library.sync.headers(),
			body: new URLSearchParams({action:'save', version, title:'Remote title', type:'post', body:'Dawn\n\nSunset'})
		});
		if (!res.ok) throw new Error(await res.text());
	}`)
	p.MustElement("[data-action=publish]").MustClick()
	p.MustElement("#writerError").MustWaitVisible()
	p.MustElement("#paper textarea").MustSelectAllText().MustInput("Breakfast\n\nSunset")
	p.MustElement("[data-action=save]").MustClick()
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved' && document.querySelector('#title').value === 'Remote title'`)

	// Overlapping typing after a background merge should require review,
	// without rolling back an unrelated title change when accepting the text.
	p.MustEval(`() => Object.defineProperty(navigator, 'onLine', {configurable:true, value:false})`)
	input = p.MustElement("#paper textarea")
	input.MustSelectAllText().MustInput("Lunch\n\nSunset")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	p.MustEval(`async () => {
		const version = (await library.store.read(document.querySelector('#writer').dataset.id)).version;
		const res = await fetch(location.pathname, {
			method: 'POST', headers: library.sync.headers(),
			body: new URLSearchParams({action:'save', version, title:'New title', type:'post', body:'Breakfast\n\nDusk'})
		});
		if (!res.ok) throw new Error(await res.text());
	}`)
	desk.MustActivate()
	desk.MustWait(`() => document.querySelector('.entry[data-body]')?.dataset.body === 'Lunch\n\nDusk'`)
	p.MustActivate()
	input.MustSelectAllText().MustInput("Lunch\n\nEvening")
	p.MustElement("#reviewChanges").MustClick()
	if got := p.MustElement("#localDetails").MustText(); !strings.Contains(got, "New title") {
		t.Fatal("review would overwrite the server title:", got)
	}
	p.MustElement("#resolveMine").MustClick()
	p.MustWait(`() => document.querySelector('#status')?.textContent === 'Saved' && document.querySelector('#title').value === 'New title' && document.querySelector('#paper textarea').value === 'Lunch\n\nEvening'`)
}

func TestOfflineLogoutInBrowser(t *testing.T) {
	p, app, _ := offlineBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#paper textarea")
	p.MustEval(`() => {
		const send = window.fetch;
		window.fetch = (url, options) => options?.method === 'POST' ? Promise.reject(new TypeError()) : send(url, options);
	}`)
	p.MustElement("#detailsButton").MustClick()
	p.MustElementR("#details summary", "Sharing and language").MustClick()
	p.MustElement(`[name="description"]`).MustInput("A field-only draft")
	p.MustElement("#details [data-close]").MustClick()
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	p.MustElement(".account").MustClick()
	wait, handle := p.MustHandleDialog()
	p.MustElement(`form[action="/logout"] button`).MustClick()
	alert := wait()
	handle(true, "")
	if !strings.Contains(alert.Message, "Sync or review") {
		t.Fatal("expected sign-out to wait for sync:", alert.Message)
	}
	p.MustReload()
	p.MustWait(`() => document.querySelector('#status')?.textContent === 'Saved'`)
	if got := p.MustElement(`[name="description"]`).MustProperty("value").Str(); got != "A field-only draft" {
		t.Fatal("lost draft metadata:", got)
	}
	site := p.MustElement("#writer").MustAttribute("data-site")
	p.MustElement(".account").MustClick()
	p.MustElement(`form[action="/logout"] button`).MustClick()
	p.MustElement("#username")
	if !p.MustEval(`async site => {
		if (localStorage.getItem('kitty-offline') || await caches.has('kitty-device')) return false;
		return new Promise(resolve => {
			indexedDB.open('kitty-writing-' + site).onsuccess = e => {
				e.target.result.transaction('entries').objectStore('entries').count().onsuccess = event => resolve(!event.target.result);
			};
		});
	}`, *site).Bool() {
		t.Fatal("offline library retained after sign-out")
	}
}

func TestOfflineMergeInBrowser(t *testing.T) {
	p, app, _ := offlineBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#title").MustInput("Across devices")
	p.MustElement("#paper textarea").MustInput("Morning\n\nNight")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	url := p.MustInfo().URL
	other := p.Browser().MustIncognito().MustPage().Timeout(20 * time.Second)
	other.MustNavigate(app + "/signin")
	other.MustElement("#username").MustInput("alice")
	other.MustElement("#password").MustInput("hello-browser")
	other.MustElement("button[type=submit]").MustClick()
	other.MustElement(".new-entry")
	other.MustWaitLoad()
	other.MustNavigate(url).MustWaitLoad()
	other.MustElement("#paper textarea").MustWaitVisible()
	edit := func(local, remote string) {
		t.Helper()
		network := proto.NetworkEmulateNetworkConditions{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}
		if err := network.Call(p); err != nil {
			t.Fatal(err)
		}
		p.MustActivate().MustElement("#paper textarea").MustSelectAllText().MustInput(local)
		p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
		other.MustActivate().MustElement("#paper textarea").MustSelectAllText().MustInput(remote)
		other.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
		network.Offline = false
		if err := network.Call(p); err != nil {
			t.Fatal(err)
		}
		p.MustActivate()
	}
	edit("Sunrise\n\nNight", "Morning\n\nSunset")
	p.MustWait(`() => document.querySelector('#paper textarea').value === 'Sunrise\n\nSunset'`)
	other.MustReload()
	other.MustWait(`() => document.querySelector('#paper textarea')?.value === 'Sunrise\n\nSunset'`)
	edit("Early morning\n\nSunset", "Dawn\n\nSunset")
	p.MustElement("#reviewChanges").MustClick()
	if got := p.MustElement("#serverText").MustProperty("value").Str(); got != "Dawn\n\nSunset" {
		t.Fatal("missing server text in review:", got)
	}
	p.MustElement("#localText").MustSelectAllText().MustInput("Edited during review")
	p.MustElement("#resolveCopy").MustClick()
	p.MustWait(`() => document.querySelector('#title')?.value === 'Across devices (copy)' && document.querySelector('#status').textContent === 'Saved' && document.querySelector('#paper textarea').value === 'Edited during review'`)
	other.MustReload()
	other.MustWait(`() => document.querySelector('#paper textarea')?.value === 'Dawn\n\nSunset'`)
}

func TestMediaInBrowser(t *testing.T) {
	if _, err := exec.LookPath("magick"); err != nil {
		t.Skip("optional ImageMagick not installed")
	}
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(390, 800, 1, true)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#title").MustInput("Field notes")
	p.MustElement("#imageButton").MustClick()
	p.MustElement("#upload").MustSetFiles("assets/kitty-192.png")
	p.MustElement("#alt").MustInput("Kitty")
	p.MustElement("#insertFile").MustClick()
	p.MustWait(`() => document.querySelector('#body').value.includes('![Kitty](/media/') && document.querySelector('#status').textContent === 'Saved'`)
	p.MustNavigate(app + "/dashboard/settings#media")
	p.MustElement("#mediaGrid button").MustClick()
	p.MustElementR("#mediaDetails a", "Field notes").MustWaitVisible()
	if !p.MustElement("#removeImage").MustProperty("hidden").Bool() {
		t.Fatal("offered to remove an image used in a draft")
	}
	p.MustElement("#mediaDetails a").MustClick()
	p.MustElement("#paper textarea").MustSelectAllText().MustInput("Text only")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustNavigate(app + "/dashboard/settings#media")
	p.MustElement("#unusedImages").MustClick()
	p.MustElement("#mediaGrid button").MustClick()
	if p.MustEval(`() => document.documentElement.scrollWidth > innerWidth`).Bool() {
		t.Fatal("image manager overflows a phone screen")
	}
	p.MustEval(`() => { window.confirm = () => false }`)
	p.MustElement("#removeImage").MustClick()
	p.MustElement("#closeImage").MustClick()
	p.MustEval(`() => { window.confirm = () => true }`)
	p.MustElement("#removeUnused").MustClick()
	p.MustWait(`() => document.querySelector('#mediaStatus').textContent === 'No images uploaded yet.'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#mediaUsage output')?.textContent.startsWith('0 KB')`)
}

func TestEntryTypesInBrowser(t *testing.T) {
	p, app, origin := writingBrowser(t)
	p.MustElement(".new-entry summary").MustClick()
	p.MustElement(`a[href="/dashboard/settings#types"]`).MustClick()
	p.MustElement(`[data-starter=book]`).MustClick()
	p.MustElement("#newType .add-field").MustClick()
	p.MustElement("#newType .field-row:last-child input").MustInput("Original language")
	starter := "## First impressions\n\n## Quotes & notes\n\n"
	p.MustElementR("#newType summary", "Starting content").MustClick()
	p.MustElement("#newType [name=starter]").MustInput(starter)
	p.MustElement("#newType .primary").MustClick()
	p.MustElement("#types .notice").MustWaitVisible()
	p.MustSetViewport(390, 844, 1, true)
	p.MustElement("#sectionPicker").MustSelect("Themes")
	p.MustElement("#themes").MustWaitVisible()
	if !p.MustEval(`() => document.querySelectorAll('.settings section:not([hidden])').length === 1`).Bool() {
		t.Fatal("only the chosen settings section should be visible")
	}
	p.MustNavigate(app + "/dashboard")
	p.MustElement(".new-entry summary").MustClick()
	p.MustElement(`a[href="/dashboard/entry/new?type=book"]`).MustClick()
	if got := p.MustElement("#paper textarea").MustProperty("value").Str(); got != starter {
		t.Fatalf("expected editable starting Markdown, got %q", got)
	}
	p.MustElement(`[name=field_book_author]`).MustInput("Ursula K. Le Guin")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustElement(`[data-fields=book] summary`).MustClick()
	if got := p.MustElement(`[name=field_book_author]`).MustProperty("value").Str(); got != "Ursula K. Le Guin" {
		t.Fatal("field-only draft lost its author")
	}
	p.MustElement(`[name=field_book_original_language]`).MustInput("English")
	p.MustElement("#title").MustInput("A Wizard of Earthsea")
	body := p.MustElement("#paper textarea")
	if body.MustProperty("value").Str() != starter {
		t.Fatal("saving only the author lost the starter")
	}
	body.MustSelectAllText().MustInput("My review")
	p.MustElement("#focusMode").MustClick()
	p.MustElement(`[data-fields=book]`).MustWaitInvisible()
	p.MustElement("#focusMode").MustClick()
	p.MustElement(`[data-action=publish]`).MustClick()
	p.MustElement("#copyPermalink")
	p.MustNavigate(origin + "/books/a-wizard-of-earthsea/")
	got := p.MustElement("article").MustText()
	if !strings.Contains(got, "Author: Ursula K. Le Guin") || !strings.Contains(got, "Original language: English") ||
		strings.Contains(got, "Rating:") || !strings.Contains(got, "My review") || strings.Contains(got, "First impressions") {
		t.Fatal(got)
	}
	p.MustNavigate(app + "/dashboard")
	p.MustElement("#typeFilter").MustSelect("Post")
	p.MustElement(".empty-result").MustWaitVisible()
	p.MustElement("#typeFilter").MustSelect("Book")
	p.MustElement("[data-filter=draft]").MustClick()
	p.MustElement(".empty-result").MustWaitVisible()
	p.MustElement("[data-filter=live]").MustClick()
	p.MustElementR(".entry-title", "Earthsea").MustWaitVisible()
	p.MustElement("#filter").MustInput("unrelated")
	p.MustElement(".empty-result").MustWaitVisible()
	if p.MustEval(`() => document.documentElement.scrollWidth > innerWidth`).Bool() {
		t.Fatal("filters overflow the mobile dashboard")
	}
}

func TestOfflineEntryTypesInBrowser(t *testing.T) {
	p, app, disconnect := offlineBrowser(t)
	p.MustEval(`async () => {
		const res = await fetch('/dashboard/type', {
			method:'POST', headers:{'X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
			body:new URLSearchParams({name:'page', starter:'## Notes', search:'on'})
		});
		if (!res.ok) throw Error(await res.text());
	}`)
	p.MustNavigate(app + "/dashboard")
	p.MustWaitLoad()
	// Let the dashboard finish caching the updated offline editor before disconnecting.
	p.MustEval(`() => library.sync.locked(() => {})`)
	disconnect(true)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#detailsButton").MustClick()
	p.MustElement("[name=type]").MustSelect("Page")
	p.MustElement("#details [data-close]").MustClick()
	body := p.MustElement("#paper textarea")
	if body.MustProperty("value").Str() != "## Notes" {
		t.Fatal("switching a new entry to Page did not apply the offline starter")
	}
	body.MustSelectAllText().MustInput("My own notes")
	p.MustElement("#detailsButton").MustClick()
	p.MustElement("[name=type]").MustSelect("Post").MustSelect("Page")
	p.MustElement("#details [data-close]").MustClick()
	if body.MustProperty("value").Str() != "My own notes" {
		t.Fatal("switching types overwrote writing")
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	id := *p.MustElement("#writer").MustAttribute("data-id")
	p.MustNavigate(app + "/dashboard")
	// An offline refresh replaces the rows, so re-query the link on each poll.
	p.MustWait(`id => {
		const link = document.querySelector('#localEntries .entry-title');
		return link?.pathname === '/dashboard/entry/' + id && link.getClientRects().length > 0;
	}`, id)
	p.MustElement("#typeFilter").MustSelect("Post")
	p.MustElement("#noEntries").MustWaitVisible()
	p.MustElement("#typeFilter").MustSelect("Page")
	p.MustElement("#localEntries .entry-title").MustClick()
	if p.MustElement("#paper textarea").MustProperty("value").Str() != "My own notes" {
		t.Fatal("reopening an unsynced draft replaced it with the starter")
	}
}

func TestIndentInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	body := p.MustElement("#paper textarea")
	check := func(want string) {
		t.Helper()
		if !body.MustEval(`function(want) {
			return document.activeElement === this && this.value === want &&
				this.selectionStart === want.length && this.selectionEnd === want.length;
		}`, want).Bool() {
			t.Fatalf("expected caret after %q, got %q", want, body.MustProperty("value").Str())
		}
	}
	outdent := func() {
		p.KeyActions().Press(input.ShiftLeft).Type(input.Tab).Release(input.ShiftLeft).MustDo()
	}
	body.MustInput("Text")
	p.Keyboard.MustType(input.Tab)
	check("  Text")
	outdent()
	check("Text")
	p.MustInsertText("\n- Parent\n- Child")
	p.Keyboard.MustType(input.Tab)
	check("Text\n- Parent\n  - Child")
	p.Keyboard.MustType(input.Enter)
	check("Text\n- Parent\n  - Child\n  - ")
	outdent()
	check("Text\n- Parent\n  - Child\n- ")
	body.MustSelectAllText()
	p.Keyboard.MustType(input.Escape, input.Tab)
	if body.MustEval(`function() { return document.activeElement === this; }`).Bool() {
		t.Fatal("Escape then Tab should leave the editor even with text selected")
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#paper textarea')?.value === 'Text\n- Parent\n  - Child\n- '`)
}

func TestTaskShortcutInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	body := p.MustElement("#paper textarea").MustFocus()
	toggle := func(want string) {
		t.Helper()
		p.KeyActions().Press(input.ControlLeft).Type(input.KeyL).Release(input.ControlLeft).MustDo()
		if got := body.MustProperty("value").Str(); got != want {
			t.Fatalf("Ctrl+L produced %q, want %q", got, want)
		}
	}
	toggle("- [ ] ")
	p.Keyboard.MustType(input.KeyA)
	toggle("- [x] a")
	toggle("- [ ] a")
	p.Keyboard.MustType(input.Enter)
	p.MustInsertText("Next\n  - Child\n\n1. [X] Done\nNotes")
	body.MustSelectAllText()
	toggle("- [x] a\n- [x] Next\n  - [ ] Child\n\n1. [ ] Done\n- [ ] Notes")
	toggle("- [ ] a\n- [ ] Next\n  - [x] Child\n\n1. [x] Done\n- [x] Notes")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#paper textarea')?.value.endsWith('- [x] Notes')`)
}

func TestHedgewitchInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(1280, 800, 1, false)
	p.MustNavigate(app + "/dashboard/entry/new").MustWaitLoad()
	const widget = `document.querySelector('#widgetDock aside')`
	if !p.MustEval(`() => ` + widget + `.hidden`).Bool() {
		t.Fatal("widget opened without opting in")
	}
	p.MustElement("#widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	p.MustWait(`() => ` + widget + `.shadowRoot?.querySelector('#scene')?.offsetWidth > 0`)
	click := func(selector string) {
		t.Helper()
		p.MustEval(`selector => `+widget+`.shadowRoot.querySelector(selector).click()`, selector)
	}
	progress := func(want string) {
		t.Helper()
		if got := p.MustEval(`() => ` + widget + `.shadowRoot.querySelector('#progress').textContent`).Str(); got != want {
			t.Fatalf("project progress %q, want %q", got, want)
		}
	}
	progress("→")
	click("#project")
	click(".item")
	p.MustElement("#title").MustInput("Title")
	p.MustElement("#paper textarea").MustInput("café! 1")
	p.MustEval(`() => {
		const input = document.querySelector('#paper textarea');
		input.dispatchEvent(new InputEvent('input', {inputType: 'insertFromPaste', data:'pasted text'}));
		input.dispatchEvent(new Event('input'));
		input.select();
		input.dispatchEvent(new KeyboardEvent('keydown', {key: 'b', ctrlKey: true, bubbles: true, cancelable: true}));
	}`)
	progress("1 / 1,000 words")
	click("#collapse")
	p.MustElement("#focusMode").MustClick()
	p.MustElement("#focusBar #widgets").MustWaitVisible()
	p.Keyboard.MustType(input.KeyA)
	progress("2 / 1,000 words")
	click("#project")
	click(".item + .item")
	click("#keep")
	click("#close")
	progress("2 / 1,000 words")
	p.MustElement("#focusMode").MustClick()
	p.MustElement(`[data-action="publish"]`).MustClick()
	p.MustWait(`() => document.querySelector('[data-action=unpublish]') && ` + widget + `?.shadowRoot?.querySelector('#reward')?.textContent.includes('Published')`)
	progress("2 / 1,000 words")
	if !p.MustEval(`() => ` + widget + `.classList.contains('mini') && ` + widget + `.shadowRoot.querySelector('#stars').textContent === '0'`).Bool() {
		t.Fatal("publishing changed window state or granted stars")
	}
	p.MustNavigate(app + "/dashboard/entry/new").MustWaitLoad()
	p.MustWait(`() => !!` + widget + `?.shadowRoot?.querySelector('#project')`)
	progress("2 / 1,000 words")
	click("#project")
	click(".item + .item")
	click("#discard")
	progress("0 / 3,000 words")
	click("#dismiss")
	p.MustElement("#title").MustInput("Paused")
	p.MustElement("#widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	progress("0 / 3,000 words")
	p.MustElement("#paper textarea").MustInput(strings.Repeat("hello ", 3000))
	if !p.MustEval(`() => {
		const root = document.querySelector('#widgetDock aside').shadowRoot;
		return root.querySelector('#stars').textContent === '5' && root.querySelector('#name').textContent === 'Choose a project';
	}`).Bool() {
		t.Fatal("finishing the letter should award stars once and leave no active project")
	}
	click("#wallet")
	click(".item + .item")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustWait(`() => ` + widget + `?.shadowRoot?.querySelector('#stars')?.textContent === '0'`)
	click("#wallet")
	if !p.MustEval(`() => ` + widget + `.shadowRoot.querySelector('.item + .item').textContent.includes('In use')`).Bool() {
		t.Fatal("ink purchase did not persist")
	}
	click("#close")
	p.MustElement("#editorAppearance").MustClick()
	p.MustElement("#editorAppearance").MustClick()
	click("#wallet")
	if !p.MustEval(`() => {
		const host = document.querySelector('#widgetDock aside');
		const ink = host.shadowRoot.querySelector('.item + .item');
		return ink.textContent.includes('In use') && getComputedStyle(ink).backgroundColor === getComputedStyle(host).backgroundColor;
	}`).Bool() {
		t.Fatal("switching appearance lost the selected ink or did not update the shop")
	}
}

func TestHedgewitchAcrossDevicesInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustEval(`() => {
		const site = document.querySelector('meta[name=kitty-site]').content;
		localStorage.setItem('kitty-widget:' + site + ':hedgewitch', JSON.stringify({
			project: 'Journal entry', letters: 4995, balance: 4, owned: ['Sage'], colors: 'Sage', art: 'Moonrise'
		}));
	}`)
	const widget = `document.querySelector('#widgetDock aside')`
	open := func(page *rod.Page) {
		t.Helper()
		page.MustNavigate(app + "/dashboard/entry/new").MustWaitLoad()
		page.MustElement("#widgets").MustClick()
		page.MustElement("#toggleHedgewitch").MustClick()
		page.MustWait(`() => !!` + widget + `.shadowRoot?.querySelector('#progress')`)
	}
	open(p)
	p.MustWait(`() => document.querySelector('#widgetSync').textContent.includes('synced')`)
	phone := p.Browser().MustIncognito().MustPage().Timeout(20 * time.Second)
	phone.MustNavigate(app + "/signin")
	phone.MustElement("#username").MustInput("alice")
	phone.MustElement("#password").MustInput("hello-browser")
	phone.MustElement("button[type=submit]").MustClick()
	phone.MustElement(".new-entry")
	open(phone)
	phone.MustWait(`() => ` + widget + `.shadowRoot.querySelector('#progress').textContent === '999 / 1,000 words'`)
	phone.MustElement("#title").MustInput("hello")
	phone.MustWait(`() => ` + widget + `.shadowRoot.querySelector('#reward').textContent.includes('Writing complete')`)
	phone.MustEval(`() => {
		const root = document.querySelector('#widgetDock aside').shadowRoot;
		root.querySelector('#wallet').click();
		root.querySelector('.item + .item').click();
	}`)
	phone.MustWait(`() => document.querySelector('#widgetSync').textContent.includes('synced')`)
	p.MustActivate().MustReload()
	p.MustWait(`() => ` + widget + `?.shadowRoot?.querySelector('#name')?.textContent === 'Choose a project'`)
	p.MustEval(`() => ` + widget + `.shadowRoot.querySelector('#wallet').click()`)
	if !p.MustEval(`() => {
		const root = document.querySelector('#widgetDock aside').shadowRoot;
		return root.querySelector('#stars').textContent === '0' &&
			root.querySelector('.item + .item').textContent.includes('In use') && witchProgress.read().art === 'Moonrise';
	}`).Bool() {
		t.Fatal("another browser's reward, ink or art was lost on reload")
	}
}

func TestWidgetWindowInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(1280, 800, 1, false)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	p.MustWait(`() => {
		const host = document.querySelector('#widgetDock aside');
		return !host.hidden && host.getBoundingClientRect().left > document.querySelector('#paper').getBoundingClientRect().right;
	}`)
	before := p.MustEval(`() => {
		const host = document.querySelector('#widgetDock aside');
		const width = host.offsetWidth;
		host.shadowRoot.querySelector('#size').click();
		const {x, y} = host.shadowRoot.querySelector('#move').getBoundingClientRect();
		return [width, host.offsetWidth, x, y];
	}`).Arr()
	if before[0].Num() == before[1].Num() {
		t.Fatal("resize did not change the widget width")
	}
	p.Mouse.MustMoveTo(before[2].Num()+5, before[3].Num()+5).MustDown("left")
	p.Mouse.MustMoveTo(240, 190).MustUp("left")
	left := p.MustEval(`() => document.querySelector('#widgetDock aside').offsetLeft`).Num()
	if left <= 0 || left > 240 {
		t.Fatal("drag did not move the window")
	}
	p.MustReload()
	p.MustWait(`(left, width) => {
		const host = document.querySelector('#widgetDock aside');
		return host?.offsetLeft === left && host.offsetWidth === width;
	}`, left, before[1].Num())
}

func TestOfflineHedgewitchInBrowser(t *testing.T) {
	p, app, disconnect := offlineBrowser(t)
	p.MustSetViewport(390, 844, 1, true)
	disconnect(true)
	p.MustNavigate(app + "/dashboard")
	p.MustElement("#newOffline").MustClick()
	p.MustElement("#widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	p.MustWait(`() => {
		const host = document.querySelector('#widgetDock aside');
		return host?.shadowRoot?.querySelector('#scene')?.offsetWidth > 0 && getComputedStyle(host).position === 'static';
	}`)
	p.MustEval(`() => {
		const root = document.querySelector('#widgetDock aside').shadowRoot;
		root.querySelector('#project').click();
		root.querySelector('.item').click();
	}`)
	p.MustElement("#paper textarea").MustInput("hello")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#widgetDock aside')?.shadowRoot?.querySelector('#progress')?.textContent === '1 / 1,000 words'`)
	if !p.MustEval(`() => document.querySelector('#paper textarea').value === 'hello' && document.documentElement.scrollWidth <= innerWidth`).Bool() {
		t.Fatal("offline widget lost writing or overflowed the viewport")
	}
	p.MustEval(`() => {
		const send = window.fetch;
		window.batches = [];
		window.fetch = async (url, options) => {
			const response = await send(url, options);
			if (String(url).startsWith('/dashboard/hedgewitch') && options?.method === 'POST' && response.ok) {
				batches.push(options.body.get('batch'));
				if (batches.length === 1) throw new TypeError('Lost acknowledgement');
			}
			return response;
		};
	}`)
	disconnect(false)
	p.MustWait(`() => batches.length === 1`)
	p.MustElement("#paper textarea").MustInput("again")
	p.MustEval(`() => window.dispatchEvent(new Event('online'))`)
	p.MustWait(`() => document.querySelector('#widgetSync').textContent.includes('synced')`)
	if !p.MustEval(`() => batches[0] === batches[1] && !batches.join('').match(/hello|again/)`).Bool() {
		t.Fatal("retry changed the saved batch or included draft text")
	}
	if got := p.MustEval(`async () => {
		const site = document.querySelector('#writer').dataset.site;
		const response = await fetch('/dashboard/hedgewitch', {headers: {'X-Kitty-Site': site}});
		return (await response.json()).state;
	}`); got.Get("letters").Int() != 10 {
		t.Fatalf("unexpected progress after reconnect: %v", got)
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
}

func TestWorkspaceInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(1200, 800, 1, false)
	if !p.MustEval(`() => document.documentElement.dataset.workspace === 'kitty' && !document.querySelector('#workspaceTheme')`).Bool() {
		t.Fatal("expected the default theme and no theme picker on the dashboard")
	}
	p.MustNavigate(app + "/dashboard/entry/new").MustWaitLoad()
	p.MustElement("#workspaceTheme").MustWaitInvisible()
	lines := strings.Repeat("Another line of the draft.\n", 60)
	source := lines + "[[Missing]]\n" + lines
	p.MustElement("#paper textarea").MustInput(source)
	p.MustElement("#focusMode").MustClick()
	for _, tc := range []struct{ theme, panel string }{
		{"Pocket", "#writer"}, {"Desktop", ".manuscript"}, {"Terminal", ""},
	} {
		y := p.MustEval(`async () => {
			await document.fonts.ready;
			await new Promise(requestAnimationFrame);
			const input = document.querySelector('#paper textarea');
			const pos = input.value.indexOf('Missing');
			input.setSelectionRange(pos, pos + 'Missing'.length);
			const link = document.querySelector('#paper .wiki-missing');
			link.scrollIntoView({block: 'center'});
			return link.getBoundingClientRect().top;
		}`).Num()
		p.MustElement("#focusBar #workspaceTheme").MustSelect(tc.theme)
		if !p.MustEval(`async source => {
			await document.fonts.ready;
			await new Promise(requestAnimationFrame);
			const input = document.querySelector('#paper textarea');
			return input.value === source && input.value.slice(input.selectionStart, input.selectionEnd) === 'Missing';
		}`, source).Bool() {
			t.Fatalf("%s changed the draft or selection", tc.theme)
		}
		if !p.MustEval(`y => {
			const rect = document.querySelector('#paper .wiki-missing').getBoundingClientRect();
			return Math.abs(rect.top - y) < rect.height;
		}`, y).Bool() {
			t.Fatalf("%s moved the passage by more than a line", tc.theme)
		}
		if tc.panel == "" {
			continue
		}
		p.MustEval(`() => {
			const input = document.querySelector('#paper textarea');
			input.focus({preventScroll: true});
			input.setSelectionRange(input.selectionStart, input.selectionStart);
		}`)
		hint := p.MustElement("#wikiHint").MustWaitVisible()
		panel := p.MustElement(tc.panel)
		panel.MustEval(`function() { this.scrollBy(0, 80); }`)
		p.MustWait(`() => {
			const hint = document.querySelector('#wikiHint').getBoundingClientRect();
			const link = document.querySelector('.wiki-missing').getBoundingClientRect();
			return hint.bottom < link.top && link.top - hint.bottom < 12;
		}`)
		panel.MustEval(`function() {
			const link = document.querySelector('.wiki-missing').getBoundingClientRect();
			this.scrollBy(0, link.bottom - this.getBoundingClientRect().top + 2);
		}`)
		hint.MustWaitInvisible()
	}
	p.MustElement("#focusMode").MustClick()
	p.MustElement("#workspaceTheme").MustWaitInvisible()
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustNavigate(app + "/dashboard/settings#workspace")
	p.MustElement(`#workspace input[value=terminal]:checked`).MustWaitVisible()
	p.MustElement(`#workspace input[value=kitty]`).MustClick()
	p.MustElement("#mode").MustWaitVisible()
}

func TestWorkspaceAppearanceInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustNavigate(app + "/dashboard/settings#workspace").MustWaitLoad()
	mode := p.MustElement("#mode")
	device := func(value string) {
		t.Helper()
		if err := (proto.EmulationSetEmulatedMedia{Features: []*proto.EmulationMediaFeature{
			{Name: "prefers-color-scheme", Value: value},
		}}).Call(p); err != nil {
			t.Fatal(err)
		}
	}
	for _, theme := range []string{"kitty", "pocket", "desktop", "terminal"} {
		p.MustElement(`#workspace input[value=` + theme + `]`).MustClick()
		mode.MustWaitVisible().MustSelect("Light")
		device("dark")
		light := p.MustEval(`() => getComputedStyle(document.body).color`).Str()
		mode.MustSelect("Dark")
		device("light")
		dark := p.MustEval(`() => getComputedStyle(document.body).color`).Str()
		if light == dark {
			t.Fatalf("%s did not change the writing color", theme)
		}
		mode.MustSelect("Auto (follow device)")
		p.MustWait(`color => getComputedStyle(document.body).color === color`, light)
		device("dark")
		p.MustWait(`color => getComputedStyle(document.body).color === color`, dark)
	}
	mode.MustSelect("Light")
	p.MustSetViewport(390, 844, 1, true)
	p.MustNavigate(app + "/dashboard/entry/new").MustWaitLoad()
	p.MustElement(".shortcuts #editorAppearance").MustClick()
	p.MustWait(`() => document.documentElement.classList.contains('dark') && document.querySelector('#editorAppearance use').getAttribute('href').endsWith('#dark')`)
	if p.MustElement("#status").MustText() != "Autosave on" {
		t.Fatal("switching appearance marked the empty draft as edited")
	}
	p.MustElement(".shortcuts #editorAppearance").MustClick()
	p.MustWait(`() => document.documentElement.dataset.mode === 'auto'`)
	p.MustElement(".shortcuts #editorAppearance").MustClick()
	p.MustElement("#focusMode").MustClick()
	p.MustElement("#workspaceTheme").MustWaitVisible().MustSelect("Pocket")
	if !p.MustEval(`() => document.documentElement.dataset.workspace === 'pocket' &&
		getComputedStyle(document.body).colorScheme === 'light' && document.documentElement.scrollWidth <= innerWidth`).Bool() {
		t.Fatal("switching themes in mobile focus mode lost the appearance or overflowed")
	}
	p.MustElement("#focusBar #widgets").MustClick()
	p.MustElement("#toggleHedgewitch").MustClick()
	const paper = `getComputedStyle(document.querySelector('#widgetDock aside')).backgroundColor`
	p.MustWait(`() => !document.querySelector('#widgetDock aside').hidden`)
	day := p.MustEval(`() => ` + paper).Str()
	p.MustElement("#focusBar #editorAppearance").MustClick()
	p.MustWait(`day => document.documentElement.dataset.mode === 'dark' && `+paper+` !== day`, day)
	p.MustElement("#focusBar #editorAppearance").MustClick()
	p.MustWait(`() => document.documentElement.dataset.mode === 'auto' && document.documentElement.classList.contains('dark')`)
	device("light")
	p.MustWait(`day => !document.documentElement.classList.contains('dark') && `+paper+` === day`, day)
	p.MustElement("#focusMode").MustClick()
	p.MustElement(".shortcuts #editorAppearance").MustClick()
	p.MustElement(".shortcuts #editorAppearance").MustClick()
	p.MustNavigate(app + "/dashboard/settings#workspace").MustWaitLoad()
	if got := p.MustElement("#mode").MustProperty("value").Str(); got != "dark" {
		t.Fatalf("workspace settings did not reflect the editor choice: %s", got)
	}
}

func TestWikiCompletionInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustEval(`async () => {
		for (const [title, aliases] of [['Moonlight', 'Moonbeam'], ['Moon', 'Luna'], ['Blue moon', '']]) {
			const res = await fetch('/dashboard/entry/' + crypto.randomUUID(), {
				method:'POST', headers:{'X-CSRF-Token':document.querySelector('meta[name=csrf-token]').content},
				body:new URLSearchParams({action:'save', version:'0', type:'post', title, aliases})
			});
			if (!res.ok) throw Error(await res.text());
		}
	}`)
	p.MustNavigate(app + "/dashboard/entry/new")
	body := p.MustElement("#paper textarea")
	body.MustInput("See [[moon")
	menu := p.MustElement("#wikiSuggestions").MustWaitVisible()
	if !menu.MustEval(`function() {
		return this.childElementCount === 3 && this.firstChild.firstChild.textContent === 'Moon' &&
			this.children[1].firstChild.textContent === 'Moonlight' && this.innerText.includes('Draft');
	}`).Bool() {
		t.Fatal("expected one result per draft, ranked exact, prefix, substring")
	}
	p.Keyboard.MustType(input.ArrowDown, input.Enter)
	if body.MustProperty("value").Str() != "See [[Moonlight]]" {
		t.Fatal("keyboard completion did not insert the selected link")
	}
	body.MustSelectAllText().MustInput("See [[#rise|the sky]] tonight")
	body.MustEval(`function(){this.setSelectionRange(6, 6)}`)
	p.MustInsertText("lun")
	menu.MustWaitVisible()
	p.Keyboard.MustType(input.Tab)
	if body.MustProperty("value").Str() != "See [[Luna#rise|the sky]] tonight" {
		t.Fatal("completing an alias damaged the heading, label or surrounding text")
	}
	body.MustSelectAllText().MustInput("[[mo")
	menu.MustWaitVisible()
	p.Keyboard.MustType(input.Escape)
	menu.MustWaitInvisible()
	p.MustInsertText("o")
	menu.MustWaitVisible()
	p.Keyboard.MustType(input.Home)
	menu.MustWaitInvisible()
	body.MustSelectAllText().MustInput("`[[mo")
	if !menu.MustProperty("hidden").Bool() {
		t.Fatal("offered completion inside inline code")
	}
}

func TestOfflineWikiCompletionInBrowser(t *testing.T) {
	p, app, disconnect := offlineBrowser(t)
	p.MustSetViewport(390, 420, 1, true)
	disconnect(true)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#title").MustInput("Night train")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved locally'`)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#focusMode").MustClick()
	body := p.MustElement("#paper textarea")
	body.MustEval(`function(){this.addEventListener('blur', () => window.lostFocus = true)}`)
	body.MustInput("See [[nig")
	option := p.MustElement("#wikiSuggestions [role=option]").MustWaitVisible()
	option.MustTap()
	if !body.MustEval(`function(){
		return document.activeElement === this && !window.lostFocus && this.value === 'See [[Night train]]' &&
			this.selectionStart === this.value.length && document.querySelector('#wikiSuggestions').hidden;
	}`).Bool() {
		t.Fatal("touch completion should preserve focus and place the caret after the link")
	}
}

func TestDraftWikiLinksInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#title").MustInput("Hello from Kitty")
	p.MustElement("#paper textarea").MustInput("[[Hello from Kitty]]")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	id := p.MustElement("#writer").MustAttribute("data-id")
	if !p.MustEval(`() => document.querySelector('#wikiWarning').hidden && !document.querySelector('.wiki-missing')`).Bool() {
		t.Fatal("autosave still marks a draft's self-link as missing")
	}
	p.MustNavigate(app + "/dashboard").MustWaitLoad()
	if p.MustHas(".unwritten") {
		t.Fatal("self-link offered to create a duplicate draft")
	}
	p.MustNavigate(app + "/dashboard/entry/new?title=hello+from+kitty").MustWaitLoad()
	if p.MustInfo().URL != app+"/dashboard/entry/"+*id {
		t.Fatal("an old unresolved link did not reopen the existing draft")
	}
	p.MustNavigate(app + "/dashboard/entry/new")
	p.MustElement("#paper textarea").MustInput("[[Hello from Kitty|read]] [[Missing]]")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	other := p.MustElement("#writer").MustAttribute("data-id")
	p.MustNavigate(app + "/dashboard/preview/" + *other).MustWaitLoad()
	// The sandboxed preview can't run Rod's animation-frame click helper.
	point := p.MustElementR("article a", "^read$").MustShape().OnePointInside()
	p.Mouse.MustMoveTo(point.X, point.Y).MustClick("left")
	p.MustElement("#writer")
	if p.MustInfo().URL != app+"/dashboard/entry/"+*id {
		t.Fatal("preview link did not open the matching draft")
	}
	p.MustNavigate(app + "/dashboard").MustWaitLoad()
	if !p.MustEval(`() => document.querySelectorAll('.unwritten a').length === 1 &&
		document.querySelector('.unwritten a').textContent.trim() === 'Missing' && document.querySelectorAll('.entry-title').length === 2`).Bool() {
		t.Fatal("expected only the genuinely missing entry to offer creation")
	}
}

func TestWritingInBrowser(t *testing.T) {
	p, app, origin := writingBrowser(t)
	p.MustElement(`a[href="/dashboard/entry/new"]`).MustClick()
	p.MustSetViewport(390, 844, 1, true)
	textarea := p.MustElement("#paper textarea")
	textarea.MustInput("**popcorn**")
	textarea.MustEval(`function(){this.setSelectionRange(9,9)}`)
	p.MustEval(`() => document.querySelector('#paper textarea').dispatchEvent(new KeyboardEvent('keydown',{key:'b',ctrlKey:true,bubbles:true,cancelable:true}))`)
	if !p.MustEval(`() => {const e=document.querySelector('#paper textarea');return e.selectionStart===11 && e.value==='**popcorn**'}`).Bool() {
		t.Fatal("Ctrl+B should exit the bold span without changing it")
	}
	textarea.MustSelectAllText()
	p.MustElement("#paper textarea").MustInput("Body before title")
	if p.MustEval(`() => document.documentElement.scrollWidth > innerWidth`).Bool() {
		t.Fatal("editor overflows phone screen")
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustWait(`() => document.querySelector('#body')?.value === 'Body before title'`)
	p.MustElement("#title").MustInput("First")
	p.MustElement(`[data-action="publish"]`).MustClick()
	p.MustWait(`() => !!document.querySelector('[data-action=unpublish]')`)
	live := origin + "/first/"
	if href := p.MustElement(".notice a").MustProperty("href").Str(); href != live {
		t.Fatalf("published entry points to %q, want %q", href, live)
	}
	permalink := origin + "/_/" + p.MustEval(`() => document.querySelector('#writer').dataset.id`).Str() + "/"
	p.MustEval(`() => {
		Object.defineProperty(navigator, 'clipboard', {configurable:true, value:{
			writeText: async text => { window.copied = text; }
		}});
	}`)
	p.MustElement("#copyPermalink").MustClick()
	if got := p.MustEval(`() => window.copied`).Str(); got != permalink {
		t.Fatalf("copied %q, want %q", got, permalink)
	}
	p.MustEval(`() => { Object.defineProperty(navigator, 'clipboard', {value:undefined}); }`)
	p.MustElement("#copyPermalink").MustClick()
	p.MustElement("#permalink").MustWaitVisible()
	if !p.MustEval(`() => {
		const link = document.querySelector('#permalink');
		return link.selectionStart === 0 && link.selectionEnd === link.value.length;
	}`).Bool() {
		t.Fatal("permalink not selected for manual copying")
	}
	p.MustElement("#paper textarea").MustInput("Unpublished change")
	if _, err := exec.LookPath("magick"); err == nil {
		p.MustEval(`async () => {
			const canvas = document.createElement('canvas');
			const blob = await new Promise(resolve => canvas.toBlob(resolve));
			const data = new DataTransfer();
			data.items.add(new File([blob], 'photo.png', {type: 'image/png'}));
			document.querySelector('#paper textarea').dispatchEvent(new ClipboardEvent('paste', {clipboardData:data, bubbles:true, cancelable:true}));
		}`)
		p.MustElement("#alt").MustInput("Photo")
		p.MustElement("#insertFile").MustClick()
		p.MustWait(`() => document.querySelector('#body').value.includes('![Photo](/media/')`)
		wait := p.MustWaitOpen()
		p.MustElement(`[data-action="preview"]`).MustClick()
		preview := wait().Timeout(10 * time.Second)
		preview.MustWait(`() => document.querySelector('article img[alt="Photo"]')?.naturalWidth > 0`)
		if nav := preview.MustElement("nav").MustText(); !strings.Contains(nav, "Private preview") {
			t.Fatal(nav)
		}
		preview.MustClose()
		p.MustActivate()
	}
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	public := p.Browser().MustPage().Timeout(10 * time.Second)
	public.MustNavigate(live)
	if got := public.MustElement("small a[rel=bookmark]").MustProperty("href").Str(); got != permalink {
		t.Fatalf("date points to %q, want %q", got, permalink)
	}
	if got := public.MustElement("article").MustText(); got != "Body before title" {
		t.Fatal(got)
	}
	p.MustActivate().MustNavigate(app + "/dashboard/settings")
	p.MustElement(`input[name=title]`).MustSelectAllText().MustInput("Alice's corner")
	p.MustElement(`form[action="/dashboard/settings"] button`).MustClick()
	p.MustWait(`() => document.querySelector('input[name=title]')?.defaultValue === "Alice's corner"`)
	public.MustActivate().MustReload()
	public.MustWait(`() => document.title.includes("Alice's corner")`)

	p.MustActivate().MustNavigate(app + "/dashboard/settings#snippets")
	p.MustElement(`input[name=lua]`).MustClick()
	p.MustElementR("#snippets summary", "New snippet").MustClick()
	p.MustElement(`#snippets input[name=name]`).MustInput("greet")
	p.MustElement(`textarea[name=code]`).MustInput(`return "Hi " .. args.name`)
	p.MustElement(".lua-editor .lua-keyword")
	p.MustElement("#snippets .primary").MustClick()
	p.MustWait(`() => !!document.querySelector('textarea[name=snippet_greet]')`)
	p.MustNavigate(app + "/dashboard/entry/new")
	source := "**Hello** <%= site.post_count %> `<%= 12 %>`\n<%\n  -- note\n\n  local x = 2*3*4\n  emit(\"<tag>\")\n%>\n```\n<%= 6 %>\n```\n<%%= 5 %>"
	p.MustElement("#paper textarea").MustInput(source)
	p.MustWait(`() => document.querySelectorAll('#paper .lua-delimiter').length === 4`)
	if !p.MustEval(`source => {
		const preview = document.querySelector('#paper .overtype-preview');
		return preview.querySelector('strong') && !preview.querySelector('em, tag, code .lua-number')
			&& preview.querySelector('.lua-helper').textContent === 'site'
			&& preview.querySelector('.lua-comment').textContent === '-- note'
			&& preview.querySelector('.lua-string').textContent === '"<tag>"'
			&& [...preview.children].every(line => line.offsetHeight > 0)
			&& document.querySelector('#paper textarea').value === source;
	}`, source).Bool() {
		t.Fatal("Lua highlighting changed source, line layout or Markdown code examples")
	}

	p.MustElement("#focusMode").MustClick()
	p.MustInsertText("\n[[First#intro|read]] [[Missing|draft]] `[[example]]` \\[[escaped]]\n")
	p.MustEval(`() => {
		const input = document.querySelector('#paper textarea');
		const pos = input.value.indexOf('Missing') + 2;
		input.setSelectionRange(pos, pos);
	}`)
	hint := p.MustElement("#wikiHint").MustWaitVisible()
	if !strings.Contains(hint.MustText(), "Missing") || !p.MustEval(`() => {
		const links = document.querySelectorAll('#paper .wiki-link');
		return links.length === 2 && links[0].textContent === '[[First#intro|read]]'
			&& !links[0].classList.contains('wiki-missing') && getComputedStyle(links[1]).textDecorationStyle === 'wavy';
	}`).Bool() {
		t.Fatal("expected only the missing wiki link to be flagged")
	}
	p.MustEval(`() => {
		const input = document.querySelector('#paper textarea');
		input.setSelectionRange(input.value.length, input.value.length);
	}`)
	hint.MustWaitInvisible()
	p.MustInsertText("\n" + strings.Repeat("A long paragraph that wraps onto another line. ", 50))
	p.Keyboard.MustType(input.KeyA)
	p.MustWaitIdle()
	if !p.MustEval(`() => {
		const line = document.querySelector('#paper .overtype-preview').lastElementChild;
		const bottom = line.getBoundingClientRect().bottom;
		return bottom > 0 && bottom + parseFloat(getComputedStyle(line).lineHeight) < innerHeight;
	}`).Bool() {
		t.Fatal("focus mode should leave space below the active line")
	}
}
