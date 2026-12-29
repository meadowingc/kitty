//go:build !release

package main

import (
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
)

// Use the actual router, host dispatch and CSRF middleware, not a parallel
// test-only implementation. The browser resolves *.localhost on loopback.
func TestWritingInBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("headless browser")
	}
	testDatabase(t)
	t.Setenv("CSRF_AUTH_KEY", "browser-test-key-for-ephemeral-users")
	t.Setenv("KITTY_INVITE", "")
	t.Setenv("KITTY_SITE_SUFFIX", "localhost")
	t.Setenv("KITTY_UPLOADS", "1")
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	port := strings.Split(srv.Listener.Addr().String(), ":")[1]
	app := "http://localhost:" + port
	t.Setenv("KITTY_APP_URL", app)
	srv.Config.Handler = initRouter()
	srv.Start()
	l := launcher.New().Headless(true)
	browser := rod.New().ControlURL(l.MustLaunch()).MustConnect()
	defer browser.MustClose()
	p := browser.MustPage().Timeout(25 * time.Second)
	p.MustNavigate(app + "/signup")
	p.MustElement("#username").MustInput("alice")
	p.MustElement("#password").MustInput("hello-browser")
	p.MustElement("button[type=submit]").MustClick()
	p.MustElement(`a[href="/dashboard/entry/new"]`).MustClick()
	p.MustSetViewport(390, 844, 1, true)
	input := p.MustElement("#paper textarea")
	input.MustInput("**popcorn**")
	input.MustEval(`function(){this.setSelectionRange(9,9)}`)
	p.MustEval(`() => document.querySelector('#paper textarea').dispatchEvent(new KeyboardEvent('keydown',{key:'b',ctrlKey:true,bubbles:true,cancelable:true}))`)
	if !p.MustEval(`() => {const e=document.querySelector('#paper textarea');return e.selectionStart===11 && e.value==='**popcorn**'}`).Bool() {
		t.Fatal("Ctrl+B should exit the bold span without changing it")
	}
	input.MustSelectAllText()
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
	live := "http://alice.localhost:" + port + "/first/"
	if href := p.MustElement(".notice a").MustProperty("href").Str(); href != live {
		t.Fatalf("published entry points to %q, want %q", href, live)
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
	public := browser.MustPage().Timeout(10 * time.Second)
	public.MustNavigate(live)
	if got := public.MustElement("article").MustText(); got != "Body before title" {
		t.Fatal(got)
	}
	p.MustActivate().MustNavigate(app + "/dashboard/settings")
	p.MustElement(`input[name=title]`).MustSelectAllText().MustInput("Alice's corner")
	p.MustElement(`form[action="/dashboard/settings"] button`).MustClick()
	p.MustWait(`() => document.querySelector('input[name=title]')?.defaultValue === "Alice's corner"`)
	public.MustActivate().MustReload()
	public.MustWait(`() => document.title.includes("Alice's corner")`)
}
