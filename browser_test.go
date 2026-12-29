//go:build !release

package main

import (
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/launcher"
)

// Use the actual router, host dispatch and CSRF middleware, not a parallel
// test-only implementation. The browser resolves *.localhost on loopback.
func writingBrowser(t *testing.T) (*rod.Page, string, string) {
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
	srv.Config.Handler = initRouter()
	srv.Start()
	l := launcher.New().Headless(true)
	browser := rod.New().ControlURL(l.MustLaunch()).MustConnect()
	t.Cleanup(browser.MustClose)
	p := browser.MustPage().Timeout(25 * time.Second)
	p.MustNavigate(app + "/signup")
	p.MustElement("#username").MustInput("alice")
	p.MustElement("#password").MustInput("hello-browser")
	p.MustElement("button[type=submit]").MustClick()
	p.MustElement(".new-entry")
	return p, app, "http://alice.localhost:" + port
}

func TestEntryTypesInBrowser(t *testing.T) {
	p, app, origin := writingBrowser(t)
	p.MustElement(".new-entry summary").MustClick()
	p.MustElement(`a[href="/dashboard/settings#types"]`).MustClick()
	p.MustElement(`[data-starter=book]`).MustClick()
	p.MustElement("#newType .add-field").MustClick()
	p.MustElement("#newType .field-row:last-child input").MustInput("Original language")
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
	p.MustElement(`[name=field_book_author]`).MustInput("Ursula K. Le Guin")
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustReload()
	p.MustElement(`[data-fields=book] summary`).MustClick()
	if got := p.MustElement(`[name=field_book_author]`).MustProperty("value").Str(); got != "Ursula K. Le Guin" {
		t.Fatal("field-only draft lost its author")
	}
	p.MustElement(`[name=field_book_original_language]`).MustInput("English")
	p.MustElement("#title").MustInput("A Wizard of Earthsea")
	p.MustElement("#paper textarea").MustInput("My review")
	p.MustElement("#focusMode").MustClick()
	p.MustElement(`[data-fields=book]`).MustWaitInvisible()
	p.MustElement("#focusMode").MustClick()
	p.MustElement(`[data-action=publish]`).MustClick()
	p.MustElement("#copyPermalink")
	p.MustNavigate(origin + "/books/a-wizard-of-earthsea/")
	got := p.MustElement("article").MustText()
	if !strings.Contains(got, "Author: Ursula K. Le Guin") || !strings.Contains(got, "Original language: English") ||
		strings.Contains(got, "Rating:") || !strings.Contains(got, "My review") {
		t.Fatal(got)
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

func TestWorkspaceInBrowser(t *testing.T) {
	p, app, _ := writingBrowser(t)
	p.MustSetViewport(1200, 800, 1, false)
	if got := p.MustElement("#workspaceTheme").MustProperty("value").Str(); got != "kitty" {
		t.Fatalf("unexpected default workspace %q", got)
	}
	p.MustNavigate(app + "/dashboard/entry/new")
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
	p.MustWait(`() => document.querySelector('#status').textContent === 'Saved'`)
	p.MustNavigate(app + "/dashboard/settings#workspace")
	p.MustElement(`#workspace input[value=terminal]:checked`).MustWaitVisible()
	p.MustElement(`#workspace input[value=kitty]`).MustClick()
	p.MustElement("#mode").MustWaitVisible()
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
