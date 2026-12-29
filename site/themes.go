package site

import (
	"bytes"
	_ "embed"
	"errors"
	"html/template"
	"kitty/database"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

type theme struct {
	ID, Name string
	CSS      template.CSS
}

//go:embed themes/receipt.css
var receiptCSS template.CSS

//go:embed themes/transit.css
var transitCSS template.CSS

//go:embed themes/dusk.css
var duskCSS template.CSS

//go:embed themes/poster.css
var posterCSS template.CSS

// The gallery and the standalone builder use the very same styles.
var themes = []theme{
	{"paper", "Paper", ""},
	{"garden", "Garden", `:root{color-scheme:light;--paper:#eff5e8;--ink:#153e32;--accent:#9b422a;--muted:#436651;--rule:#b5c6ad}h1{font-style:italic}nav{border-bottom:3px double var(--rule)}blockquote{border-color:var(--accent)}`},
	{"midnight", "Midnight", `:root{color-scheme:dark;--paper:#111928;--ink:#e8f0fa;--accent:#85e3d4;--muted:#b0bdd0;--rule:#34445c}body,nav a:first-child{font-family:system-ui,sans-serif}h1{font-weight:750;letter-spacing:-.055em}`},
	{"coral", "Coral", `:root{color-scheme:light;--paper:#fff0e8;--ink:#4f2031;--accent:#af2d37;--muted:#804651;--rule:#daad9d}nav{border-top:6px solid var(--accent);padding-top:1rem}h1{font-weight:bold;color:var(--accent)}body{font-family:system-ui,sans-serif}`},
	{"terminal", "Terminal", `:root{color-scheme:dark;--paper:#14221d;--ink:#e2fada;--accent:#bcf084;--muted:#abc3b3;--rule:#637667}body,nav,nav a:first-child,small,.tag,footer{font-family:monospace}nav{border-bottom-style:dashed}h1{font-size:2em}h1:before{content:"> ";color:var(--accent)}`},
	{"folio", "Folio", `:root{color-scheme:light;--paper:white;--ink:#141415;--accent:#1945bf;--muted:#525255;--rule:#242426}nav a:first-child{font-style:italic}nav{border-bottom:2px solid}h1{font-size:clamp(2.6rem,7vw,4.6rem);letter-spacing:-.06em}main>ul a{text-decoration:underline}`},
	{"receipt", "Receipt", receiptCSS},
	{"transit", "Transit", transitCSS},
	{"dusk", "Dusk", duskCSS},
	{"poster", "Poster", posterCSS},
}

var fonts = map[string]string{"serif": "Georgia,serif", "sans": "system-ui,sans-serif", "mono": "monospace"}
var widths = map[string]string{"narrow": "54ch", "wide": "84ch"}
var layouts = map[string]string{
	"centered": `h1,header,main>small{text-align:center}main>small{display:block}nav{justify-content:center}nav a:first-child{width:100%;margin:0;text-align:center}`,
	"sidebar":  `@media(min-width:960px){body{padding-left:17rem;position:relative}body>nav{position:absolute;left:2rem;width:12rem;flex-direction:column;align-items:start;border:0}}`,
}

func appearance(src database.Source) (template.CSS, error) {
	id := src.Theme
	if id == "" {
		id = "paper"
	}
	idx := slices.IndexFunc(themes, func(t theme) bool { return t.ID == id })
	if idx < 0 || src.Font != "" && fonts[src.Font] == "" || src.Width != "" && widths[src.Width] == "" || src.Layout != "" && layouts[src.Layout] == "" {
		return "", errors.New("unknown theme or appearance option")
	}
	css := string(themes[idx].CSS) + layouts[src.Layout]
	if src.Font != "" {
		css += "body{font-family:" + fonts[src.Font] + "}"
	}
	if src.Width != "" {
		css += "body{max-width:" + widths[src.Width] + "}"
	}
	return template.CSS(css + "\n" + sanitizeCustomCSS(src.CSS)), nil
}

func updateAppearance(r *http.Request, src *database.Source) error {
	if !r.PostForm.Has("theme") {
		return nil
	}
	src.Theme, src.Layout, src.Width, src.Font = r.FormValue("theme"), r.FormValue("layout"), r.FormValue("width"), r.FormValue("font")
	src.Nav = r.PostForm["nav"]
	for _, id := range src.Nav {
		if e := src.Entries[id]; e == nil || e.Live == nil || e.Live.Unlisted {
			return errors.New("choose published, listed navigation links")
		}
	}
	_, err := appearance(*src)
	return err
}

func themePreview(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	src := database.Source{Theme: chi.URLParam(r, "theme")}
	if r.Method == "POST" {
		src.Theme, src.Layout, src.Width, src.Font, src.CSS = r.FormValue("theme"), r.FormValue("layout"), r.FormValue("width"), r.FormValue("font"), r.FormValue("css")
	}
	css, err := appearance(src)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	renderSample(w, page{Site: s.Source.Title, Language: "en", Title: "A Sunday in May", Date: "18 May", Words: 25, Body: `<p>The jasmine is flowering again. I brought a notebook to the park and found a seat beneath the trees.</p><blockquote>Small things worth remembering.</blockquote>`, Tags: []string{"notebook", "spring"}, CSS: css, Preview: true})
}

func Demo(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		RenderTemplate(w, r, "demo", themes)
		return
	}
	css, err := appearance(database.Source{Theme: r.FormValue("theme")})
	body := r.FormValue("body")
	if err != nil || len(body) > 32<<10 {
		http.Error(w, "Choose a theme and a sample under 32 KiB", 400)
		return
	}
	var html bytes.Buffer
	if err := goldmark.New(goldmark.WithExtensions(extension.GFM)).Convert([]byte(body), &html); err != nil {
		http.Error(w, "Cannot render sample", 400)
		return
	}
	renderSample(w, page{Site: "Field notes", Title: r.FormValue("title"), Language: "en", Date: "18 May", Words: len(strings.Fields(body)), Body: template.HTML(html.String()), CSS: css, Preview: true})
}

func renderSample(w http.ResponseWriter, p page) {
	var b bytes.Buffer
	if err := publicTemplate.Execute(&b, p); err != nil {
		http.Error(w, "Cannot preview theme", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write(b.Bytes())
}
