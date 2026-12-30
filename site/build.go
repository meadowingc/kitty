package site

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"fmt"
	"html"
	"html/template"
	"kitty/database"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	gmtext "git.sr.ht/~kota/goldmark-gemtext"
	"github.com/gosimple/slug"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"gorm.io/gorm"
)

//go:embed public.html
var publicLayout string
var publicTemplate = template.Must(template.New("public").Funcs(template.FuncMap{"slug": slug.Make}).Parse(publicLayout))

type link struct{ URL, Title string }
type entryRef struct{ origin, id string }
type references map[entryRef][]link
type referenceTarget struct {
	entryRef
	localOnly bool
}
type referenceTargets map[string]referenceTarget

type page struct {
	Site, URL, Title, Language, Date, Image, Description string
	Permalink                                            string
	CSS                                                  template.CSS
	Header, Body                                         template.HTML
	Words                                                int
	Tags                                                 []string
	Links, Backlinks                                     []link
	Nav                                                  []link
	Newer, Older                                         string
	Redirect                                             string
	Preview                                              bool
	Script, Search                                       bool
	SearchTerms                                          map[string]string
	Data                                                 template.JS
	Related                                              []link
}

func permalink(id string) string { return "/_/" + id + "/" }

func listed(src database.Source) []*database.Revision {
	var rows []*database.Revision
	for _, e := range src.Entries {
		if e.Live != nil && !e.Live.Unlisted {
			rows = append(rows, e.Live)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Published.Equal(rows[j].Published) {
			return rows[i].ID < rows[j].ID
		}
		return rows[i].Published.After(rows[j].Published)
	})
	return rows
}

// Register all addresses before scanning links so publication order doesn't matter.
func (targets referenceTargets) add(src database.Source, origin, short string) {
	if !src.Backlinks {
		return
	}
	canonical := strings.ToLower(origin)
	short = strings.ToLower(short)
	register := func(path, id string) {
		e := src.Entries[id]
		if e == nil || e.Live == nil || e.Live.Unlisted {
			return
		}
		target := referenceTarget{entryRef{origin, id}, src.LocalBacklinksOnly}
		targets[canonical+"/"+path] = target
		if short != canonical {
			targets[short+"/"+path] = target
		}
	}
	for id, e := range src.Entries {
		if e.Live != nil {
			register(e.Live.Path, id)
			register(strings.Trim(permalink(id), "/"), id)
		}
	}
	for path, id := range src.Redirects {
		register(path, id)
	}
}

func localReferences(src database.Source, origin, short string) references {
	targets := referenceTargets{}
	targets.add(src, origin, short)
	return targets.collect(src, origin)
}

func (targets referenceTargets) collect(src database.Source, origin string) references {
	index := references{}
	wiki := indexWiki(src)
	for _, r := range listed(src) {
		from := origin + "/" + r.Path + "/"
		base, _ := url.Parse(from)
		doc := goldmark.DefaultParser().Parse(text.NewReader([]byte(wiki.render(src, r, false))))
		seen := map[entryRef]bool{{origin, r.ID}: true}
		_ = ast.Walk(doc, func(n ast.Node, enter bool) (ast.WalkStatus, error) {
			if l, ok := n.(*ast.Link); ok && enter {
				to, err := base.Parse(string(l.Destination))
				if err == nil {
					address := to.Scheme + "://" + strings.ToLower(to.Host) + strings.TrimSuffix(to.Path, "/")
					target, ok := targets[address]
					if ok && (!target.localOnly || target.origin == origin) && !seen[target.entryRef] {
						index[target.entryRef] = append(index[target.entryRef], link{from, r.Title})
						seen[target.entryRef] = true
					}
				}
			}
			return ast.WalkContinue, nil
		})
	}
	return index
}

type feedItem struct {
	Title string `xml:"title"`
	URL   string `xml:"link"`
	ID    string `xml:"guid"`
	Date  string `xml:"pubDate"`
	Body  string `xml:"description"`
}
type rss struct {
	XMLName     xml.Name   `xml:"rss"`
	Version     string     `xml:"version,attr"`
	Title       string     `xml:"channel>title"`
	URL         string     `xml:"channel>link"`
	Description string     `xml:"channel>description"`
	Items       []feedItem `xml:"channel>item"`
}

func build(src database.Source, media Tree, origin string, refs references) (Tree, error) {
	return renderSite(src, media, origin, refs, "")
}

func renderSite(src database.Source, media Tree, origin string, refs references, previewID string) (Tree, error) {
	preview := previewID != ""
	out := Tree{}
	rows := listed(src)
	idx := indexWiki(src)
	bodies := map[string]string{}
	var previewBody string
	scriptData := map[string]template.JS{}
	if src.JavaScript && !preview && src.Script != "" {
		out["html/assets/site.js"] = []byte(src.Script)
	}
	if src.Lua {
		if err := validateSnippets(src); err != nil {
			return nil, err
		}
	}
	budget := 16 << 20
	deadline := time.Now().Add(3 * time.Second)
	for _, id := range sortedKeys(src.Entries) {
		r := src.Entries[id].Live
		if r == nil {
			continue
		}
		copy := *r
		if layout := src.Types[r.Type].Layout; layout != "" {
			copy.Body = strings.Replace(layout, "{{content}}", r.Body, 1)
		}
		if src.Lua && strings.Contains(copy.Body, "<%") {
			if time.Now().After(deadline) || budget <= 0 {
				return nil, fmt.Errorf("site template budget exceeded at %s", r.Path)
			}
			body, data, err := expandLua(src, rows, r, copy.Body)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", r.Title, err)
			}
			budget -= len(body) + len(data)
			if budget < 0 {
				return nil, fmt.Errorf("site template output exceeded 16 MiB at %s", r.Path)
			}
			copy.Body = body
			scriptData[id] = data
		}
		// Field values are plain data, not Lua or wiki link source.
		summary := fieldSummary(src.Types[r.Type], r.Fields)
		bodies[id] = summary + idx.render(src, &copy, false)
		if preview && id == previewID {
			// Keep editor-only links out of the Gemini preview and feeds.
			previewBody = summary + idx.render(src, &copy, true)
		}
	}
	markdown := goldmark.New(goldmark.WithExtensions(extension.GFM, extension.Footnote), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	gem := goldmark.New(goldmark.WithRenderer(gmtext.New()))
	render := func(body, base string) (template.HTML, error) {
		raw := []byte(body)
		doc := markdown.Parser().Parse(text.NewReader(raw))
		root, _ := url.Parse(origin + base)
		err := ast.Walk(doc, func(n ast.Node, enter bool) (ast.WalkStatus, error) {
			if !enter {
				return ast.WalkContinue, nil
			}
			var dest *[]byte
			switch l := n.(type) {
			case *ast.Link:
				dest = &l.Destination
			case *ast.Image:
				dest = &l.Destination
			default:
				return ast.WalkContinue, nil
			}
			u, err := root.Parse(string(*dest))
			if err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				if u.Scheme+"://"+u.Host == origin {
					includeMedia(out, media, u.Path)
				}
				if base != "" {
					*dest = []byte(u.String())
				}
			}
			return ast.WalkContinue, nil
		})
		if err != nil {
			return "", err
		}
		var b bytes.Buffer
		err = markdown.Renderer().Render(&b, raw, doc)
		return template.HTML(b.String()), err
	}
	header, err := render(src.Header, "")
	if err != nil {
		return nil, err
	}
	var sitemap strings.Builder
	css, err := appearance(src)
	if err != nil {
		return nil, err
	}
	var nav []link
	for _, id := range src.Nav {
		if e := src.Entries[id]; e != nil && e.Live != nil && !e.Live.Unlisted {
			nav = append(nav, link{"/" + e.Live.Path + "/", e.Live.Title})
		}
	}
	sitemap.WriteString(xml.Header + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	write := func(path string, p page, body string, include bool) error {
		p.Preview = preview
		p.Script = !preview && src.JavaScript && src.Script != ""
		p.Nav = nav
		p.Site = src.Title
		p.Header = header
		p.CSS = css
		if p.Language == "" {
			p.Language = "en"
		}
		p.URL = origin + "/" + path
		if p.Redirect != "" {
			p.URL = origin + p.Redirect
		}
		var html, gemtext bytes.Buffer
		if err := publicTemplate.Execute(&html, p); err != nil {
			return err
		}
		fmt.Fprintf(&gemtext, "# %s\n\n", strings.Join(strings.Fields(p.Title), " "))
		if err := gem.Convert([]byte(body), &gemtext); err != nil {
			return err
		}
		for _, group := range [][]link{p.Links, p.Backlinks, p.Related, p.Nav} {
			for _, l := range group {
				fmt.Fprintf(&gemtext, "\n=> %s %s", l.URL, strings.Join(strings.Fields(l.Title), " "))
			}
		}
		if p.Newer != "" {
			fmt.Fprintf(&gemtext, "\n=> %s Newer entries", p.Newer)
		}
		if p.Older != "" {
			fmt.Fprintf(&gemtext, "\n=> %s Older entries", p.Older)
		}
		gemtext.WriteString("\n\n=> / Home\n=> /archive/ Archive\n")
		out["html/"+path+"index.html"] = html.Bytes()
		out["gemini/"+path+"index.gmi"] = gemtext.Bytes()
		if include {
			sitemap.WriteString("<url><loc>")
			if err := xml.EscapeText(&sitemap, []byte(p.URL)); err != nil {
				return err
			}
			sitemap.WriteString("</loc></url>")
		}
		return nil
	}
	feed := rss{Version: "2.0", Title: src.Title, URL: origin + "/", Description: src.Title}
	var archive []link
	tags := map[string][]link{}
	var searchable []link
	terms := map[string]string{}
	for _, r := range rows {
		item := link{"/" + r.Path + "/", r.Title}
		if src.Types[r.Type].Search {
			searchable = append(searchable, item)
			raw := []byte(bodies[r.ID])
			doc := markdown.Parser().Parse(text.NewReader(raw))
			var words strings.Builder
			words.WriteString(strings.Join(r.Tags, " "))
			_ = ast.Walk(doc, func(n ast.Node, enter bool) (ast.WalkStatus, error) {
				if node, ok := n.(*ast.Text); ok && enter {
					words.WriteByte(' ')
					words.Write(node.Segment.Value(raw))
				}
				return ast.WalkContinue, nil
			})
			terms[item.URL] = words.String()
		}
		if src.Types[r.Type].Archive {
			archive = append(archive, item)
		}
		for _, tag := range r.Tags {
			if key := slug.Make(tag); key != "" {
				tags[key] = append(tags[key], item)
			}
		}
		if src.Types[r.Type].Feed {
			description := html.EscapeString(r.Description)
			if !src.FeedSummary {
				body, err := render(bodies[r.ID], item.URL)
				if err != nil {
					return nil, err
				}
				description = string(body)
			}
			feed.Items = append(feed.Items, feedItem{r.Title, origin + item.URL, origin + item.URL, r.Published.UTC().Format(time.RFC1123Z), description})
		}
	}
	feedXML, err := xml.Marshal(feed)
	if err != nil {
		return nil, err
	}
	out["html/feed.xml"] = append([]byte(xml.Header), feedXML...)
	if err := write("search/", page{Title: "Search", Links: searchable, Search: true, SearchTerms: terms}, "", false); err != nil {
		return nil, err
	}
	const pageSize = 50
	for start := 0; start < max(1, len(archive)); start += pageSize {
		number := start/pageSize + 1
		end := min(start+pageSize, len(archive))
		p := page{Title: "Archive", Links: archive[start:end]}
		if number > 1 {
			p.Newer = "/" + archivePath(number-1)
		}
		if end < len(archive) {
			p.Older = "/" + archivePath(number+1)
		}
		if err := write(archivePath(number), p, "", true); err != nil {
			return nil, err
		}
	}
	for _, tag := range sortedKeys(tags) {
		if err := write("tags/"+tag+"/", page{Title: "#" + tag, Links: tags[tag]}, "", true); err != nil {
			return nil, err
		}
	}
	home := page{Title: src.Title, Links: archive[:min(10, len(archive))]}
	homeBody := ""
	for _, id := range sortedKeys(src.Entries) {
		r := src.Entries[id].Live
		if r == nil {
			continue
		}
		markdownBody := bodies[id]
		if preview && id == previewID {
			markdownBody = previewBody
		}
		body, err := render(markdownBody, "")
		if err != nil {
			return nil, err
		}
		p := page{Title: r.Title, Body: body, Tags: r.Tags, Language: r.Language, Description: r.Description, Image: r.Image, Words: wordCount(r.Body), Data: scriptData[id]}
		seen := map[string]bool{}
		for _, tag := range r.Tags {
			for _, other := range tags[slug.Make(tag)] {
				if len(p.Related) == 3 {
					break
				}
				if other.URL != "/"+r.Path+"/" && !seen[other.URL] {
					p.Related = append(p.Related, other)
					seen[other.URL] = true
				}
			}
		}
		if p.Image != "" {
			base, _ := url.Parse(origin + "/" + r.Path + "/")
			if u, err := base.Parse(p.Image); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				p.Image = u.String()
				if u.Scheme+"://"+u.Host == origin {
					includeMedia(out, media, u.Path)
				}
			} else {
				p.Image = ""
			}
		}
		if src.Types[r.Type].Archive {
			p.Date = r.Published.Format("02 Jan 2006")
		}
		if !preview {
			p.Permalink = permalink(id)
			to := "/" + r.Path + "/"
			if err := write(p.Permalink[1:], page{Title: "Moved", Redirect: to, Links: []link{{to, r.Title}}}, "", false); err != nil {
				return nil, err
			}
		}
		if src.Backlinks && !r.Unlisted {
			p.Backlinks = refs[entryRef{origin, r.ID}]
		}
		if err := write(r.Path+"/", p, bodies[id], !r.Unlisted); err != nil {
			return nil, err
		}
		if id == src.Home && !r.Unlisted {
			home = p
			homeBody = bodies[id]
		}
	}
	if err := write("", home, homeBody, true); err != nil {
		return nil, err
	}
	for old, id := range src.Redirects {
		if e := src.Entries[id]; e != nil && e.Live != nil && !e.Live.Unlisted {
			to := "/" + e.Live.Path + "/"
			if err := write(old+"/", page{Title: "Moved", Redirect: to, Links: []link{{to, e.Live.Title}}}, "", false); err != nil {
				return nil, err
			}
		}
	}
	out["html/sitemap.xml"] = []byte(sitemap.String() + "</urlset>")
	return out, nil
}

func includeMedia(out, media Tree, path string) {
	if key, ok := strings.CutPrefix(path, "/media/"); ok && media[key] != nil {
		out["html"+path] = media[key]
		out["gemini"+path] = media[key]
	}
}

func archivePath(number int) string {
	if number == 1 {
		return "archive/"
	}
	return fmt.Sprintf("archive/%d/", number)
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// Readers see either the previous generation or all the replacement files.
// Called inside the same transaction as the live revision change.
func activate(tx *gorm.DB, s *database.Site) error {
	var sites []database.Site
	if err := database.ActiveSites(tx).Order("id").Find(&sites).Error; err != nil {
		return err
	}
	targets := referenceTargets{}
	var previous database.Site
	for i := range sites {
		other := &sites[i]
		if other.ID == s.ID {
			previous = *other
			*other = *s
		}
		targets.add(other.Source, Origin(other), shortOrigin(other))
	}
	// Rebuild destinations of removed links as well as newly added ones.
	affected := map[string]bool{Origin(s): true}
	for target := range targets.collect(previous.Source, Origin(&previous)) {
		affected[target.origin] = true
	}
	refs := references{}
	for i := range sites {
		other := &sites[i]
		for target, links := range targets.collect(other.Source, Origin(other)) {
			refs[target] = append(refs[target], links...)
			if other.ID == s.ID {
				affected[target.origin] = true
			}
		}
	}
	for i := range sites {
		other := &sites[i]
		origin := Origin(other)
		if !affected[origin] {
			continue
		}
		media, err := loadMedia(tx, other.ID)
		if err != nil {
			return err
		}
		// Removed images may still be waiting for a history snapshot.
		active := Tree{}
		for _, name := range other.Source.Media {
			active[name] = media[name]
		}
		files, err := build(other.Source, active, origin, refs)
		if err != nil {
			return err
		}
		if err := tx.Where("site_id = ?", other.ID).Delete(&database.File{}).Error; err != nil {
			return err
		}
		rows := make([]database.File, 0, len(files))
		for k, v := range files {
			rows = append(rows, database.File{SiteID: other.ID, Name: k, Data: v})
		}
		if err := tx.CreateInBatches(rows, 100).Error; err != nil {
			return err
		}
	}
	return nil
}
