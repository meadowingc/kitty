package site

import (
	"kitty/database"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// Use the Markdown parser's source offsets, including nested fences and
// multi-line code spans, rather than guessing where code ends.
func protectedText(body string) []bool {
	protected := make([]bool, len(body))
	doc := goldmark.DefaultParser().Parse(text.NewReader([]byte(body)))
	mark := func(seg text.Segment) {
		for i := seg.Start; i < seg.Stop; i++ {
			protected[i] = true
		}
	}
	_ = ast.Walk(doc, func(n ast.Node, enter bool) (ast.WalkStatus, error) {
		if !enter {
			return ast.WalkContinue, nil
		}
		switch node := n.(type) {
		case *ast.CodeBlock, *ast.FencedCodeBlock:
			for i := 0; i < n.Lines().Len(); i++ {
				mark(n.Lines().At(i))
			}
			if f, ok := node.(*ast.FencedCodeBlock); ok && f.Info != nil {
				mark(f.Info.Segment)
			}
		case *ast.Text:
			if _, ok := n.Parent().(*ast.CodeSpan); ok {
				mark(node.Segment)
			}
		}
		return ast.WalkContinue, nil
	})
	return protected
}

type wikiIndex map[string]string

func unresolved(src database.Source, r *database.Revision, idx wikiIndex) []string {
	names := map[string]bool{}
	transformWiki(r.Body, func(name, _, _ string) string {
		if target := src.Entries[idx.resolve(r, name)]; target == nil || target.Live == nil || target.Live.Unlisted {
			names[name] = true
		}
		return ""
	})
	return sortedKeys(names)
}

func wikiKey(name string) string { return strings.ToLower(strings.Trim(strings.TrimSpace(name), "/")) }

func indexWiki(src database.Source) wikiIndex {
	idx := wikiIndex{}
	for id, e := range src.Entries {
		if e.Live == nil || e.Live.Unlisted {
			continue
		}
		for _, name := range append([]string{e.Live.Path, e.Live.Title}, e.Live.Aliases...) {
			k := wikiKey(name)
			if other, ok := idx[k]; ok && other != id {
				idx[k] = ""
			} else if k != "" {
				idx[k] = id
			}
		}
	}
	return idx
}

var wikiPattern = regexp.MustCompile(`\[\[([^\[\]\n|#]+)(#[^|\]\n]*)?(\|[^\]\n]+)?\]\]`)
var markdownEscape = strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`, "*", `\*`, "_", `\_`, "<", `\<`, ">", `\>`, "`", "\\`")

func transformWiki(body string, fn func(name, fragment, label string) string) string {
	if !strings.Contains(body, "[[") {
		return body
	}
	protected := protectedText(body)
	var out strings.Builder
	start := 0
	for _, m := range wikiPattern.FindAllStringSubmatchIndex(body, -1) {
		if protected[m[0]] || m[0] > 0 && body[m[0]-1] == '\\' {
			continue
		}
		part := func(n int) string {
			if m[n] < 0 {
				return ""
			}
			return body[m[n]:m[n+1]]
		}
		out.WriteString(body[start:m[0]])
		out.WriteString(fn(part(2), part(4), part(6)))
		start = m[1]
	}
	out.WriteString(body[start:])
	return out.String()
}

func (idx wikiIndex) resolve(r *database.Revision, name string) string {
	key := wikiKey(name)
	if id := r.Wiki[key]; id != "" {
		return id
	}
	return idx[key]
}

func (idx wikiIndex) render(src database.Source, r *database.Revision, preview bool) string {
	return transformWiki(r.Body, func(name, fragment, label string) string {
		if label == "" {
			label = name
		} else {
			label = label[1:]
		}
		label = markdownEscape.Replace(label)
		target := src.Entries[idx.resolve(r, name)]
		if target == nil || target.Live == nil || target.Live.Unlisted {
			if preview {
				return "[" + label + "](/dashboard/entry/new?title=" + url.QueryEscape(strings.TrimSpace(name)) + ` "No unique published match. Start a new entry.")`
			}
			return label
		}
		if fragment != "" {
			fragment = "#" + url.PathEscape(strings.ReplaceAll(strings.ToLower(fragment[1:]), " ", "-"))
		}
		return "[" + label + "](/" + target.Live.Path + "/" + fragment + ")"
	})
}

func (idx wikiIndex) bind(r, old *database.Revision) {
	links := map[string]string{}
	transformWiki(r.Body, func(name, _, _ string) string {
		key := wikiKey(name)
		id := idx[key]
		if old != nil {
			id = idx.resolve(old, name)
		}
		if id != "" {
			links[key] = id
		}
		return ""
	})
	r.Wiki = links
}

func promote(src *database.Source, id string, scheduled bool, now time.Time) error {
	if src.Entries[id] == nil {
		return src.Promote(id, scheduled, now)
	}
	before := indexWiki(*src)
	old := src.Entries[id].Live
	if err := src.Promote(id, scheduled, now); err != nil {
		return err
	}
	live := src.Entries[id].Live
	after := indexWiki(*src)
	for _, e := range src.Entries {
		changed := false
		for _, r := range []*database.Revision{e.Live, e.Draft, e.Scheduled} {
			if r == nil || !strings.Contains(r.Body, "[[") {
				continue
			}
			if old != nil && !live.Unlisted && !src.DisableRename && (old.Title != live.Title || old.Path != live.Path) {
				body := transformWiki(r.Body, func(name, fragment, label string) string {
					if before.resolve(r, name) == id {
						switch wikiKey(name) {
						case wikiKey(old.Title):
							name = live.Title
						case wikiKey(old.Path):
							name = live.Path
						}
						if after[wikiKey(name)] != id || strings.ContainsAny(name, "[]|#\n") {
							name = live.Path
						}
					}
					return "[[" + name + fragment + label + "]]"
				})
				if body != r.Body {
					changed = true
					r.Body = body
				}
			}
			after.bind(r, r)
		}
		if changed && e != src.Entries[id] {
			e.Version++
		}
	}
	return nil
}
