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

type wikiSuggestion struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Path  string   `json:"path,omitempty"`
	Names []string `json:"names"`
	Draft bool     `json:"draft,omitempty"`
}

func wikiSuggestions(src database.Source, live, drafts wikiIndex) []wikiSuggestion {
	var targets []wikiSuggestion
	seen := map[string]bool{}
	add := func(post *database.Revision, index wikiIndex, draft bool) {
		target := wikiSuggestion{ID: post.ID, Title: post.Title, Path: post.Path, Draft: draft}
		for _, label := range append([]string{post.Title, post.Path}, post.Aliases...) {
			key := wikiKey(label)
			if !seen[key] && index[key] == post.ID && !strings.ContainsAny(label, "#|[]\n") {
				target.Names = append(target.Names, label)
				seen[key] = true
			}
		}
		if len(target.Names) > 0 {
			targets = append(targets, target)
		}
	}
	for _, post := range listed(src) {
		add(post, live, false)
	}
	for _, key := range sortedKeys(src.Entries) {
		if row := src.Entries[key]; row.Draft != nil && !row.Trashed {
			add(row.Draft, drafts, true)
		}
	}
	return targets
}

// Draft matches are for the writer only. Never persist them as public link
// bindings: a draft must not divert a link from a listed entry.
func (idx wikiIndex) review(src database.Source, r *database.Revision, drafts wikiIndex) (missing, bindings []string) {
	names := map[string]bool{}
	matched := map[string]bool{}
	transformWiki(r.Body, func(name, _, _ string) string {
		if live, draft := idx.lookup(src, r, name, drafts); live != nil || draft != nil {
			matched[wikiKey(name)] = true
		} else {
			names[name] = true
		}
		return ""
	})
	return sortedKeys(names), sortedKeys(matched)
}

func wikiKey(name string) string { return strings.ToLower(strings.Trim(strings.TrimSpace(name), "/")) }

func (idx wikiIndex) add(id string, r *database.Revision) {
	for _, name := range append([]string{r.Path, r.Title}, r.Aliases...) {
		k := wikiKey(name)
		if k == "" {
			continue
		}
		if other, ok := idx[k]; ok && other != id {
			idx[k] = ""
		} else {
			idx[k] = id
		}
	}
}

func indexWiki(src database.Source) wikiIndex {
	idx := wikiIndex{}
	for id, e := range src.Entries {
		if e.Live != nil && !e.Live.Unlisted {
			idx.add(id, e.Live)
		}
	}
	return idx
}

func indexDrafts(src database.Source) wikiIndex {
	idx := wikiIndex{}
	for id, e := range src.Entries {
		if e.Draft != nil && !e.Trashed {
			idx.add(id, e.Draft)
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

func (idx wikiIndex) lookup(src database.Source, r *database.Revision, name string, drafts wikiIndex) (live, draft *database.Revision) {
	target := src.Entries[idx.resolve(r, name)]
	if target != nil && target.Live != nil && !target.Live.Unlisted {
		return target.Live, nil
	}
	if drafts != nil {
		if e := src.Entries[drafts.resolve(r, name)]; e != nil && !e.Trashed {
			return nil, e.Draft
		}
	}
	return nil, nil
}

func (idx wikiIndex) render(src database.Source, r *database.Revision, preview bool) string {
	var drafts wikiIndex
	if preview {
		drafts = indexDrafts(src)
	}
	return transformWiki(r.Body, func(name, fragment, label string) string {
		if label == "" {
			label = name
		} else {
			label = label[1:]
		}
		label = markdownEscape.Replace(label)
		live, draft := idx.lookup(src, r, name, drafts)
		if draft != nil {
			return "[" + label + "](/dashboard/entry/" + draft.ID + ` "Open draft")`
		}
		if live == nil {
			if _, exists := drafts[wikiKey(name)]; preview && !exists {
				return "[" + label + "](/dashboard/entry/new?title=" + url.QueryEscape(strings.TrimSpace(name)) + ` "Start a new entry.")`
			}
			return label
		}
		if fragment != "" {
			fragment = "#" + url.PathEscape(strings.ReplaceAll(strings.ToLower(fragment[1:]), " ", "-"))
		}
		if preview && live.ID == r.ID && src.Entries[r.ID].Draft != nil {
			return "[" + label + "](/dashboard/preview/" + r.ID + fragment + ")"
		}
		return "[" + label + "](/" + live.Path + "/" + fragment + ")"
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
