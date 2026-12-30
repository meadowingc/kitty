package site

import (
	"kitty/database"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
)

func TestPortableSnippets(t *testing.T) {
	src := database.NewSource("Demo")
	src.Theme = "garden"
	src.Lua, src.JavaScript = true, true
	src.Script = "document.title = 'Hi'"
	src.Snippets = map[string]string{"count": "return math.floor(site.post_count)", "greet": `return args.name:upper() .. ": " .. snippets.count()`}
	add := func(title, typ, body string) *database.Revision {
		r := &database.Revision{ID: uuid.NewString(), Path: strings.ToLower(title), Title: title, Type: typ, Body: body, Published: time.Now().UTC()}
		src.Entries[r.ID] = &database.Entry{Live: r}
		return r
	}
	add("Secret", "post", "hidden").Unlisted = true
	post := add("Letter", "post", "First **post**")
	post.Tags = []string{"travel"}
	draft := *post
	draft.Title = "PRIVATE"
	src.Entries[post.ID].Draft = &draft
	home := add("Welcome", "page", `<% local name="Hello" %><%= snippets.greet{name=name} %>

<%= posts{tag="travel"} %>

<% json_script({text="</script>",count=site.post_count}) %>`)
	src.Home = home.ID
	check := func(src database.Source, want string) {
		t.Helper()
		tree, err := build(src, nil, "https://example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"html/index.html", "gemini/index.gmi"} {
			got := string(tree[key])
			if !strings.Contains(got, want) || !strings.Contains(got, "Letter") || strings.Contains(got, "PRIVATE") || strings.Contains(got, "Secret") {
				t.Fatalf("%s: %s", key, got)
			}
		}
		html := string(tree["html/index.html"])
		if !strings.Contains(html, `"text":"\u003c/script\u003e"`) || !strings.Contains(html, "#eff5e8") || string(tree["html/assets/site.js"]) != src.Script {
			t.Fatal(html)
		}
	}
	check(src, "HELLO: 1")
	add("Newest", "post", "New post")
	files, err := sourceFiles(src, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := fstest.MapFS{}
	for k, v := range files {
		fs[k] = &fstest.MapFile{Data: v}
	}
	recovered, _, err := readSource(fs)
	if err != nil {
		t.Fatal(err)
	}
	check(recovered, "HELLO: 2")
}

func TestPublishedFields(t *testing.T) {
	src := database.NewSource("Reader")
	src.Lua = true
	r := &database.Revision{
		ID: uuid.NewString(), Type: "book", Title: "Review", Path: "review", Body: "My notes",
		Fields: map[string]string{"author": "A *name* <%= 7*8 %>", "website": "https://example.org/", "unused": "not configured"},
	}
	src.Entries[r.ID] = &database.Entry{Live: r}
	for _, show := range []bool{false, true} {
		src.Types["book"] = database.EntryType{
			ShowFields: show, Fields: map[string]string{"author": "text", "website": "url"},
			Layout: "Introduction\n\n{{content}}",
		}
		tree, err := build(src, nil, "https://reader.example.org", nil)
		if err != nil {
			t.Fatal(err)
		}
		got := string(tree["html/review/index.html"])
		if strings.Contains(got, "Author:") != show || strings.Contains(got, "not configured") ||
			!strings.Contains(got, "Introduction") || !strings.Contains(got, "My notes") {
			t.Fatal("field visibility or custom layout changed unexpectedly")
		}
		if show && (!strings.Contains(got, "A *name* &lt;%= 7*8 %&gt;") || !strings.Contains(got, `href="https://example.org/"`)) {
			t.Fatal("expected literal field text and a clickable website")
		}
	}
}

func TestLimitedTemplates(t *testing.T) {
	src := database.NewSource("Test")
	src.Snippets = map[string]string{"loop": "return snippets.loop()"}
	r := &database.Revision{Body: "one two <%= entry.word_count %>"}
	const examples = "`<%= nope() %>`\n\n```lua\n<% nope() %>\n```\n"
	got, _, err := expandLua(src, nil, r, examples+"<%%= literal %> <%= entry.word_count %> <%= '<' .. '%= stay literal' %>")
	if err != nil || got != examples+"<%= literal %> 2 <%= stay literal" {
		t.Fatal(got, err)
	}
	for _, body := range []string{`<% while true do end %>`, `<%= snippets.loop() %>`, `<% local x="ab" for i=1,30 do x=x..x end %>`, `<%= io.open("anything") %>`, `<%= require("os") %>`, `<%= load("return 1") %>`, `<%= invalid `} {
		if _, _, err := expandLua(src, nil, r, body); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestWikiRename(t *testing.T) {
	src := database.NewSource("wiki")
	target := &database.Revision{ID: "a", Title: "First title", Path: "first", Type: "post", Aliases: []string{"Alias"}}
	next := *target
	next.Title, next.Path = "New title", "new"
	src.Entries["a"] = &database.Entry{Live: target, Draft: &next}
	r := &database.Revision{ID: "b", Body: "[[First title#section|read it]] [[Alias]] [[first]] `[[first]]`\n\n```\n[[first]]\n```"}
	draft := *r
	draft.Body += "\n\nPrivate [[first]]"
	src.Entries["b"] = &database.Entry{Live: r, Draft: &draft, Version: 4}
	if err := promote(&src, "a", false, time.Now()); err != nil {
		t.Fatal(err)
	}

	if r.Body != "[[New title#section|read it]] [[Alias]] [[new]] `[[first]]`\n\n```\n[[first]]\n```" || !strings.HasSuffix(draft.Body, "Private [[new]]") || src.Entries["b"].Version != 5 {
		t.Fatal(r.Body, draft.Body)
	}
	idx := indexWiki(src)
	if got := idx.render(src, r, false); !strings.Contains(got, "[read it](/new/#section)") || strings.Contains(got, "Private") {
		t.Fatal(got)
	}
	next.Unlisted = true
	if got := idx.render(src, r, false); strings.Contains(got, "/new/") {
		t.Fatal(got)
	}
}

func TestMissingWikiPreview(t *testing.T) {
	src := database.NewSource("Demo")
	src.Entries["a"] = &database.Entry{Live: &database.Revision{
		ID: "a", Path: "notes", Title: "Notes", Type: "post", Published: time.Now().UTC(),
		Body: "[[Notes#intro|here]] [[Tea & Coffee#menu|drinks]] `[[Example]]`",
	}}
	preview, err := renderSite(src, nil, "https://example.org", nil, "a")
	if err != nil {
		t.Fatal(err)
	}
	published, err := build(src, nil, "https://example.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	const page = "html/notes/index.html"
	html := string(preview[page])
	if !strings.Contains(html, `href="/notes/#intro"`) || !strings.Contains(html, `href="/dashboard/entry/new?title=Tea+%26+Coffee"`) ||
		!strings.Contains(html, `>drinks</a>`) || !strings.Contains(html, `<code>[[Example]]</code>`) {
		t.Fatal(html)
	}
	if !strings.Contains(string(published[page]), `</a> drinks <code>`) || strings.Contains(string(published[page]), "/dashboard/") ||
		string(preview["gemini/notes/index.gmi"]) != string(published["gemini/notes/index.gmi"]) {
		t.Fatal("private wiki diagnostics changed public HTML or Gemini")
	}
}

func TestWikiDraftMatches(t *testing.T) {
	src := database.NewSource("Demo")
	post := &database.Revision{ID: "a", Title: "Notes", Path: "notes", Type: "post",
		Body: "[[ /IDEAS/ ]] [[later#part|next]] [[notes]] [[Shared]] [[Gone]]"}
	draft := &database.Revision{ID: "b", Title: "Ideas", Path: "later", Aliases: []string{"Notes", "Shared"}}
	src.Entries["a"] = &database.Entry{Live: post}
	src.Entries["b"] = &database.Entry{Draft: draft}
	src.Entries["c"] = &database.Entry{Draft: &database.Revision{ID: "c", Title: "Shared"}}
	src.Entries["d"] = &database.Entry{Trashed: true, Draft: &database.Revision{ID: "d", Title: "Gone"}}
	idx := indexWiki(src)
	idx.bind(post, nil)
	missing, _ := idx.review(src, post, indexDrafts(src))
	if strings.Join(missing, ",") != "Gone,Shared" {
		t.Fatalf("unexpected unresolved links: %q", missing)
	}
	suggestions := wikiSuggestions(src, idx, indexDrafts(src))
	if len(suggestions) != 2 || suggestions[0].Draft || strings.Join(suggestions[0].Names, ",") != "Notes" ||
		!suggestions[1].Draft || strings.Join(suggestions[1].Names, ",") != "Ideas,later" {
		t.Fatalf("expected unique live and draft targets, excluding ambiguous or trashed names: %+v", suggestions)
	}
	preview := idx.render(src, post, true)
	if strings.Count(preview, "/dashboard/entry/b ") != 2 || !strings.Contains(preview, "[next](") ||
		strings.Contains(preview, "title=Shared") || !strings.Contains(preview, "title=Gone") {
		t.Fatal(preview)
	}
	if got := idx.render(src, post, false); got != " /IDEAS/  next [notes](/notes/) Shared Gone" || len(post.Wiki) != 1 {
		t.Fatalf("draft affected public wiki links: %s, %v", got, post.Wiki)
	}
}

func TestPortablePermalink(t *testing.T) {
	src := database.NewSource("Journal")
	src.Lua = true
	id := uuid.NewString()
	src.Entries[id] = &database.Entry{Live: &database.Revision{
		ID: id, Type: "post", Path: "travel/notes", Title: "Notes", Published: time.Now().UTC(),
		Body: "[Share](<%= entry.permalink %>)",
	}}
	out, err := build(src, nil, "https://example.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/_/" + id + "/"
	post := string(out["html/travel/notes/index.html"])
	if strings.Count(post, `href="`+path+`"`) != 2 || !strings.Contains(post, `rel="bookmark"`) {
		t.Fatal("expected date and Lua links to the portable address", post)
	}
	redirect := string(out["html"+path+"index.html"])
	if !strings.Contains(redirect, `content="0;url=/travel/notes/"`) || !strings.Contains(redirect, `rel="canonical" href="https://example.org/travel/notes/"`) ||
		strings.Contains(string(out["html/sitemap.xml"]), path) {
		t.Fatal("expected a portable redirect, not an indexed duplicate", redirect)
	}
}
