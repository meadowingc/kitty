# Optional customization

**Settings → Themes** offers Paper, Garden, Midnight, Coral, Terminal,
Folio, Receipt, Transit, Dusk and Poster. Combine a theme with a layout,
typeface, column width and your own CSS. Preview renders a sample in a separate tab.
**Publish settings** applies the choices to your site. Under Site, choose
which published entries to link in the navigation.

## Workspace themes

**Settings → Workspace** changes only your dashboard and editor. Choose
**Kitty** (the default) for Auto, Light or Dark appearance, **Pocket** for
a monochrome LCD, **Desktop** for a retro window or **Terminal** for a
dark, monospace editor. Kitty remembers your choice per account in this
browser. It never changes your published site or exports.

## Snippets

Enable Lua under **Settings → Snippets** and publish the settings. A
**Snippet** button then appears in the editor. Embedded Lua and its
delimiters are highlighted as you type, as are function bodies in Settings.
The colors follow the dashboard mode and never change the saved Markdown.
Plain Markdown needs no setup. For example, put this on a page and choose it
as your homepage:

```markdown
I've written <%= site.post_count %> posts.
This page has <%= entry.word_count %> words.

<%= posts{limit=5, tag="programming"} %>
```

`posts` lists the five most recent archive entries by default. `archive()`
lists all of them. `site.entries` is newest first, excluding unlisted
entries, drafts, trash and future publications. Each item exposes `title`,
`path`, `permalink`, `link`, `type`, `tags`, `fields`, `archived`, `word_count` and
`reading_time` (minutes). `site.entry_count` includes listed standalone
pages; `site.post_count` counts archive entries. `site.word_count` and
`entry.word_count` count whitespace-separated source words before expansion,
excluding active Lua tags. `entry` describes the current entry.

The shared HTML template links the publication date to the entry's
permalink. Style it with `.permalink` in custom CSS. For a page without
a date, add `[Permanent link](<%= entry.permalink %>)` to its Markdown
or entry type layout. The path is relative to the site root.

Create a snippet named `greeting` with this function body:

```lua
return "Hello, " .. (args.name or "reader") .. "!"
```

Use `<%= snippets.greeting{name="Kitty"} %>` in Markdown or call
`snippets.greeting()` from another snippet. The `args` table defaults to
empty. The result is Markdown, not trusted HTML. Typing `{` does nothing.
Use `<% ... %>` for statements, `<%= ... %>` for expressions and `<%%`
for a literal opener. Leave code spans and fences alone. Don't evaluate
generated text a second time. Count authored words before expansion to
avoid self-reference.

Each templated entry gets a fresh GoLua environment during preview and
publication, never on a reader request. It includes basic functions such as
`ipairs`, `pairs`, `tostring`, `tonumber` and limited string, table and math
functions. There are no package loaders, clock, random, OS, file or network
APIs. Compilation and execution use VM quotas (2 million CPU ticks, 12 MiB
of accounted memory, 150 ms per entry). Expanded Markdown is limited to
512 KiB per entry and the site has a combined 16 MiB template output limit.
A failed build leaves the live generation unchanged. These in-process
limits are not an operating-system sandbox; use invitations for a private instance.

## Optional public JavaScript

Only enable scripts you trust. For example, add the following to an entry:

```lua
<%
local counts = {}
for _, post in ipairs(site.entries) do
  for _, tag in ipairs(post.tags) do
    counts[tag] = (counts[tag] or 0) + 1
  end
end
json_script(counts)
%>
```

In **Public JavaScript**, enable the site script. Read the inert JSON
element with `const data = document.getElementById('kitty-data');` and
`if (data) console.log(JSON.parse(data.textContent));`. Only the last
`json_script` value on each entry is used. The script runs on the separate
public origin and in static exports, not in the dashboard or private previews.
Include a text alternative for Gemini and readers without JavaScript.
