# Optional customization

**Settings → Themes** offers Paper, Garden, Midnight, Coral, Terminal,
Folio, Receipt, Transit, Dusk and Poster. Combine a theme with a layout,
typeface, column width and your own CSS. Preview renders a sample in a separate tab.
**Publish settings** applies the choices to your site. Under Site, choose
which published entries to link in the navigation.

## Workspace themes

In **Settings → Workspace**, choose **Kitty** (the default), **Pocket** for
a monochrome LCD, **Desktop** for a retro window or **Terminal** for a
monospace editor. All four support **Light**, **Dark** and **Auto** (follow
your device). Kitty remembers both choices per account in this browser.
They affect the dashboard and editor, not your published site or exports.

## Snippets

Under **Settings → Snippets**, enable publish-time Lua and choose
**Publish snippets**. The editor's **Snippet** button inserts common
expressions. Open **Lua examples and reference** in either place for a
quick guide. Kitty highlights embedded Lua, its delimiters and saved
function bodies as you type.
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

Use `<%= snippets.greeting{name="Kitty"} %>` in Markdown to get **Hello,
Kitty!**. Calling `snippets.greeting()` from another snippet returns
`Hello, reader!` because `args` defaults to an empty table.

### Template syntax

Kitty processes its own tags using [GoLua](https://github.com/arnodel/golua#readme).
See the [Lua 5.5 reference manual](https://www.lua.org/manual/5.5/manual.html)
for the language inside the tags. In a saved snippet, write Lua directly,
without the tags, and `return` the Markdown you want to insert.

| In Markdown | Result |
| --- | --- |
| `<%= entry.title %>` | Insert the value of an expression. `nil` inserts nothing. |
| `<% local n = entry.reading_time %>` | Run a statement without inserting its value. Use `emit(value)` to write Markdown explicitly. |
| `<%%= entry.title %>` | Display the literal text `<%= entry.title %>`. |

Statements can span several tags. For example, show a reading time only
when it exceeds one minute:

```markdown
<% if entry.reading_time > 1 then %>
<%= entry.reading_time %> min read
<% end %>
```

Kitty skips tags in inline code and fenced code blocks. The result is
Markdown, not trusted HTML, and Kitty never evaluates generated tags a
second time.

### Available Lua functions

Each templated entry gets a fresh environment during preview and
publication, never on a reader request. In addition to Kitty's helpers,
these are the available standard functions:

| Library | Functions |
| --- | --- |
| Basic | `assert`, `error`, `ipairs`, `pairs`, `next`, `select`, `tonumber`, `tostring`, `type` |
| `string` | `len`, `lower`, `upper`, `reverse`, `sub`, `find`, `match`, `gsub` |
| `table` | `concat`, `insert`, `remove`, `sort` |
| `math` | `ceil`, `floor`, `min`, `max`, `abs`, `sqrt` |

There are no package loaders, clock, random, OS, file or network APIs.
Compilation and execution use VM quotas (2 million CPU ticks, 12 MiB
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
