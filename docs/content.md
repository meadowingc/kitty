# Identity and content

The account owns authentication and passkeys. The site owns its handle,
domains, presentation, entries, media and history. Enforce one owner and one
site per account; always resolve the site before resolving a path or ID.
Website files are not account backups.

An entry has a stable ID, a type and independent working, published and
optionally scheduled revisions. Two revisions may have different paths.
An entry's title is not its address: suggest a path when publishing, then
keep it until the author changes it. Reserve generated paths and redirects.
Post and page are the built-in types. **Settings → Entry types** also lets
you create, for example, `book` with prefix `books`, fields `author:text,
rating:number, finished:date, source:url`, and its own archive, feed and
search rules. The editor shows those fields in Entry settings. Values are
stored as strings, with validation on save. When using [Lua](customization.md),
a Markdown layout such as `By <%= entry.fields.author %>` followed by a
blank line and `{{content}}` adds the author to every book.

| Action | Working copy | Live output |
| --- | --- | --- |
| Type, save, preview | Update or inspect the draft | Unchanged |
| Schedule | Pin a copy for an absolute instant | Unchanged until due |
| Publish | Promote the selected revision | Replace only after successful build |
| Unpublish | Keep text editable | Remove from the next generation |
| Trash / restore | Retain recoverable text / restore as draft | Never publish on restore |

Listing is separate from publication. Unlisted means **not private**: the
URL and public download contain the entry. Omit it from automatic indexes,
feeds, counts, search, backlinks and discovery. Participating in discovery is
a separate choice.

## Wiki links

Type `[[` to see suggestions. Use `[[Title]]`, `[[path#heading|label]]`
or an alias from Entry settings. A red wavy underline means there's no unique
published match. Hover, tap or move the caret into the link to see why,
including in Focus mode. In the private HTML preview, select a red link to
start a new entry with that title. Missing or ambiguous targets become plain
text for readers and appear under **Unresolved wiki links** in Writing. Links
to listed entries retain their target IDs in front matter. On publication
Kitty updates matched references across live, scheduled and working copies
without publishing other drafts. Code spans, fences, aliases, fragments and
labels are preserved. To retain old wording, check **Keep original wiki
link text** under Site. Ordinary Markdown URLs aren't rewritten.

## Permalinks and backlinks

**Copy permalink** next to **View live entry** copies the entry's stable
address on your short site domain, even if you use a custom domain. It
always opens the published revision, not pending edits. Unpublishing or
trashing an entry takes the link offline until you publish it again.
Readers can copy a post's date link on the domain they're visiting. These
site-relative links also work in the published download.

When you change a published entry's path, links to its old paths still
count toward **Links here**. Kitty recognizes both the short site address
and the currently verified custom domain. Several links from the same
entry count once, even if they use different addresses. Kitty never edits
another author's Markdown to update a backlink.
