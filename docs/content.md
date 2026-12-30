# Identity and content

The account owns authentication and passkeys. The site owns its handle,
domains, presentation, entries, media and history. Enforce one owner and one
site per account; always resolve the site before resolving a path or ID.
Website files are not account backups.

An entry has a stable ID, a type and independent working, published and
optionally scheduled revisions. Two revisions may have different paths.
An entry's title is not its address: suggest a path when publishing, then
keep it until the author changes it. Reserve generated paths and redirects.
Post and Page are built in. Under **Settings → Entry types**, start from
scratch or use a preset to fill in the form. For example, you can use the
Book preset and name your type `reading_notes`. Adjust the path prefix, add text, number,
date or URL fields, and choose whether to include entries in the archive,
RSS and search. Field names and types are fixed once saved. For example,
“Finished date” becomes `finished_date` in the source and in Lua.

Use the arrow next to **New entry** to start a book or another type.
Change the type in **Entry settings**. Fields appear below the title,
outside Focus mode. Values are stored as strings and validated on save.
In **Writing**, use **All types** to narrow the list by entry type. This
works alongside search and status filters, and with downloaded entries offline.

**Starting content** is optional Markdown copied into new entries of that
type, such as `## First impressions` and `## Favourite passages` for a book.
It's yours to edit or delete. Changing the type of a new entry switches the
starter only until you edit the body. Updating the starter never changes
existing entries. Unlike a layout, it doesn't wrap the text at publication.

**Show filled fields above the entry** publishes nonempty values without
requiring code. The Book, Movie and Recipe presets enable it; existing types are unchanged.
For custom formatting, leave it off and use a Markdown layout with
[Lua](customization.md). For example, `By <%= entry.fields.author %>`
followed by a blank line and `{{content}}` adds the author to every book.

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
or an alias from Entry settings. Kitty checks listed entries first, then
drafts, including the one you're writing. A link to another draft opens its
editor from the private HTML preview. Readers see only the link text until
the target is published and listed.

A red wavy underline means there's no unique match. Hover, tap or move the
caret into the link to see why, including in Focus mode. Check **Unresolved
wiki links** in Writing or select a red link in the private preview to start
a missing entry. If several drafts match, use a unique path or alias. Links
to listed entries retain their target IDs in front matter. On publication
Kitty updates matched references across live, scheduled and working copies
without publishing other drafts. Code spans, fences, aliases, fragments and
labels are preserved. To retain old wording, check **Keep original wiki
link text** under Site. Ordinary Markdown URLs aren't rewritten.

## Permalinks and backlinks

Under **Settings → Site → Links and RSS**, choose which entries appear in
**Links here**. **My site only** shows links from your own listed entries.
**All sites** also includes listed entries from other sites on this Kitty
instance. **Off** hides the section. This controls incoming links on your
site, not whether other sites show links from you.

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
