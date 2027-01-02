# Writing and media

The editor opens on title and Markdown, not a form. Preview, Publish and
persistent save status stay visible. A keyboard-accessible details panel
holds type, path, tags, scheduling, visibility, discovery, language and
social metadata. No rich text mode. New entries can start without a title.

Try `/demo` without an account, or choose the welcome starter on an empty
dashboard. Ctrl+B (Cmd+B on macOS) just before the closing `**` moves the
caret outside the bold text. Selections still toggle formatting. Entry
history is available from the editor. See [wiki links](content.md) and
[themes and snippets](customization.md) for optional advanced tools.

In the entry body, **Tab** indents the current line or selected lines by
two spaces. Use it to nest a bullet under the preceding item. **Shift+Tab**
removes one level. When wiki suggestions are open, use **↑** or **↓** to
choose one and **Enter** or **Tab** to insert it. **Escape** dismisses the
list. Press **Escape**, then **Tab** or **Shift+Tab**, to move focus
out of the editor.

**Ctrl+L** (**Cmd+L** on macOS) turns the current line or selected lines
into tasks. Press it again to check or uncheck them. Existing bullets and
indentation are preserved.

Choose a [workspace theme](customization.md#workspace-themes) and appearance
in **Settings → Workspace**. Click the monitor, sun or moon beside **Focus**
to cycle through Auto (follow device), Light and Dark. In **Focus** mode
it moves to the bottom bar, next to the theme menu.

Save from content changes, including paste, toolbar edits and mobile input.
At most one save is in flight per editor. Keep newer input pending; acknowledge
only the submitted version. An obsolete revision must not overwrite newer
work. Offer recovery and comparison, not silent replacement. Local recovery
is scoped by site and entry and isn't a substitute for server confirmation.
Preview uses the public renderer privately, not a temporary public URL.

## Writing with Hedgewitch

Choose **Widgets** beside Appearance, then **Open** next to Hedgewitch.
Choose her project. Every five letters you type in a title or entry give
her one project word. Rewriting counts, but pasting, deleting and formatting
don't. Kitty's own word count is unchanged.

Finish a project to earn stars for the ink shop. Each ink has light and dark
versions that follow the dashboard appearance. Switching projects discards
unfinished progress, not your writing or stars. Publishing gets a celebration
but no extra stars.

Drag the top bar or focus it and use the arrow keys to move the window. Drag
it back to the right edge to make room beside the manuscript. On small screens
it sits above the writing instead. Minimise to keep earning progress or close
to pause. Window position, size and whether the widget is open are local to
each browser.

Your manuscript, stars, inks and scene follow your account. Kitty syncs
letter counts, not a second copy of your writing. While offline, keep this
browser's data until you reconnect and **Widgets** shows that progress has
synced. Writing on two devices adds to the same manuscript. Finishing or
discarding it closes it on both devices; late letters won't count toward a
different project.

Kitty imports previous browser-only saves automatically. If two browsers
have old saves, the account's project and appearance take priority. You
keep all unlocked inks, the higher star balance and the higher count for
the same project.

## Writing offline

To launch Kitty like an app, choose **Install Kitty** in **Settings →
Workspace** if offered, or use **Install app** or **Add to Home Screen** in
the browser menu. The installed app offers offline writing the first time
you open Writing. Choose **Enable offline writing** on a trusted device, or
**Not now**. You can also enable it in Workspace without installing the app.

Open **Writing** to search the downloaded entries or start a draft. Your
current writing, including private drafts, is kept in this browser profile.
Anyone with access to the profile can read it. **Available offline** means
the library fits. If space is tight, Kitty keeps pending changes first and
downloads recent entries that fit. Reopen Writing online after freeing space
to fill in older entries. Workspace shows approximate storage use.

Kitty remembers photos you view in the editor and clears the least recently
viewed copies as space runs low. You can insert a new photo while disconnected;
Kitty keeps the original separately until it can upload it. External images,
trash and history aren't downloaded.

**Saved locally** means the browser has a copy, not the server. Leave Kitty
open after reconnecting, or open it again to sync. Wait for **Saved** before
switching devices. Reopen the entry online for preview, publishing, scheduling
and history. Sync only saves drafts; it never publishes your changes.

If two devices edited the same entry, Kitty combines independent changes
where possible. For overlapping edits, choose **Review changes**. Compare
both copies and edit the text, keep the server version, or save a separate
draft. If the entry was trashed elsewhere, you can still keep a new draft.
See [recovery](recovery.md) before clearing browser data.

## Images

External image links still work, but are outside backups. Local uploads are
optional. Preserve alt text, transparency and legible screenshots. Orient
phone photos before stripping metadata, including GPS. Bound encoded bytes,
decoded pixels, CPU, memory, output dimensions and total site storage
separately. Prefer a smaller image to illegible compression; refuse unsupported
input clearly. Keep the optimized copy, not the camera original. Only
published references should cause local files to appear on the public site.
Test JPEG, PNG, WebP and HEIC with the actual deployed codecs.

**Settings → Media** shows how much of your site's image storage is in
use. Select an image to see the entries that use it. Removing an image
from a draft doesn't remove it from the published entry until you publish
the change. It stays in your library for reuse.

Choose **Unused** to review images you can remove individually or together.
Kitty checks drafts, published and scheduled versions, trash, site settings
and the published files. Even a filename in a code example can keep an
image in use. Sync other devices first: Kitty can't see unsynced drafts on
another device. If an offline draft uses a removed image, Kitty keeps its
cached copy and uploads it again when the draft syncs. If the upload fails,
the draft stays on that device until you retry or remove the image link.

Removal frees space in your library and leaves previous backups intact.
Restoring an entry from history also restores uploaded images referenced
by filename in that revision if the snapshot contains them and they fit
your storage limit.
