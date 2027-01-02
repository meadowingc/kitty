# Source, history and recovery

SQLite is authoritative for editing. A site's current source tree must be
recoverable without walking Git history. Example:

```text
kitty.yaml
entries/notes/one.md
drafts/notes/one.md
drafts/next.md
media/
snippets/greeting.lua
assets/site.js
```

The two `one.md` files have the same ID in YAML front matter. One is the
live version and one is unfinished. `next.md` is not published. Keep any
scheduled version independently if the author continues editing. Include
type definitions, presentation, redirects and optimized media. Don't put
credentials, account records, sessions or domain validation secrets here.
Validate the entire tree before restoring into an empty site. Reverify
domains rather than assuming ownership transfers.

If you play Hedgewitch, `kitty.yaml` also contains your saved manuscript
progress, stars, ink collection and scene. Browser sync receipts and window
positions stay out of the source tree. Restoring a site restores the game;
restoring one entry from history leaves it alone.

**Source backups are not public website exports.** Publishing a source repo
makes drafts and history available to everyone. Removing a file later does
not erase earlier commits or copies. Recommend a private remote, but allow
a public one after informed confirmation. To share only published material,
use the rendered download instead. Unlisted files are included in that download.

Open **Entry history** in the editor to see up to 100 recent versions of
that entry, including earlier names and draft paths. Select one to read it
and restore it as a new draft. The live copy does not change. **History**
from Writing shows snapshots for the entire site.

An [offline library](writing.md#writing-offline) is a working copy, not a
backup. Unsynced changes and queued photos exist only in that browser's
IndexedDB. If sync stops, reconnect and sign in to the same account in
the same browser profile. Open Writing and resolve any pending reviews.
Don't clear site data, uninstall the app or reset the browser while drafts
are waiting. Storage pressure or temporary browsing can also remove local
data. After sync, use **Remove offline copy** in Workspace or sign out on
that device to remove its downloaded writing. Signing out on a different
device does not remotely erase a copy.

Generate messages from actions; coalesce autosaves, not publish/restore
boundaries. Commit locally and push asynchronously in order. Report saved,
committed and pushed separately. Never force a diverged remote or pull edits
into the author's site. Disconnection doesn't remove copies already pushed.
An unreachable provider must not block writing.

The operator still needs independent backups of SQLite, media, repository
history and service configuration. Restore to disposable storage and check a
fresh build, not merely the existence of an archive.
