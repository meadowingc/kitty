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

**Source backups are not public website exports.** Publishing a source repo
makes drafts and history available to everyone. Removing a file later does
not erase earlier commits or copies. Recommend a private remote, but allow
a public one after informed confirmation. To share only published material,
use the rendered download instead. Unlisted files are included in that download.

Open **Entry history** in the editor to see up to 100 recent versions of
that entry, including earlier names and draft paths. Select one to read it
and restore it as a new draft. The live copy does not change. **History**
from Writing shows snapshots for the entire site.

Generate messages from actions; coalesce autosaves, not publish/restore
boundaries. Commit locally and push asynchronously in order. Report saved,
committed and pushed separately. Never force a diverged remote or pull edits
into the author's site. Disconnection doesn't remove copies already pushed.
An unreachable provider must not block writing.

The operator still needs independent backups of SQLite, media, repository
history and service configuration. Restore to disposable storage and check a
fresh build, not merely the existence of an archive.
