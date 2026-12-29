# Implementation roadmap

Read the [vision](vision.md) first. These are acceptance goals, not a list
of already shipped features.

## First release

1. Establish real-router fixtures and a fresh, versioned SQLite store.
   Separate accounts, sites, entries and revisions.
2. Make working and live content independently recoverable from Markdown.
   Prove lossless round trips without Git history or UI pagination limits.
3. Put writing first, including reliable autosave, preview, optimized phone
   uploads, publication and scheduling.
4. Serve short subdomains and verified custom domains. Build portable HTML,
   Gemini, feeds and media. Prove failed builds cannot replace live content.
5. Automate local Git history and optional one-way remote backup. Show
   failures and demonstrate restore from a checkout.
6. Rehearse on disposable state. Keep the old database and installation
   untouched; no conversion. Provision new state explicitly, verify backups,
   both protocols and rollback. Never relax routine migration checks to
   force a cutover. Production changes need separate operator approval.

## Follow-on features in the sites edition

The sites edition includes [custom types and wiki links](content.md),
[themes, layouts and opt-in publish-time Lua](customization.md), a `/demo`
playground, a welcome starter, opt-in community discovery and optional
invitation codes. Public search works in the static output without an API.
See [Running Kitty](running-sites.md) for enrollment and backup guidance.

## Deferred

Keep incremental builds, request-time scripting, general importers,
cross-instance migration, external publishing APIs and two-way Git out of
the first release.
