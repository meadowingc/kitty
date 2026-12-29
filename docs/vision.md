# Kitty: a website that outlives its host

Kitty is a free Markdown publishing tool for small, independently operated
sites. The first interaction should be writing, not configuring a build
system. A reader should never need a Kitty account or a running copy of
Kitty to read an exported website.

This is the design, not a feature list. See [Running Kitty](running-sites.md)
for setup and recovery, the [roadmap](roadmap.md) for
release boundaries and [systemd notes](systemd.md) for the existing host.

| Decision | Why |
| --- | --- |
| [One account, one separate site](content.md) | Account state must never end up in a portable website. |
| [Draft first](writing.md) | Saving work must not change what readers see. |
| [Publish a full generation](publishing.md) | Recent lists can stay fresh without running code on every visit. |
| [Two exports and one-way Git](recovery.md) | Readers need the result; writers need everything needed to rebuild it. |
| [Optional customization](customization.md) | A writer can ignore programming; a tinkerer can use familiar languages. |

A good acceptance exercise is to publish a post from a phone, make a private
edit, shut Kitty down, serve the public download on a plain web server and
recover both versions from a checkout with no `.git` directory. The edit
must appear only in the recovered workspace.
