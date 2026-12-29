# Publishing and domains

The dashboard, sign-in and passkeys live on an application origin. Public
pages have their own layout and no dashboard session or account controls.
Resolve `kty-andrea.meadow.cafe` by handle, and `example.org` only by a
verified domain binding. There is no `/u/` compatibility layer. A custom
domain needs unique ownership proof and working HTTPS before redirecting
the short host. Rebuild canonical links and feeds on changes. Gemini can
use a handle path on a single certificate-bearing host.

Build the whole affected site from a consistent snapshot. Select published
revisions first, then resolve references, generate indexes and feeds and
render HTML and Gemtext. Preview substitutes a working copy without making
it live. The generated pages, discovery and downloads must agree about
visibility. Keep the last good generation on failure. A due schedule is
a publish operation, not just a date in a template.

Rebuilding the whole site also refreshes a list of recent posts on an
otherwise unchanged page. Measure build costs before tracking dependencies.
Cross-site references are special: a changed outbound link can require
refreshing another site's incoming links. Don't turn that into an endless
cycle of publications.

Static output must not require dashboard assets, cookies or a live API.
Keep internal URLs portable and generate absolute feed/canonical URLs for
the target origin. Document external dependencies, and copy optimized media
referenced by published content. Verify by serving the download from a
plain web server with Kitty stopped.
