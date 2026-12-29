# Kitty

A lightweight, multi-user blogging platform with both web and Gemini protocol support.

## Features

- **Multi-user blogging** — Users sign up, create posts and pages, manage their own blogs
- **Dual protocol** — Serve content over HTTP/HTTPS and Gemini simultaneously
- **Markdown editor** — Write posts in Markdown with live preview
- **Backlinks** — Automatic bidirectional linking between posts
- **RSS feeds** — Auto-generated feeds for each user (`/u/{username}/feed.xml`)
- **Tags & archives** — Organize posts by tags, browse by archive
- **Custom styling** — Per-user custom CSS and header customization
- **Import/Export** — Import posts from CSV
- **SQLite database** — Simple, self-contained, no external database needed

## Quick Start

### Prerequisites

- Go 1.21+

### Development

```bash
# Copy environment file and set CSRF key
cp .env.example .env
echo "CSRF_AUTH_KEY=$(openssl rand -base64 32)" >> .env

# Run with air (hot reload)
task dev

# Or run directly
go run .
```

The server will be available at:
- **Web**: http://localhost:6835
- **Gemini**: gemini://localhost:19666 (if certs exist)

### Production Deployment

#### 1. Build the binary

```bash
go build -tags release -o kitty .
```

#### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and set a strong CSRF_AUTH_KEY
```

#### 3. Generate Gemini TLS Certificate

The Gemini protocol requires TLS. Generate a self-signed certificate for your domain:

```bash
# Replace gmi.example.com with your actual Gemini domain
openssl req -new -newkey rsa:4096 -days 3650 -nodes -x509 \
  -subj "/CN=gmi.example.com" \
  -addext "subjectAltName=DNS:gmi.example.com" \
  -keyout cert/gemini_key.pem \
  -out cert/gemini_cert.pem
```

> **Note**: TLS mode is auto-detected. If certificates exist, TLS is used. Otherwise, plaintext mode is enabled (useful when TLS is terminated externally). Set `GEMINI_PLAINTEXT=1` to force plaintext mode.

#### 4. Run the server

```bash
./kitty
```

Or use the included forever script for auto-restart and git pull on updates:

```bash
./run_forever.sh
```

## URL Structure

| Path | Description |
|------|-------------|
| `/` | Homepage with recent posts |
| `/signup`, `/signin` | User authentication |
| `/dashboard` | User's post management dashboard |
| `/u/{username}` | User's public blog |
| `/u/{username}/{slug}` | Individual post |
| `/u/{username}/archive` | Post archive |
| `/u/{username}/tag/{tag}` | Posts by tag |
| `/u/{username}/feed.xml` | RSS feed |

## Running Behind a Reverse Proxy

### HTTP (Caddy, nginx, etc.)

Standard reverse proxy setup—point to `localhost:6835`.

### Gemini with SNI Routing (multiple Gemini servers)

If running multiple Gemini servers on the same host, use Caddy with the L4 module for SNI-based routing:

```caddyfile
{
    layer4 {
        :1965 {
            @mysite tls sni gmi.example.com
            route @mysite {
                proxy localhost:19666
            }
        }
    }
}
```

See [scripts/update-caddy-l4.sh](scripts/update-caddy-l4.sh) for a script to build and maintain Caddy with L4 support.

## Project Structure

```
kitty/
├── main.go              # Entry point, routing
├── site/
│   ├── handlers.go      # HTTP handlers
│   ├── gemini.go        # Gemini protocol server
│   ├── templating.go    # Template rendering
│   └── ...
├── database/            # SQLite models and queries (GORM)
├── templates/           # HTML templates
│   └── dashboard/       # Authenticated user views
├── assets/              # Static CSS/JS
├── cert/                # TLS certificates (gitignored)
└── scripts/             # Maintenance scripts
```

## License

See [LICENSE](LICENSE).
