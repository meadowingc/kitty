"""Sync explicit Kitty hostnames into the shared Caddyfile as the proxy user."""

import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


OUTPUT = Path("/var/lib/kitty-domains/sites.caddy")
CONFIG = "/etc/caddy/Caddyfile"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def render(domains, reserved):
    if not isinstance(domains, list) or not reserved:
        raise ValueError("expected a domain list and reserved host suffixes")
    blocks = []
    for domain in domains:
        if (not isinstance(domain, str) or len(domain) > 253 or "." not in domain
                or domain.rsplit(".", 1)[1].isdigit()
                or not all(LABEL.fullmatch(part) for part in domain.split("."))
                or any(domain == name or domain.endswith("." + name) for name in reserved)):
            raise ValueError("invalid or reserved Kitty hostname")
        blocks.append(f"https://{domain} {{\n\timport kitty_custom\n}}\n")
    return "\n".join(sorted(set(blocks)))


def replace(path, text):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "pending"
        pending.write_text(text, encoding="ascii")
        pending.replace(path)


def sync(path, content):
    old = path.read_text(encoding="ascii") if path.exists() else None
    if content == old:
        return
    replace(path, content)
    try:
        for command in ("validate", "reload"):
            subprocess.run(["/usr/bin/caddy", command, "--config", CONFIG],
                           check=True, timeout=30)
    except BaseException:
        if old is None:
            path.unlink()
        else:
            replace(path, old)
        raise


if __name__ == "__main__":
    conn = http.client.HTTPConnection("127.0.0.1", int(os.environ["KITTY_PROXY_PORT"]), timeout=5)
    conn.request("GET", "/internal/domains")
    response = conn.getresponse()
    if response.status != 200:
        raise RuntimeError("Kitty domain list unavailable")
    reserved = [name.strip() for name in os.environ["KITTY_RESERVED_SUFFIXES"].lower().split(",")
                if name.strip()]
    sync(OUTPUT, render(json.load(response), reserved))
