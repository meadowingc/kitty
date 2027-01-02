"""Update the existing Kitty Sites VPS installation from a committed release."""

import argparse
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pwd
import re
import shlex
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid


ACCOUNT = "kitty-sites"
SERVICE = "kitty-sites.service"
DATA = Path("/mnt/volume-hel1-1/kitty-sites")
ENV = Path("/etc/kitty-sites/kitty.env")
CERTS = ENV.parent / "cert"
HTTP_PORT, GEMINI_PORT = 6836, 19668
LOCAL = f"http://127.0.0.1:{HTTP_PORT}"
PUBLIC = "https://kitty.meadow.cafe"
GEMINI_HOST = "gmi.kitty.meadow.cafe"
CERT_FILES = ("gemini_cert.pem", "gemini_key.pem")
PAYLOAD = ("deploy/kitty-sites.service", "deploy/kitty-domains.service", "deploy/kitty-domains.timer",
           "scripts/kitty_domains.py", "deploy/Caddyfile.shared.example", "deploy/Caddyfile.sites.example",
           "docs/running-sites.md", "LICENSE", ".env.example")
SETTINGS = {
    "KITTY_APP_URL": PUBLIC,
    "KITTY_HTTP_ADDR": f"127.0.0.1:{HTTP_PORT}",
    "KITTY_GEMINI_ADDR": f"127.0.0.1:{GEMINI_PORT}",
    "KITTY_DB_PATH": str(DATA / "kitty-sites.db"),
    "KITTY_HISTORY_DIR": str(DATA / "history"),
    "KITTY_GEMINI_CERT": str(CERTS / CERT_FILES[0]),
    "KITTY_GEMINI_KEY": str(CERTS / CERT_FILES[1]),
    "KITTY_REQUIRE_DATABASE": "true",
    "KITTY_REQUIRE_TLS": "true",
}


class DeploymentError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise DeploymentError(message)


def checksum(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_write(path, contents):
    fd, name = tempfile.mkstemp(prefix=".install-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
        sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def extract(archive, destination):
    seen = set()
    with tarfile.open(archive) as source:
        for member in source:
            name = PurePosixPath(member.name)
            require(name.parts and not name.is_absolute() and ".." not in name.parts
                    and name.as_posix() not in seen and (member.isfile() or member.isdir()),
                    "Unsafe, duplicate, linked or special archive member")
            seen.add(name.as_posix())
            target = destination.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.isdir():
                target.mkdir(exist_ok=True)
            else:
                with source.extractfile(member) as incoming, target.open("xb") as output:
                    shutil.copyfileobj(incoming, output)


def file_hashes(directory, exclude=None):
    require(directory.is_dir(), "Missing directory for checksum verification")
    result = {}
    for path in [directory, *directory.rglob("*")]:
        require(not path.is_symlink() and (path.is_file() or path.is_dir()),
                "Directory contains a link or special file")
        if path.is_file() and path != exclude:
            result[path.relative_to(directory).as_posix()] = checksum(path)
    return result


def release_files(directory):
    return file_hashes(directory, directory / "release.json")


def database_digest(connection):
    require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Database integrity check failed")
    digest = hashlib.sha256()
    connection.text_factory = bytes
    try:
        digest.update(repr(connection.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()).encode("ascii"))
        for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
            quoted = '"' + name.decode().replace('"', '""') + '"'
            primary = sorted((row[5], row[1]) for row in connection.execute(f"PRAGMA table_info({quoted})") if row[5])
            order = ",".join('"' + column.decode().replace('"', '""') + '"' for _, column in primary) or "rowid"
            digest.update(name)
            for row in connection.execute(f"SELECT * FROM {quoted} ORDER BY {order}"):
                digest.update(repr(row).encode("ascii"))
        for pragma in ("user_version", "application_id"):
            digest.update(repr(connection.execute(f"PRAGMA {pragma}").fetchone()).encode("ascii"))
    finally:
        connection.text_factory = str
    return digest.hexdigest()


def read_digest(path):
    require(path.is_file() and not path.is_symlink(), "Database is missing or redirected")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        return database_digest(db)


def snapshot(source, target):
    require(source.is_file() and not source.is_symlink(), "Source database is missing or redirected")
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    deadline = time.monotonic() + 120

    def progress(*_):
        require(time.monotonic() < deadline, "Database snapshot exceeded its deadline")

    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as incoming:
        with closing(sqlite3.connect(target)) as output:
            incoming.backup(output, pages=256, progress=progress, sleep=0.05)
            return database_digest(output)


def read_environment(text):
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        require(separator and re.fullmatch("[A-Z_][A-Z_0-9]*", key) and key not in values,
                "Unsupported or duplicate environment assignment")
        parts = shlex.split(value, comments=True)
        require(len(parts) == 1 and not any(char in parts[0] for char in "$`\r\n"),
                "Environment expansion is not supported")
        values[key] = parts[0]
    return values


def write_environment(values):
    return "".join(key + "=" + json.dumps(value) + "\n" for key, value in values.items())


def sites_environment(text):
    values = read_environment(text)
    require(len(values.get("CSRF_AUTH_KEY", "")) >= 32 and values.get("GEMINI_PLAINTEXT") != "1"
            and all(values.get(key) == value for key, value in SETTINGS.items()),
            "Unexpected Kitty Sites environment, paths or listeners")
    return values


def check_backups(text):
    config = tomllib.loads(text)
    for section, label, path in (
        ("databases", "kitty", DATA / "kitty-sites.db"),
        ("files", "kitty-configuration", ENV),
        ("files", "kitty-certificates", CERTS),
        ("files", "kitty-history", DATA / "history"),
    ):
        paths = [item.get("path") for item in config.get(section, []) if item.get("label") == label]
        require(paths == [str(path)], f"Unexpected backup source for {label}")


def release_revision(release):
    # The first Sites packages were installed under their full commit ID without a manifest.
    if re.fullmatch("[0-9a-f]{40}", release.name):
        return release.name
    manifest = json.loads((release / "release.json").read_text())
    revision = manifest["revision"]
    require(re.fullmatch("[0-9a-f]{40}", revision) and release.name == revision + "-" + checksum(release / "kitty")[:12]
            and release_files(release) == manifest["files"], "Current release differs from its manifest")
    return revision


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url):
    outgoing = Request(url, headers={"User-Agent": "KittyDeploymentCheck/1.0", "Accept": "text/html",
                                     "Host": PUBLIC.removeprefix("https://")})
    try:
        response = build_opener(ProxyHandler({}), NoRedirect()).open(outgoing, timeout=20)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(4 * 1024**2 + 1)
        require(len(body) <= 4 * 1024**2, "Unexpectedly large response")
        return response.status, response.headers, body


def check_http(origin, revision=None):
    if revision is not None:
        code, headers, body = request(origin + "/healthz")
        require(code == 200 and body.strip() == b"ok" and headers.get("X-Kitty-Revision") == revision,
                "Database/revision health check failed")
    for path in ("/", "/signin", "/signup"):
        code, _, body = request(origin + path)
        require(code == 200 and b"<html" in body.lower(), f"Page check failed: {path} HTTP {code}")
        if path == "/signin":
            # Preflight also checks the previous release, which may use stable paths.
            script = re.search(rb'src="(/assets/(?:([0-9a-f]{40})/)?js/passkeys\.js)"', body)
            require(script and (not script[2] or revision is None or script[2].decode() == revision),
                    "Missing or outdated sign-in script")
            code, _, body = request(origin + script[1].decode())
            require(code == 200 and b"navigator.credentials" in body, "Passkey runtime asset check failed")


def certificate_identity(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


def check_gemini(host, port, fingerprint, path="/"):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Gemini uses TOFU: compare the exact preserved identity, never silently trust a replacement.
    with socket.create_connection((host, port), timeout=15) as connection:
        with context.wrap_socket(connection, server_hostname=GEMINI_HOST) as tls:
            require(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == fingerprint,
                    "Gemini certificate identity changed")
            tls.sendall(("gemini://" + GEMINI_HOST + path + "\r\n").encode())
            with tls.makefile("rb") as response:
                body = response.read(4 * 1024**2 + 1)
            require(len(body) <= 4 * 1024**2 and body.startswith(b"20 "), "Gemini request failed")
            return body


def check_listener(output, port, pid):
    rows = output.splitlines()
    fields = rows[0].split() if len(rows) == 1 else []
    require(len(fields) >= 6 and fields[3] == f"127.0.0.1:{port}"
            and re.findall(r"pid=(\d+),", rows[0]) == [str(pid)], f"Unexpected listener on port {port}")


class Installer:
    def __init__(self, stage, system_root=Path("/")):
        self.stage = stage
        self.root = system_root / "opt/kitty-sites"
        self.current = self.root / "current"
        self.data = system_root / DATA.relative_to("/")
        self.database = self.data / "kitty-sites.db"
        self.history = self.data / "history"
        self.environment = system_root / ENV.relative_to("/")
        self.certs = system_root / CERTS.relative_to("/")
        self.unit = system_root / "etc/systemd/system" / SERVICE
        self.pending = self.root / "deployment-pending.json"
        self.backup_config = system_root / "etc/backuper/config.toml"
        self.backup_unit = system_root / "etc/systemd/system/backuper.service"
        self.backup_lock = system_root / "var/lib/backuper/job.lock"
        self.checks = system_root / "var/lib/kitty-deploy-checks"

    def run(self, arguments, timeout=180, check=True):
        with (self.stage / "install.private.log").open("ab") as log:
            result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=log, timeout=timeout)
            if result.returncode and check:
                log.write(result.stdout)
                command = " ".join(arguments[:2]) if arguments[0] == "systemctl" else arguments[0]
                raise DeploymentError(f"{command} failed (exit {result.returncode})")
        return result.stdout.decode().strip()

    def record(self, status, **fields):
        path = self.stage / "deployment.json"
        result = json.loads(path.read_text()) if path.exists() else {}
        result.update(status=status, **fields)
        private_write(path, json.dumps(result, indent=2) + "\n")

    def switch(self, release):
        link = self.root / (".current-" + uuid.uuid4().hex)
        link.symlink_to(release)
        link.replace(self.current)
        sync_directory(self.root)

    def permissions(self):
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.database) + suffix)
            if path.exists():
                require(path.is_file() and not path.is_symlink(), "Database path redirected")
                os.chown(path, self.user.pw_uid, self.user.pw_gid)
                path.chmod(0o600)

    def stop_service(self):
        self.run(["systemctl", "stop", SERVICE], timeout=150)
        require(self.run(["systemctl", "show", SERVICE, "-p", "MainPID", "--value"]) == "0"
                and not self.run(["ss", "-Hltn", f"( sport = :{HTTP_PORT} or sport = :{GEMINI_PORT} )"]),
                "Kitty has not stopped; preserving current state")

    def require_recovery(self, message):
        self.run(["systemctl", "disable", SERVICE], check=False)
        raise DeploymentError(message + "; inspect deployment-pending.json")

    def check_process(self, release):
        require(self.run(["systemctl", "is-active", SERVICE]) == "active", "Kitty is not active")
        pid = int(self.run(["systemctl", "show", SERVICE, "-p", "MainPID", "--value"]))
        require(pid > 1 and Path(f"/proc/{pid}/exe").resolve() == release / "kitty"
                and Path(f"/proc/{pid}/cwd").resolve() == release
                and Path(f"/proc/{pid}").stat().st_uid == self.user.pw_uid, "Unexpected executable/user")
        for port in (HTTP_PORT, GEMINI_PORT):
            check_listener(self.run(["ss", "-Hltnp", f"sport = :{port}"]), port, pid)
        environment = dict(item.split(b"=", 1) for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                           if b"=" in item)
        require(all(environment.get(key.encode()) == value.encode()
                    for key, value in sites_environment(self.environment.read_text()).items()),
                "Running environment differs from configuration")

    def wait_health(self, origin, revision):
        deadline = time.monotonic() + 30
        while True:
            try:
                code, headers, body = request(origin + "/healthz")
                if code == 200 and body.strip() == b"ok" and headers.get("X-Kitty-Revision") == revision:
                    return
            except (URLError, TimeoutError):
                pass
            require(time.monotonic() < deadline, "Kitty did not become healthy")
            time.sleep(0.25)

    def preflight(self, release, revision):
        self.checks.mkdir(mode=0o711, exist_ok=True)
        self.checks.chmod(0o711)
        trial = Path(tempfile.mkdtemp(prefix="check-", dir=self.checks))
        name = "kitty-check-" + uuid.uuid4().hex
        started = False
        try:
            before = snapshot(self.database, trial / "kitty.db")
            values = sites_environment(self.environment.read_text())
            (trial / "history").mkdir()
            ports = []
            for _ in range(2):
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    ports.append(listener.getsockname()[1])
            require(ports[0] != ports[1], "Ephemeral listener collision; retry rehearsal")
            values.update(KITTY_DB_PATH=str(trial / "kitty.db"),
                          KITTY_HISTORY_DIR=str(trial / "history"), HOME=str(trial),
                          KITTY_HTTP_ADDR=f"127.0.0.1:{ports[0]}", KITTY_GEMINI_ADDR=f"127.0.0.1:{ports[1]}",
                          KITTY_GEMINI_CERT=str(trial / CERT_FILES[0]), KITTY_GEMINI_KEY=str(trial / CERT_FILES[1]))
            private_write(trial / "kitty.env", write_environment(values))
            for name_part in CERT_FILES:
                shutil.copyfile(self.certs / name_part, trial / name_part)
            for path in [trial, *trial.iterdir()]:
                os.chown(path, self.user.pw_uid, self.user.pw_gid)
                path.chmod(0o700 if path.is_dir() else 0o600)
            sandbox = [
                "systemd-run", "--quiet", "--collect",
                "-p", "Type=exec", "-p", "User=" + ACCOUNT, "-p", "Group=" + ACCOUNT, "-p", "UMask=0077",
                "-p", "WorkingDirectory=" + str(release), "-p", "EnvironmentFile=" + str(trial / "kitty.env"),
                "-p", "NoNewPrivileges=true", "-p", "ProtectSystem=strict", "-p", "ProtectHome=true",
                "-p", "PrivateTmp=true", "-p", "PrivateDevices=true", "-p", "ReadWritePaths=" + str(trial),
                "-p", "InaccessiblePaths=" + str(self.data),
                "-p", "TimeoutStopSec=120", "-p", "SendSIGKILL=no",
                "-p", "IPAddressDeny=any", "-p", "IPAddressAllow=localhost",
                "-p", "StandardOutput=append:" + str(self.stage / "preflight.private.log"),
                "-p", "StandardError=append:" + str(self.stage / "preflight.private.log"),
            ]
            self.run([*sandbox, "--wait", "--unit=" + name + "-check", str(release / "kitty"), "check"])
            self.run([*sandbox, "--unit=" + name, str(release / "kitty")])
            started = True
            origin = f"http://127.0.0.1:{ports[0]}"
            self.wait_health(origin, revision)
            check_http(origin, revision)
            check_gemini("127.0.0.1", ports[1], certificate_identity(self.certs / CERT_FILES[0]))
            self.run(["systemctl", "stop", name])
            started = False
            require(read_digest(trial / "kitty.db") == before,
                    "Rehearsal changed database data/schema; review migration separately")
            self.record("preflight_passed", preflight_digest=before)
        finally:
            if started:
                self.run(["systemctl", "stop", name])
            shutil.rmtree(trial)

    def configuration(self):
        paths = (self.environment, self.unit, self.backup_config, self.backup_unit,
                 *(self.certs / name for name in CERT_FILES))
        require(all(path.is_file() and not path.is_symlink() for path in paths), "Missing or redirected configuration")
        return {str(path): checksum(path) for path in paths}

    def start(self, release, revision):
        self.permissions()
        self.run(["systemctl", "start", SERVICE])
        self.wait_health(LOCAL, revision)
        self.check_process(release)
        check_http(LOCAL, revision)
        check_gemini("127.0.0.1", GEMINI_PORT, certificate_identity(self.certs / CERT_FILES[0]))

    def activate(self, release, revision, previous, previous_revision, config):
        require(self.current.resolve() == previous and self.configuration() == config,
                "Release or configuration changed before cutover")
        self.check_process(previous)
        transaction = {"previous": str(previous), "previous_revision": previous_revision,
                       "release": str(release), "configuration_hashes": config}
        private_write(self.stage / "transaction.json", json.dumps(transaction, indent=2))
        private_write(self.pending, json.dumps({"receipt": str(self.stage), **transaction}, indent=2))
        original_digest = history = None
        try:
            self.stop_service()
            original_digest = snapshot(self.database, self.stage / "before.db")
            history = file_hashes(self.history)
            shutil.copytree(self.history, self.stage / "history", symlinks=True)
            require(file_hashes(self.stage / "history") == history, "History backup differs")
            self.record("backed_up", original_digest=original_digest)
            require(self.configuration() == config and self.current.resolve() == previous,
                    "Configuration or current release changed during backup")
            self.switch(release)
            self.start(release, revision)
            self.record("healthy", revision=revision, release=str(release))
        except BaseException:
            self.record("needs_recovery", original_digest=original_digest)
            try:
                self.stop_service()
            except Exception:
                self.require_recovery("Candidate shutdown unconfirmed; no rollback attempted")
            try:
                unchanged = (original_digest is not None and read_digest(self.database) == original_digest
                             and file_hashes(self.history) == history)
                same_config = self.configuration() == config and self.current.resolve() in (previous, release)
            except Exception:
                self.require_recovery("Could not verify state; no rollback attempted")
            if not unchanged:
                self.require_recovery("Data changed or snapshot failed; stopped and disabled without restoring old data")
            if not same_config:
                self.require_recovery("Operator configuration, certificates or release changed; no rollback attempted")
            self.switch(previous)
            self.start(previous, previous_revision)
            self.record("rolled_back")
            self.pending.unlink()
            raise

    def install(self):
        require(os.geteuid() == 0, "Run remote installer as root")
        os.umask(0o077)
        for path in (self.root, self.root / "releases", self.data, self.history, self.environment.parent, self.certs):
            require(path.is_dir() and path.resolve() == path, f"Missing or redirected Sites directory: {path}")
        with (self.root / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(not self.pending.exists(), "Interrupted deployment requires recovery")
            require(os.path.ismount("/mnt/volume-hel1-1"), "Required data volume is not mounted")
            metadata = json.loads((self.stage / "request.json").read_text())
            require(set(metadata) == {"archive_sha256", "rehearse"} and type(metadata["rehearse"]) is bool,
                    "Expected a Kitty Sites update request")
            previous = self.current.resolve()
            require(self.current.is_symlink() and previous.parent == self.root / "releases"
                    and (previous / "kitty").is_file(), "Unrecognized current Sites release")
            previous_revision = release_revision(previous)
            config = self.configuration()
            require(self.unit.read_bytes() == (previous / SERVICE).read_bytes()
                    and not self.run(["systemctl", "show", SERVICE, "-p", "DropInPaths", "--value"])
                    and self.run(["systemctl", "show", SERVICE, "-p", "NeedDaemonReload", "--value"]) == "no",
                    "Installed unit has operator changes")
            require(self.run(["systemctl", "is-enabled", SERVICE]) == "enabled", "Service is not enabled")
            check_backups(self.backup_config.read_text())
            require(self.backup_lock.is_file() and not self.backup_lock.is_symlink(), "Missing Backuper lock")
            self.user = pwd.getpwnam(ACCOUNT)
            require(self.user.pw_uid != 0 and self.user.pw_dir == str(DATA)
                    and self.user.pw_shell == "/usr/sbin/nologin", "Unexpected service account")
            require(self.database.is_file() and not self.database.is_symlink()
                    and all(path.stat().st_uid == self.user.pw_uid for path in (self.data, self.history, self.database)),
                    "Missing or unexpected Sites state")
            self.check_process(previous)
            fingerprint = certificate_identity(self.certs / CERT_FILES[0])
            check_http(LOCAL, previous_revision)
            check_http(PUBLIC, previous_revision)
            check_gemini(GEMINI_HOST, 1965, fingerprint)
            size = self.database.stat().st_size
            history_size = sum(path.stat().st_size for path in self.history.rglob("*") if path.is_file())
            require(shutil.disk_usage(self.root).free > history_size + size * 5 + 512 * 1024**2
                    and shutil.disk_usage(self.data.parent).free > size * 3 + 256 * 1024**2,
                    "Insufficient space for snapshots/release")
            require(checksum(self.stage / "release.tar") == metadata["archive_sha256"], "Upload checksum mismatch")
            unpacked = self.stage / "unpacked"
            unpacked.mkdir()
            extract(self.stage / "release.tar", unpacked)
            manifest = json.loads((unpacked / "release.json").read_text())
            revision, files = manifest["revision"], release_files(unpacked)
            require(re.fullmatch("[0-9a-f]{40}", revision) and manifest["architecture"] == platform.machine(),
                    "Invalid release revision/architecture")
            required = {"kitty", *(Path(name).name for name in PAYLOAD)}
            require(files == manifest["files"] and required <= files.keys()
                    and all(name in required or name.startswith(("assets/", "templates/")) for name in files),
                    "Release manifest/runtime payload mismatch")
            require((unpacked / SERVICE).read_bytes() == self.unit.read_bytes(),
                    "Service unit changes require a separate operator update")
            releases = self.root / "releases"
            release = releases / (revision + "-" + files["kitty"][:12])
            if release.exists():
                require(release_files(release) == files and release_revision(release) == revision, "Existing release differs")
            else:
                shutil.copytree(unpacked, release)
            for path in [release, *release.rglob("*")]:
                path.chmod(0o755 if path.is_dir() or path == release / "kitty" else 0o644)
                if path.is_file():
                    with path.open("rb") as content:
                        os.fsync(content.fileno())
            for path in sorted([release, *(path for path in release.rglob("*") if path.is_dir())],
                               key=lambda path: len(path.parts), reverse=True):
                sync_directory(path)
            sync_directory(releases)
            if previous == release:
                self.record("already_current", revision=revision, release=str(release))
                return
            self.preflight(release, revision)
            require(self.configuration() == config and self.current.resolve() == previous,
                    "Configuration/certificates changed during rehearsal")
            if metadata["rehearse"]:
                self.record("rehearsal_complete", revision=revision, release=str(release))
                return
            with self.backup_lock.open("rb") as backup_lock:
                fcntl.flock(backup_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.activate(release, revision, previous, previous_revision, config)
            check_http(PUBLIC, revision)
            check_gemini(GEMINI_HOST, 1965, fingerprint)
            self.record("verified_public")
            private_write(self.root / "deployed.json", (self.stage / "deployment.json").read_text())
            self.pending.unlink()


def ssh(host, arguments, **kwargs):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                           "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                           host, shlex.join(arguments)], check=True, **kwargs)


def run_installer(host, stage, identifier):
    try:
        ssh(host, [
            "systemd-run", "--quiet", "--wait", "--collect", "--unit=kitty-deploy-" + identifier,
            "-p", "Type=oneshot", "-p", "TimeoutStartSec=infinity", "-p", "UMask=0077",
            "-p", "StandardOutput=append:" + stage + "/install.private.log",
            "-p", "StandardError=append:" + stage + "/install.private.log",
            "/usr/bin/python3", "-B", stage + "/deploy_vps.py", "--install", stage,
        ])
    except subprocess.CalledProcessError:
        try:
            reason = ssh(host, ["cat", stage + "/failure.txt"], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True).stdout.strip()
        except subprocess.CalledProcessError:
            reason = "Remote result unknown; check kitty-deploy-" + identifier + " before retrying"
        raise DeploymentError(reason + "; receipt: " + stage) from None


def deploy(args):
    require(re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.@-]*", args.host), "Invalid SSH host")
    repository = Path(__file__).resolve().parents[1]

    def git(*arguments):
        return subprocess.check_output(["git", "-C", str(repository), *arguments], text=True).strip()

    require(not git("status", "--porcelain", "--untracked-files=no"), "Commit intended tracked changes first")
    revision = git("rev-parse", "HEAD")
    if not args.yes:
        action = "Rehearse without switching" if args.rehearse else "Deploy with a brief Kitty Sites stop"
        require(input(f"{action}: {revision[:12]} on {args.host}? [y/N] ").lower() == "y", "Cancelled")
    print("Only committed files are deployed; untracked files and local state are not included.", flush=True)
    with tempfile.TemporaryDirectory(prefix="kitty-deploy-") as directory:
        directory = Path(directory)
        source = directory / "source"
        source.mkdir()
        subprocess.run(["git", "-C", str(repository), "archive", "--format=tar",
                        "-o", str(directory / "source.tar"), revision], check=True)
        extract(directory / "source.tar", source)
        for tags in ("", "release"):
            subprocess.run(["go", "test", "-mod=readonly", "-tags", tags, "-count=1", "-timeout", "5m", "./..."],
                           cwd=source, check=True)
        subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_deploy*.py"],
                       cwd=source, check=True)
        require(git("rev-parse", "HEAD") == revision and not git("status", "--porcelain", "--untracked-files=no"),
                "Tracked source changed during validation")
        architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
        require(platform.system() == "Linux" and architecture, "Build on native Linux amd64 or arm64")
        payload = directory / "payload"
        payload.mkdir()
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-tags", "release",
                        "-ldflags", "-X main.buildRevision=" + revision, "-o", str(payload / "kitty"), "."],
                       cwd=source, env={**os.environ, "CGO_ENABLED": "1", "CC": "/usr/bin/gcc",
                                       "GOOS": "linux", "GOARCH": architecture}, check=True)
        for name in ("assets", "templates"):
            shutil.copytree(source / name, payload / name)
        for name in PAYLOAD:
            shutil.copyfile(source / name, payload / Path(name).name)
        (payload / "release.json").write_text(json.dumps({
            "revision": revision, "architecture": platform.machine(), "files": release_files(payload)}, indent=2))
        archive = directory / "release.tar"
        with tarfile.open(archive, "w") as output:
            for path in sorted(payload.iterdir()):
                output.add(path, arcname=path.name)
        metadata = {"archive_sha256": checksum(archive), "rehearse": args.rehearse}
        (directory / "request.json").write_text(json.dumps(metadata))
        identifier = uuid.uuid4().hex
        stage = "/root/kitty-deploy-backups/update-" + identifier
        ssh(args.host, ["install", "-d", "-m", "0700", stage])
        print("Private deployment receipt: " + stage, flush=True)
        subprocess.run(["scp", "-q", str(archive), str(directory / "request.json"), str(directory / "source.tar"),
                        str(source / "scripts/deploy_vps.py"), args.host + ":" + stage + "/"], check=True)
        run_installer(args.host, stage, identifier)
        print("Kitty operation completed; inspect " + stage + "/deployment.json", flush=True)


def main():
    if sys.argv[1:2] == ["--install"]:
        require(len(sys.argv) == 3 and re.fullmatch("/root/kitty-deploy-backups/update-[0-9a-f]{32}", sys.argv[2]),
                "Invalid receipt path")
        installer = Installer(Path(sys.argv[2]))
        try:
            installer.install()
        except BaseException as error:
            detail = str(error) if isinstance(error, DeploymentError) else type(error).__name__
            private_write(installer.stage / "failure.txt", detail + "\n")
            if installer.pending.exists():
                installer.record("needs_recovery")
            else:
                record = installer.stage / "deployment.json"
                previous = json.loads(record.read_text()) if record.exists() else {}
                if previous.get("status") != "rolled_back":
                    installer.record("failed", last_phase=previous.get("status"))
            raise
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", nargs="?", default="meadow-ubuntu-8gb-hel1-1")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--rehearse", action="store_true", help="Run only isolated production-copy startup checks")
    deploy(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        detail = str(error) if isinstance(error, DeploymentError) else type(error).__name__
        print("Deployment failed: " + detail, file=sys.stderr)
        raise SystemExit(1)
