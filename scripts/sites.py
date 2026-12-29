"""Package the sites edition or copy its offline state into a new directory."""

import argparse
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path


def package(destination):
    destination.mkdir()
    root = Path(__file__).resolve().parents[1]
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=root):
        revision += "-dirty"
    subprocess.run(
        ["go", "build", "-tags=release", "-trimpath", "-ldflags",
         f"-X main.buildRevision={revision}", "-o", str(destination / "kitty"), "."],
        cwd=root, check=True,
    )
    for directory in ("assets", "templates"):
        shutil.copytree(root / directory, destination / directory)
    for name in ("deploy/kitty-sites.service", "deploy/Caddyfile.sites.example",
                 "deploy/kitty-domains.service", "deploy/kitty-domains.timer",
                 "deploy/Caddyfile.shared.example", "scripts/kitty_domains.py",
                 "docs/running-sites.md", "LICENSE", ".env.example"):
        shutil.copy2(root / name, destination)


def copy_state(source, destination):
    if destination.is_relative_to(source) or source.is_relative_to(destination):
        raise ValueError("use a separate destination outside the original state")
    history = source / "history"
    if not history.is_dir():
        raise ValueError("expected a history directory")
    db = source / "kitty-sites.db"
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as original:
        if original.execute("PRAGMA user_version").fetchone() not in ((1,), (2,), (3,)):
            raise ValueError("not a sites database")
        sites = original.execute("SELECT repository, last_commit FROM sites").fetchall()
        destination.mkdir(mode=0o700)
        with closing(sqlite3.connect(destination / db.name)) as copy:
            original.backup(copy)
            if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("backup integrity check failed")
    shutil.copytree(history, destination / "history", symlinks=True)
    for repository, commit in sites:
        if commit:
            repo = destination / "history" / f"{repository}.git"
            subprocess.run(["git", "--git-dir", str(repo), "fsck", "--no-progress"],
                           check=True)
            subprocess.run(["git", "--git-dir", str(repo), "merge-base",
                            "--is-ancestor", commit, "HEAD"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("package").add_argument("destination", type=Path)
    state = commands.add_parser("copy-state", help="stop Kitty first; includes deploy keys")
    state.add_argument("source", type=Path)
    state.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.command == "package":
        package(args.destination.resolve())
    else:
        copy_state(args.source.resolve(), args.destination.resolve())
