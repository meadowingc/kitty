from contextlib import closing
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import deploy_vps as deploy


def create_database(path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("CREATE TABLE entries(id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT);"
                         "INSERT INTO entries(value) VALUES(CAST(X'80FF00' AS TEXT));")


BACKUP = '''[settings]
keep_last = 10
[[databases]]
label = "kitty"
path = "/mnt/volume-hel1-1/kitty-sites/kitty-sites.db"
[[databases]]
label = "other"
path = "/var/lib/other/data.db"
[[files]]
label = "kitty-certificates"
path = "/etc/kitty-sites/cert"
[[files]]
label = "kitty-history"
path = "/mnt/volume-hel1-1/kitty-sites/history"
[[files]]
label = "kitty-configuration"
path = "/etc/kitty-sites/kitty.env"
[[destinations.rclone]]
remote = "preserve:first"
keep_last = 2
drive_use_trash = false
'''
SITES_ENV = deploy.write_environment({**deploy.SETTINGS, "CSRF_AUTH_KEY": "fixture-with-at-least-32-bytes-not-a-real-secret",
                                      "KITTY_UPLOADS": "1", "KITTY_GIT_HOSTS": "github.com"})


class SafetyTests(unittest.TestCase):
    def test_check_http_uses_the_signin_release(self):
        revision = "a" * 40
        for path in ("/assets/js/passkeys.js", f"/assets/{revision}/js/passkeys.js"):
            with patch.object(deploy, "request", side_effect=[
                (200, {"X-Kitty-Revision": revision}, b"ok"),
                (200, {}, b"<html>"),
                (200, {}, f'<html><script src="{path}"></script>'.encode()),
                (200, {}, b"navigator.credentials"),
                (200, {}, b"<html>"),
            ]) as request:
                deploy.check_http(deploy.LOCAL, revision)
                request.assert_any_call(deploy.LOCAL + path)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = self.root / "source.db"
        create_database(self.db)

    def test_wal_snapshot_and_non_utf8_rows_preserved(self):
        with closing(sqlite3.connect(self.db)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("INSERT INTO entries(value) VALUES('WAL row')")
            writer.commit()
            snapshot = self.root / "snapshot.db"
            self.assertEqual(deploy.snapshot(self.db, snapshot), deploy.read_digest(self.db))
            self.assertEqual(deploy.read_digest(snapshot), deploy.read_digest(self.db))
            self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)

    def test_missing_and_redirected_databases_rejected(self):
        link = self.root / "link.db"
        link.symlink_to(self.db)
        for source in (self.root / "missing.db", link):
            with self.assertRaises(deploy.DeploymentError):
                deploy.snapshot(source, self.root / "copy.db")
        self.assertFalse((self.root / "missing.db").exists())

    def test_snapshot_never_overwrites_destination(self):
        before = self.db.read_bytes()
        with self.assertRaises(FileExistsError):
            deploy.snapshot(self.db, self.db)
        self.assertEqual(self.db.read_bytes(), before)

    def test_complete_digest_detects_data_schema_and_sequences(self):
        for mutation in ("INSERT INTO entries(value) VALUES('new')",
                         "ALTER TABLE entries ADD COLUMN other TEXT",
                         "UPDATE sqlite_sequence SET seq=100 WHERE name='entries'",
                         "PRAGMA user_version=2"):
            before = deploy.read_digest(self.db)
            with closing(sqlite3.connect(self.db)) as db:
                db.executescript(mutation)
            self.assertNotEqual(before, deploy.read_digest(self.db))

    def test_archive_rejects_traversal_links_and_duplicates(self):
        for names, link in ((["../escape"], False), (["/absolute"], False),
                            (["linked"], True), (["same", "./same"], False)):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with tarfile.open(root / "archive.tar", "w") as archive:
                    for name in names:
                        member = tarfile.TarInfo(name)
                        if link:
                            member.type, member.linkname = tarfile.SYMTYPE, "/elsewhere"
                            archive.addfile(member)
                        else:
                            member.size = 1
                            archive.addfile(member, io.BytesIO(b"x"))
                with self.assertRaises(deploy.DeploymentError):
                    deploy.extract(root / "archive.tar", root / "target")

    def test_nested_manifest_is_checksummed_and_links_rejected(self):
        (self.root / "assets").mkdir()
        (self.root / "assets/release.json").write_text("runtime file")
        (self.root / "release.json").write_text("manifest")
        self.assertIn("assets/release.json", deploy.release_files(self.root))
        self.assertNotIn("release.json", deploy.release_files(self.root))
        (self.root / "redirect").symlink_to(self.db)
        with self.assertRaises(deploy.DeploymentError):
            deploy.release_files(self.root)

    def test_sites_environment_preserves_options_and_requires_managed_guards(self):
        self.assertEqual(deploy.sites_environment(SITES_ENV)["KITTY_UPLOADS"], "1")
        for text in (SITES_ENV.replace("6836", "6835"), SITES_ENV.replace("kitty-sites.db", "kitty.db"),
                     SITES_ENV.replace("/history", "/elsewhere"), SITES_ENV + "GEMINI_PLAINTEXT=1\n",
                     SITES_ENV + "CSRF_AUTH_KEY=duplicate\n", SITES_ENV + "OTHER=$(command)\n"):
            with self.assertRaises(deploy.DeploymentError):
                deploy.sites_environment(text)

    def test_missing_or_redirected_backup_source_rejected(self):
        deploy.check_backups(BACKUP)
        for source in ("kitty-sites.db", "kitty-history", "/cert", "kitty.env"):
            with self.assertRaises(deploy.DeploymentError):
                deploy.check_backups(BACKUP.replace(source, "unexpected"))

    def test_only_single_service_owned_loopback_listener_is_accepted(self):
        line = 'LISTEN 0 4096 127.0.0.1:6836 0.0.0.0:* users:(("kitty",pid=123,fd=6))'
        deploy.check_listener(line, 6836, 123)
        for bad in ("", line.replace("123", "1234"), line.replace("127.0.0.1", "0.0.0.0"), line + "\n" + line):
            with self.assertRaises(deploy.DeploymentError):
                deploy.check_listener(bad, 6836, 123)

    def test_remote_failure_uses_only_sanitized_message(self):
        failure = subprocess.CalledProcessError(1, "ssh", stderr="private")
        result = SimpleNamespace(stdout="Unexpected listener on port 6836\n")
        with patch("deploy_vps.ssh", side_effect=[failure, result]) as ssh:
            with self.assertRaisesRegex(deploy.DeploymentError, "^Unexpected listener on port 6836; receipt: /stage$"):
                deploy.run_installer("host", "/stage", "abc")
            self.assertEqual(ssh.call_args.args[1], ["cat", "/stage/failure.txt"])
        with patch("deploy_vps.ssh", side_effect=failure):
            with self.assertRaisesRegex(deploy.DeploymentError, "Remote result unknown"):
                deploy.run_installer("host", "/stage", "abc")


class ActivationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        stage = self.root / "receipt"
        stage.mkdir()
        self.installer = deploy.Installer(stage, self.root)
        self.installer.user = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        self.previous = self.installer.root / "releases" / ("b" * 40)
        self.release = self.installer.root / "releases/next"
        self.previous.mkdir(parents=True)
        self.release.mkdir()
        self.installer.current.symlink_to(self.previous)
        self.installer.data.mkdir(parents=True)
        self.installer.history.mkdir()
        (self.installer.history / "checkpoint").write_text("original")
        self.installer.checks.parent.mkdir(parents=True)
        self.installer.environment.parent.mkdir(parents=True)
        self.installer.unit.parent.mkdir(parents=True)
        self.installer.backup_config.parent.mkdir(parents=True)
        self.installer.certs.mkdir()
        for name in deploy.CERT_FILES:
            (self.installer.certs / name).write_text("preserved " + name)
        self.installer.environment.write_text(SITES_ENV)
        self.installer.unit.write_text("sites unit")
        self.installer.backup_config.write_text(BACKUP)
        self.installer.backup_unit.write_text("backup unit")
        (self.previous / deploy.SERVICE).write_text("sites unit")
        (self.previous / "kitty").write_text("binary")
        create_database(self.installer.database)
        self.original = deploy.read_digest(self.installer.database)
        self.commands = []
        self.on_start = lambda: None
        self.enterContext(patch.object(self.installer, "run", side_effect=self.fake_run))
        self.enterContext(patch.object(self.installer, "wait_health"))
        self.enterContext(patch.object(self.installer, "check_process"))
        self.enterContext(patch("deploy_vps.certificate_identity", return_value="fixture"))
        self.enterContext(patch("deploy_vps.check_http"))
        self.enterContext(patch("deploy_vps.check_gemini"))

    def fake_run(self, arguments, **kwargs):
        self.commands.append(arguments)
        if arguments[:2] == ["systemctl", "start"]:
            self.on_start()
        if arguments[:2] == ["systemctl", "show"]:
            return "0"
        return ""

    def activate(self):
        self.installer.activate(self.release, "a" * 40, self.previous, deploy.release_revision(self.previous),
                                self.installer.configuration())

    def failure(self, mutation=None):
        def fail():
            self.on_start = lambda: None
            if mutation:
                mutation()
            raise deploy.DeploymentError("synthetic start failure")
        self.on_start = fail

    def test_success_preserves_full_state_and_pending_until_public_checks(self):
        before = self.installer.environment.read_bytes()
        self.activate()
        self.assertEqual(self.installer.current.resolve(), self.release)
        self.assertEqual(deploy.read_digest(self.installer.database), self.original)
        self.assertEqual(deploy.read_digest(self.installer.stage / "before.db"), self.original)
        self.assertEqual((self.installer.stage / "history/checkpoint").read_text(), "original")
        self.assertEqual(self.commands, [["systemctl", "stop", "kitty-sites.service"],
                                         ["systemctl", "show", "kitty-sites.service", "-p", "MainPID", "--value"],
                                         ["ss", "-Hltn", "( sport = :6836 or sport = :19668 )"],
                                         ["systemctl", "start", "kitty-sites.service"]])
        self.assertEqual(self.installer.environment.read_bytes(), before)
        self.assertTrue(self.installer.pending.exists())

    def test_unchanged_data_allows_binary_only_rollback(self):
        self.failure()
        with self.assertRaisesRegex(deploy.DeploymentError, "synthetic"):
            self.activate()
        self.assertEqual(self.installer.current.resolve(), self.previous)
        self.assertEqual(deploy.read_digest(self.installer.database), self.original)
        self.assertFalse(self.installer.pending.exists())
        self.assertEqual(self.installer.unit.read_text(), "sites unit")
        self.installer.wait_health.assert_called_with(deploy.LOCAL, "b" * 40)

    def test_accepted_data_or_schema_changes_refuse_rollback(self):
        for statement in ("INSERT INTO entries(value) VALUES('accepted')", "ALTER TABLE entries ADD COLUMN future TEXT"):
            with self.subTest(statement=statement):
                def mutate():
                    with closing(sqlite3.connect(self.installer.database)) as db:
                        db.executescript(statement)
                self.failure(mutate)
                with self.assertRaisesRegex(deploy.DeploymentError, "Data changed"):
                    self.activate()
                self.assertEqual(self.installer.current.resolve(), self.release)
                self.assertTrue(self.installer.pending.exists())
                self.assertIn(["systemctl", "disable", "kitty-sites.service"], self.commands)
                (self.installer.stage / "before.db").unlink()
                (self.installer.stage / "history/checkpoint").unlink()
                (self.installer.stage / "history").rmdir()
                self.installer.switch(self.previous)

    def test_changed_history_refuses_rollback(self):
        self.failure(lambda: (self.installer.history / "checkpoint").write_text("accepted"))
        with self.assertRaisesRegex(deploy.DeploymentError, "Data changed"):
            self.activate()
        self.assertEqual((self.installer.history / "checkpoint").read_text(), "accepted")
        self.assertEqual(self.installer.current.resolve(), self.release)

    def test_operator_configuration_is_preserved(self):
        self.failure(lambda: self.installer.environment.write_text("operator edit"))
        with self.assertRaisesRegex(deploy.DeploymentError, "Operator configuration"):
            self.activate()
        self.assertEqual(self.installer.environment.read_text(), "operator edit")
        self.assertTrue(self.installer.pending.exists())

    def test_certificate_changes_are_preserved_without_downgrade(self):
        self.failure(lambda: (self.installer.certs / "gemini_key.pem").write_text("operator replacement"))
        with self.assertRaisesRegex(deploy.DeploymentError, "certificates"):
            self.activate()
        self.assertEqual((self.installer.certs / "gemini_key.pem").read_text(), "operator replacement")
        self.assertEqual(self.installer.current.resolve(), self.release)

    def test_snapshot_failure_never_restores_old_data(self):
        with patch("deploy_vps.snapshot", side_effect=sqlite3.OperationalError("snapshot failed")):
            with self.assertRaisesRegex(deploy.DeploymentError, "snapshot failed"):
                self.activate()
        self.assertEqual(deploy.read_digest(self.installer.database), self.original)
        self.assertTrue(self.installer.pending.exists())

    def test_unconfirmed_stop_never_switches_release(self):
        with patch.object(self.installer, "stop_service", side_effect=deploy.DeploymentError("still running")):
            with self.assertRaisesRegex(deploy.DeploymentError, "shutdown unconfirmed"):
                self.activate()
        self.assertEqual(self.installer.current.resolve(), self.previous)
        self.assertFalse((self.installer.stage / "before.db").exists())

    def test_rehearsal_is_isolated_and_leaves_source_unchanged(self):
        self.installer.preflight(self.release, "a" * 40)
        check, launch = [command for command in self.commands if command[0] == "systemd-run"]
        self.assertEqual(check[-1], "check")
        self.assertIn("--wait", check)
        for option in ("IPAddressDeny=any", "IPAddressAllow=localhost", "User=kitty-sites", "ProtectSystem=strict",
                       "ProtectHome=true", "SendSIGKILL=no", "InaccessiblePaths=" + str(self.installer.data)):
            self.assertIn(option, launch)
        self.assertEqual(deploy.read_digest(self.installer.database), self.original)
        self.assertEqual(list(self.installer.checks.iterdir()), [])

    def test_rehearsal_schema_changes_are_rejected_and_cleaned(self):
        original_run = self.fake_run
        trial = None

        def altered(arguments, **kwargs):
            nonlocal trial
            if arguments[0] == "systemd-run":
                env = Path(next(arg.split("=", 1)[1] for arg in arguments if arg.startswith("EnvironmentFile=")))
                trial = Path(deploy.read_environment(env.read_text())["KITTY_DB_PATH"])
                self.assertEqual(deploy.read_environment(env.read_text())["KITTY_HISTORY_DIR"], str(trial.parent / "history"))
            if arguments[:2] == ["systemctl", "stop"] and trial:
                with closing(sqlite3.connect(trial)) as db:
                    db.executescript("ALTER TABLE entries ADD COLUMN future TEXT")
            return original_run(arguments, **kwargs)

        with patch.object(self.installer, "run", side_effect=altered):
            with self.assertRaisesRegex(deploy.DeploymentError, "Rehearsal changed"):
                self.installer.preflight(self.release, "a" * 40)
        self.assertEqual(deploy.read_digest(self.installer.database), self.original)
        self.assertEqual(list(self.installer.checks.iterdir()), [])

    def run_install(self, rehearse):
        installer = self.installer
        installer.backup_lock.parent.mkdir(parents=True)
        installer.backup_lock.touch()
        for name in deploy.PAYLOAD:
            (self.release / Path(name).name).write_text("sites unit")
        (self.release / "kitty").write_text("new binary")
        manifest = {"revision": "a" * 40, "architecture": deploy.platform.machine(),
                    "files": deploy.release_files(self.release)}
        (self.release / "release.json").write_text(json.dumps(manifest))
        archive = installer.stage / "release.tar"
        with tarfile.open(archive, "w") as output:
            for path in self.release.iterdir():
                output.add(path, arcname=path.name)
        (installer.stage / "request.json").write_text(json.dumps({
            "archive_sha256": deploy.checksum(archive), "rehearse": rehearse}))

        def command(args, **kwargs):
            if "NeedDaemonReload" in args:
                return "no"
            if "DropInPaths" in args:
                return ""
            if "is-enabled" in args:
                return "enabled"
            return self.fake_run(args, **kwargs)

        user = SimpleNamespace(pw_uid=os.getuid() or 987, pw_gid=os.getgid(), pw_dir=str(deploy.DATA),
                               pw_shell="/usr/sbin/nologin")
        with patch.object(installer, "run", side_effect=command), \
                patch("deploy_vps.os.geteuid", return_value=0), patch("deploy_vps.os.umask"), \
                patch("deploy_vps.os.path.ismount", return_value=True), \
                patch("deploy_vps.pwd.getpwnam", return_value=user):
            if os.getuid() == 0:
                for path in (installer.data, installer.history, installer.database):
                    os.chown(path, user.pw_uid, user.pw_gid)
            installer.install()
        return json.loads((installer.stage / "deployment.json").read_text())

    def test_rehearsal_never_switches_or_stops_live_service(self):
        result = self.run_install(True)
        self.assertEqual(result["status"], "rehearsal_complete")
        self.assertEqual(self.installer.current.resolve(), self.previous)
        self.assertNotIn(["systemctl", "stop", deploy.SERVICE], self.commands)
        self.assertFalse(self.installer.pending.exists())

    def test_update_from_sites_package_to_verified_manifest(self):
        result = self.run_install(False)
        self.assertEqual(result["status"], "verified_public")
        release = self.installer.current.resolve()
        self.assertEqual(deploy.release_revision(release), "a" * 40)
        self.assertTrue((release / "kitty_domains.py").is_file())
        self.assertFalse(self.installer.pending.exists())
        (release / "kitty_domains.py").write_text("altered")
        with self.assertRaisesRegex(deploy.DeploymentError, "manifest"):
            deploy.release_revision(release)


if __name__ == "__main__":
    unittest.main()
