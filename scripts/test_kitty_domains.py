import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import kitty_domains as domains


class DomainRoutes(unittest.TestCase):
    def test_only_exact_external_names(self):
        self.assertEqual(domains.render(["www.example.net"], ["example.org"]),
                         "https://www.example.net {\n\timport kitty_custom\n}\n")
        for name in ["example.org", "app.example.org", "*.example.net", "bad.example.net\n}",
                     "127.0.0.1", "local", "-host.example.com", "bad.example.net:443"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                domains.render([name], ["example.org"])

    @patch("subprocess.run")
    def test_unchanged_and_failed_updates(self, run):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.caddy"
            domains.sync(path, "previous")
            self.assertEqual(run.call_count, 2)
            run.reset_mock()
            domains.sync(path, "previous")
            run.assert_not_called()
            run.side_effect = [None, subprocess.CalledProcessError(1, "reload")]
            with self.assertRaises(subprocess.CalledProcessError):
                domains.sync(path, "next")
            self.assertEqual(path.read_text(), "previous")
