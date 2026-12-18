"""Verify the standalone tool ZIP without Apple credentials."""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import distribute_macos as dist


@contextmanager
def fixture():
    with tempfile.TemporaryDirectory() as tmp:
        cwd = Path.cwd()
        try:
            os.chdir(tmp)
            Path("target/release").mkdir(parents=True)
            for name in dist.BINARIES:
                (Path("target/release") / name).write_bytes(b"cargo")
            for name in ("LICENSE", "COPYRIGHT"):
                Path(name).write_bytes(b"notice")
            yield
        finally:
            os.chdir(cwd)


class ArchiveTests(unittest.TestCase):
    @patch.object(dist.mac, "run")
    @patch.object(dist.mac, "verify")
    @patch.object(dist.mac, "notarize")
    @patch.object(dist.mac, "identity", return_value="signer")
    def test_submit_signed_copies_without_changing_cargo_outputs(self, identity, submit, verify, run):
        with fixture(), patch.object(dist.mac, "sign", side_effect=lambda p, _: p.write_bytes(b"signed")):
            path = Path("release.zip")
            dist.tools_zip(path, "AB12345678")
            submit.assert_called_once_with(path)
            self.assertEqual(verify.call_count, len(dist.BINARIES))
            with zipfile.ZipFile(path) as archive:
                for name in dist.BINARIES:
                    self.assertEqual(archive.read(name), b"signed")
                    self.assertEqual((Path("target/release") / name).read_bytes(), b"cargo")

    @patch.object(dist.mac, "team_id", return_value=None)
    def test_publication_requires_the_signing_mac(self, team):
        with self.assertRaises(SystemExit):
            dist.package("v1.0.0", publish=True)

    def test_only_publish_after_both_verified_archives(self):
        def fake_viewer(app, archive, team, helpers):
            self.assertEqual(helpers, ["Contents/Helpers/fireshark"])
            archive.write_bytes(b"viewer")

        def fake_tools(archive, team):
            archive.write_bytes(b"tools")

        with fixture(), patch.dict(os.environ, {}, clear=True), \
                patch.object(dist.mac, "team_id", return_value="AB12345678"), \
                patch.object(dist.mac, "app_zip", fake_viewer), patch.object(dist, "tools_zip", fake_tools), \
                patch.object(dist, "check_tag") as check, patch.object(dist.mac, "run") as run:
            dist.package("v1.0.0-rc.1", publish=True)
            self.assertEqual(check.call_count, 2)
            args = run.call_args.args
            self.assertEqual(args[:4], ("gh", "release", "create", "v1.0.0-rc.1"))
            self.assertIn("--verify-tag", args)
            self.assertIn("--prerelease", args)
            self.assertIn("--latest=false", args)
            self.assertEqual([p.name for p in args[-3:]], [
                "Fireshark-v1.0.0-rc.1-macOS-arm64.zip",
                "fireshark-v1.0.0-rc.1-aarch64-apple-darwin.zip", "SHA256SUMS"])

    def test_read_only_verification_rejects_bad_checksum_before_unpacking(self):
        def download(*args):
            self.assertEqual(args[:3], ("gh", "release", "download"))
            (args[-1] / args[-3]).write_bytes(b"bad")

        with patch.object(dist.mac, "run", download), self.assertRaisesRegex(SystemExit, "checksum"):
            dist.verify_published("v1.0.0")

    @patch.object(dist.subprocess, "check_output", side_effect=["head", b"", "tag"])
    def test_publish_rejects_moved_tag(self, output):
        with self.assertRaisesRegex(SystemExit, "HEAD"):
            dist.check_tag("v1.0.0")

    @patch.object(dist.mac, "team_id", return_value="AB12345678")
    @patch.object(dist.mac, "app_zip")
    @patch.object(dist, "tools_zip", side_effect=SystemExit("Rejected"))
    def test_rejection_prevents_both_downloads(self, tools, viewer, team):
        with fixture(), self.assertRaises(SystemExit):
            try:
                dist.package("v1.0.0")
            finally:
                self.assertEqual(list(Path("target/dist").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
