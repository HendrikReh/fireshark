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

    @patch.object(dist.ci_macos, "take_credentials", return_value=None)
    @patch.object(dist.mac, "team_id", return_value="AB12345678")
    @patch.object(dist.mac, "app_zip")
    @patch.object(dist, "tools_zip", side_effect=SystemExit("Rejected"))
    def test_rejection_prevents_both_downloads(self, tools, viewer, team, credentials):
        with fixture(), self.assertRaises(SystemExit):
            try:
                dist.package("v1.0.0")
            finally:
                self.assertEqual(list(Path("target/dist").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
