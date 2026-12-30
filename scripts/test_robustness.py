"""Verify the scheduled report without installing a toolchain or running the targets."""

import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import robustness as runner


class RobustnessTests(unittest.TestCase):
    def setUp(self):
        self.manifest = tomllib.loads((runner.ROOT / "fuzz/Cargo.toml").read_text())
        self.specs = self.manifest["package"]["metadata"]["robustness"]

    def test_inventory_and_synthetic_hello(self):
        self.assertEqual(set(self.specs), {entry["name"] for entry in self.manifest["bin"]})
        # The target reads a three-byte selector then 5 * size bytes of content.
        # A QUIC CRYPTO frame carries the handshake without its TLS record header.
        tls = (runner.ROOT / "fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin").read_bytes()
        hello = tls[59:]
        self.assertEqual(len(hello), 152)
        path = self.specs["fuzz_quic_hello"]["fixtures"][0]
        self.assertEqual((runner.ROOT / path).read_bytes(), bytes.fromhex("00 00 20 06 00 40 98") + hello)

    @patch("robustness.subprocess.run")
    def test_replay_requires_confirmation_for_each_fixture(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stderr="Executed a in 0 ms")
        status, _ = runner.replay("target", ["a", "b"])
        self.assertEqual(status, "skipped")
        run.return_value.stderr += "\nExecuted b in 0 ms"
        self.assertEqual(runner.replay("target", ["a", "b"])[0], "passed")
        command = run.call_args.args[0]
        self.assertIn(f"-seed={runner.SEED}", command)
        self.assertIn("-runs=1", command)
        self.assertEqual(run.call_args.kwargs["timeout"], runner.TIMEOUT)
        run.side_effect = subprocess.TimeoutExpired(command, runner.TIMEOUT)
        self.assertEqual(runner.replay("target", ["a", "b"])[0], "failed")

    @patch("robustness.replay")
    def test_missing_coverage_never_counts_as_success(self, replay):
        del self.specs["fuzz_decode_packet"]
        replay.return_value = ("passed", "ok")
        summary, ok = runner.report(self.manifest, "test rustc", True)
        self.assertFalse(ok)
        self.assertIn("fuzz_decode_packet` | unassigned | — | skipped", summary)
        self.assertEqual(summary.count("| passed |"), len(self.specs))
        summary, ok = runner.report(self.manifest, "test rustc", False)
        self.assertFalse(ok)
        self.assertEqual(summary.count("| skipped |"), len(self.manifest["bin"]))

    @patch("robustness.build", return_value=("test rustc", True))
    @patch("robustness.replay")
    def test_failure_writes_a_full_job_summary_and_fails_the_job(self, replay, _build):
        outcomes = {"fuzz_capture_reader": ("failed", "exit 1"), "fuzz_decode_packet": ("skipped", "missing")}
        replay.side_effect = lambda name, fixtures: outcomes.get(name, ("passed", "ok"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary"
            with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(path)), patch("builtins.print"):
                self.assertEqual(runner.main(), 1)
            summary = path.read_text()
        self.assertIn("test rustc", summary)
        self.assertEqual(summary.count("| passed |"), len(self.specs) - len(outcomes))
        for status in ("failed", "skipped"):
            self.assertEqual(summary.count(f"| {status} |"), 1)
        for target, spec in self.specs.items():
            self.assertIn(f"`{target}` | {spec['owner']}", summary)


if __name__ == "__main__":
    unittest.main()
