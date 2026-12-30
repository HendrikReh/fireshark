"""Deterministic tests for the reporting policy. Never benchmark a CI runner here."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bench_regression as runner
import perf_report as report


def run(speed=100, evidence="same frames"):
    return {"samples": {"decode_mixed_per_s": [speed]}, "evidence": {"digest": evidence}}


class RegressionTests(unittest.TestCase):
    def test_exact_alert_boundaries_and_direction(self):
        for name, direction, warning, review in [
            ("decode_dns_per_s", -1, 5, 10),
            ("trace_peak_import_rss_bytes", 1, 5, 10),
            ("trace_index_bytes", 1, 10, 20),
            ("page_app_ms", 1, 10, 20),
        ]:
            for delta, expected in [(-review, "clear"), (warning - 1, "clear"),
                                    (warning, "warning"), (review - 1, "warning"),
                                    (review, "review")]:
                with self.subTest(metric=name, change=delta):
                    row = report.compare(name, [100] * 5, [100 + direction * delta] * 5)
                    self.assertEqual(row["adverse_pct"], delta)
                    self.assertEqual(row["status"], expected)

    def test_noisy_small_and_zero_samples(self):
        for values in ([90, 130, 115], [119, 120, 121], [140, 180, 130], [125, 125]):
            row = report.compare("page_time_ms", [100] * len(values), values)
            self.assertEqual(row["status"], "inconclusive")
        row = report.compare("page_time_ms", [0] * 3, [0, 3, 5])
        self.assertEqual(row["absolute"], 3)
        self.assertIsNone(row["adverse_pct"])

    def test_invalid_or_incomplete_series_fail(self):
        for values in ([], [100, 101], [-1], [float("inf")], [float("nan")]):
            with self.assertRaises(ValueError):
                report.compare("page_time_ms", [100], values)
        for faulty in ({}, {"decode_mixed_per_s": []}, {"decode_mixed_per_s": [50, 80]}):
            with self.assertRaises(ValueError):
                report.assess([{"baseline": run(), "candidate": dict(run(), samples=faulty)}])

    def test_latency_uses_each_runs_tail_and_keeps_budget_separate(self):
        def page(last):
            return {"samples": {"page_app_ms": [10] * 18 + [last, 300]}, "evidence": {"ok": 1}}
        result = report.assess([{"baseline": page(100), "candidate": page(120)}] * 3)
        self.assertEqual(result["comparisons"]["page_app_ms"]["status"], "review")
        self.assertEqual(result["budgets"]["page_app_ms"], {"target": 250, "worst": 120})
        self.assertEqual(result["parity"], "passed")

    def test_wrong_process_and_missing_frames_are_rejected(self):
        helper = {"status": "observed", "name": "TraceHelper", "pid": 52}
        client = {"status": "observed", "name": "TraceClient", "pid": 41}
        missing = {"status": "missing"}
        resolver = {"status": "observed", "name": "Resolver", "pid": 7}
        reused = {"status": "observed", "name": "NewProcess", "pid": 41}
        direct = [resolver, resolver, helper, missing, helper, helper, client,
                  {"status": "conflicting"}, reused]
        hits = [{"frame": {"frame_number": num, "process": owner,
                           "effective_process": client if owner == helper else missing},
                 "app_candidate": "Trace" if owner == client else None,
                 "effective_app_candidate": "Trace" if owner == helper else None}
                for num, owner in enumerate(direct, 1)]
        self.assertEqual(runner.labels(hits)["conflicting"], 1)
        with self.assertRaises(ValueError):
            runner.labels(hits[:-1])
        hits[3]["app_candidate"] = "Trace"
        with self.assertRaises(ValueError):
            runner.labels(hits)

    def test_scheduled_pairs_alternate_against_one_shared_corpus(self):
        order = []

        def observe(binaries, directory, mixes):
            order.append(binaries["cli"])
            self.assertIs(mixes, corpus)
            sample = run()
            sample["evidence"]["coverage"] = {"frames": 9}
            return sample

        corpus = object()
        results, pairs = {}, []
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(runner, "baseline"), \
             patch.object(runner, "build", side_effect=[{"cli": "base"}, {"cli": "head"}]), \
             patch.object(runner.bench, "environment", side_effect=[{}, {}]), \
             patch.object(runner.bench, "generate", return_value=corpus), \
             patch.object(runner.shutil, "disk_usage") as disk, \
             patch.object(runner, "integrated", side_effect=observe), \
             patch("builtins.print"):
            disk.return_value.free = 20 * 1024**3
            runner.run("scheduled", "6589bb4", Path(tmp), results, pairs)
        self.assertEqual(order, ["base", "head", "head", "base", "base", "head"])
        self.assertEqual(results["parity"], "passed")
        self.assertEqual(results["coverage"], {"frames": 9})

    def test_one_mismatch_overrides_faster_results_and_keeps_artifact(self):
        pairs = [{"baseline": run(), "candidate": run(500)} for _ in range(3)]
        pairs[1]["candidate"] = run(500, "different frame")
        result = report.assess(pairs)
        self.assertIn("failed in pair 2", result["parity"])
        self.assertFalse(result["comparisons"])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v1"
            with patch.object(runner, "ROOT", Path(tmp)), \
                 patch.object(runner, "git", return_value="6589bb4"), \
                 patch.object(runner.sys, "platform", "darwin"), \
                 patch.object(runner.sys, "argv", ["bench", "--tier", "pr", "--base", "HEAD",
                                                  "--out", str(out)]), \
                 patch.object(runner, "run", side_effect=lambda *a: a[-2].update(result)), \
                 patch.dict(runner.os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                 patch("builtins.print"):
                self.assertEqual(runner.main(), 1)
            saved = json.loads((out / "report.json").read_text())
            self.assertEqual(saved["parity"], result["parity"])
            for line in (out / "SHA256SUMS").read_text().splitlines():
                digest, name = line.split()
                self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)
            with self.assertRaises(FileExistsError):
                report.publish(out, saved, [])


if __name__ == "__main__":
    unittest.main()
