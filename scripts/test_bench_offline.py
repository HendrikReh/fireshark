"""Fast checks for the offline measurement contract. No macOS utilities needed."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bench_offline as bench


class OfflineTests(unittest.TestCase):
    def test_nearest_rank_and_median_absolute_deviation(self):
        values = [10_000, *range(1, 20)]
        self.assertEqual(bench.summary(values),
                         {"n": 20, "median": 10.5, "p95": 19, "mad": 5})
        self.assertEqual(bench.summary([1, 1, 2])["p95"], 2)

    def test_dense_capture_restarts_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = (Path(tmp) / name for name in ("first", "second"))
            for path in (first, second):
                bench.dense(path, "before")
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_incomplete_decoder_series_is_rejected(self):
        with patch.object(bench.subprocess, "check_output", return_value="mix,packets\n"):
            with self.assertRaisesRegex(RuntimeError, "workload set"):
                bench.decode("unused", 1, {})

    def test_published_series_and_corpus(self):
        reports = bench.ROOT / "docs/benchmarks"
        baseline = json.loads((reports / "offline-m4-pro.json").read_text())
        previous = json.loads((reports / "index-m4-pro.json").read_text())
        self.assertFalse(baseline["smoke"])
        self.assertEqual(baseline["corpora"]["trace"]["digest"], previous["corpus_digest"])
        self.assertEqual(baseline["series"],
                         {k: bench.summary(v) for k, v in baseline["samples"].items()})
        for key in ("page_app_ms", "page_time_ms", "detail_split_tls_ms", "changes_page_ms",
                    "compound_per_s", "decode_mixed_per_s"):
            self.assertGreaterEqual(baseline["series"][key]["n"], 20)
        for key in ("trace_import_seconds", "trace_index_bytes", "trace_peak_import_rss_bytes"):
            self.assertGreaterEqual(baseline["series"][key]["n"], 3)


if __name__ == "__main__":
    unittest.main()
