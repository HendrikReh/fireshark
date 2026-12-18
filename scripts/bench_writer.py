#!/usr/bin/env python3
"""Compare the ignored recording_costs tests with one and four offline writers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import statistics
import subprocess
import tempfile


def profile(exe, root):
    output = subprocess.check_output(
        [exe, "recording_costs", "--ignored", "--nocapture"],
        env=dict(os.environ, TMPDIR=str(root)), text=True, timeout=60)
    rows = [json.loads(line[8:]) for line in output.splitlines() if line.startswith("PROFILE ")]
    if len(rows) != 96 or not all(any(r["rotation"] == rot for r in rows) for rot in (True, False)):
        raise RuntimeError("expected 96 segments including both fill and rotation")
    for row in rows:
        row["total_ns"] = sum(value for key, value in row.items() if key.endswith("_ns"))
        for key, value in row.pop("journal_io", {}).items():
            row["vfs_" + key] = value
        for key, value in row.pop("database_io", {}).items():
            row["db_" + key] = value
    return rows


def summarize(rows, rotation):
    selected = [r for r in rows if r["rotation"] == rotation]
    metrics = {}
    for key in selected[0]:
        if key == "rotation":
            continue
        values = sorted(r[key] for r in selected)
        metrics[key] = dict(median=statistics.median(values), p95=values[math.ceil(0.95 * len(values)) - 1])
    return dict(segments=len(selected), totals_ns=sum(r["total_ns"] for r in selected), **metrics)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="previous release-mode monitor test executable")
    parser.add_argument("--candidate", type=Path, required=True, help="updated release-mode monitor test executable")
    parser.add_argument("--repeats", type=int, default=4)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 100:
        parser.error("--repeats must be between 1 and 100")
    builds = [("baseline", args.baseline.resolve(strict=True)), ("candidate", args.candidate.resolve(strict=True))]
    digests = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in builds}
    print(json.dumps(dict(kind="offline_recording_costs", platform=platform.platform(),
                          binary_sha256=digests, repeats=args.repeats)), flush=True)
    with tempfile.TemporaryDirectory(dir=builds[1][1].parent) as tmp, ThreadPoolExecutor(4) as pool:
        for workers in (1, 4):
            for i in range(args.repeats):
                for name, exe in (reversed(builds) if i % 2 else builds):
                    before = resource.getrusage(resource.RUSAGE_CHILDREN)
                    jobs = [pool.submit(profile, exe, tmp) for _ in range(workers)]
                    rows = [r for job in jobs for r in job.result()]
                    after = resource.getrusage(resource.RUSAGE_CHILDREN)
                    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
                    print(json.dumps(dict(build=name, run=i + 1, workers=workers, cpu_us=round(cpu * 1e6),
                                          involuntary_switches=after.ru_nivcsw - before.ru_nivcsw,
                                          fill=summarize(rows, False), rotation=summarize(rows, True))), flush=True)


if __name__ == "__main__":
    main()
