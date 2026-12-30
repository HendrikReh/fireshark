#!/usr/bin/env python3
"""Repeat synthetic offline workloads on macOS and emit a portable JSON report."""
import argparse
from contextlib import closing
import csv
import hashlib
import json
import math
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile

import bench_index as index

ROOT = index.ROOT
SMOKE = index.FIXTURES / "smoke"
sys.path.insert(0, str(SMOKE))
import blocks
import packets


def dense(path, prefix):
    """Two captures with disjoint sets of 2,048 named, successful TLS connections."""
    packets.clock = index.EPOCH * 1000
    with path.open("xb") as out:
        out.write(blocks.section() + blocks.interface(1, "en0"))
        for i in range(2048):
            packets.frames.clear()
            name = f"{prefix}{i:04}.example"
            host = f"198.51.100.{1 + i % 254}"
            packets.lookup(i, name, host, client=(packets.CLIENT, 53000 + i))
            conn = packets.Connection(10000 + i, (host, 443)).open()
            conn.tls(name)
            conn.close()
            for at, frame in packets.frames:
                out.write(blocks.packet(0, frame, at * 1000))


def summary(values):
    """Nearest-rank p95 and robust spread, in the series' own units."""
    mid = statistics.median(values)
    return {
        "n": len(values),
        "median": round(mid, 6),
        "p95": round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 6),
        "mad": round(statistics.median(abs(x - mid) for x in values), 6),
    }


def describe(segments):
    digest = "".join(s["sha256"] for s in segments).encode()
    return {
        "digest": hashlib.sha256(digest).hexdigest(),
        **{key: sum(s[key] for s in segments) for key in ("bytes", "frames", "streams")},
    }


def collect(cli, directory, mixes, repeats, samples, observe=None):
    corpora = {}
    for run in range(repeats):
        for name, paths in mixes.items():
            db = directory / f"{name}.sqlite"
            print(f"Importing {name} ({run + 1}/{repeats})", file=sys.stderr)
            segments, metrics = index.fresh_import(cli, db, paths)
            if name == "trace":
                first, pages = index.queries(cli, db, 20, observe)
                metrics["first_page_ms"] = first
                for query, values in pages.items():
                    samples.setdefault(f"page_{query}_ms", []).extend(values)
            index.verify(cli, db, segments)
            for key, value in metrics.items():
                samples.setdefault(f"{name}_{key}", []).append(value)
            corpus = describe(segments)
            if corpora.setdefault(name, corpus) != corpus:
                raise RuntimeError("corpus identity or counts changed between runs")
            if run + 1 < repeats:
                db.unlink()
    return corpora


def decode(binary, repeats, samples):
    allocations = {}
    for _ in range(repeats):
        seen = set()
        rows = subprocess.check_output([binary], text=True).splitlines()
        for row in csv.DictReader(rows):
            mix = row.pop("mix")
            if mix in seen:
                raise RuntimeError(f"duplicate decoder workload {mix}")
            seen.add(mix)
            rate = int(row.pop("packets")) * 1e9 / int(row.pop("elapsed_ns"))
            samples.setdefault(f"decode_{mix}_per_s", []).append(rate)
            counts = {key: int(value) for key, value in row.items()}
            if allocations.setdefault(mix, counts) != counts:
                raise RuntimeError(f"allocation counts changed for {mix}")
        if seen != {"plain", "http", "dns", "dns_tcp", "mixed"}:
            raise RuntimeError("unexpected decoder workload set")
    return allocations


def environment(binaries):
    def read(*args):
        return subprocess.check_output(args, cwd=ROOT, text=True).strip()

    mode = re.search(r"\bpowermode\s+(\d+)", read("pmset", "-g"))
    return {
        "commit": read("git", "rev-parse", "HEAD"),
        "profile": "release",
        "cpu": read("sysctl", "-n", "machdep.cpu.brand_string"),
        "memory_bytes": int(read("sysctl", "-n", "hw.memsize")),
        "macos": platform.mac_ver()[0],
        "arch": platform.machine(),
        "power_mode": mode.group(1) if mode else "unavailable",
        "thermal_before": read("pmset", "-g", "therm").splitlines(),
        "storage": "external volume" if binaries[0].is_relative_to("/Volumes") else "local path",
        "free_bytes_before": shutil.disk_usage(binaries[0].parent).free,
        "rustc": read("rustc", "--version"),
        "python": platform.python_version(),
        "binary_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in binaries},
    }


def generate(directory, quick):
    size = (4 if quick else 1024) * index.MIB
    trace = [directory / f"part-{i}.pcapng" for i in range(index.SEGMENTS)]
    for i, path in enumerate(trace):
        index.generate(path, i, size)
    pair = [directory / f"{key}.pcapng" for key in ("before", "after")]
    for path in pair:
        dense(path, path.stem)
    split = directory / "split-tls-acks.pcapng"
    shutil.copyfile(SMOKE / split.name, split)
    return {"trace": trace, "dense": [*pair, split]}


def measure(directory, binaries, quick):
    cli, decoder, operations = binaries
    mixes = generate(directory, quick)
    samples = {}
    corpora = collect(cli, directory, mixes, 1 if quick else 3, samples)
    uri = (directory / "trace.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
    allocations = decode(decoder, 2 if quick else 20, samples)
    result = json.loads(subprocess.check_output([operations, directory]))
    for row in result.pop("samples"):
        for key, value in row.items():
            samples.setdefault(key, []).append(value)
    # Compute summaries from the exact published samples, including rounding.
    samples = {key: [round(v, 6) for v in values] for key, values in sorted(samples.items())}
    return {
        "corpora": corpora,
        "index_version": version,
        "evidence_sha256": result.pop("evidence_sha256"),
        "filter_work": result,
        "allocations": allocations,
        "series": {key: summary(values) for key, values in samples.items()},
        "samples": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="smoke test only, 40 MiB mixed input")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS time -l and sysctl")
    release = ROOT / "target/release"
    binaries = [release / name for name in
                ("fireshark", "examples/dispatch_cost", "examples/offline_cost")]
    if not all(p.is_file() for p in binaries):
        parser.error("build all release binaries first (see docs/benchmarks/offline.md)")
    if shutil.disk_usage(release).free < (512 if args.quick else 20480) * index.MIB:
        parser.error("insufficient free space on the benchmark volume")
    report = {"smoke": args.quick, "environment": environment(binaries)}
    with tempfile.TemporaryDirectory(dir=release, prefix="offline-") as tmp:
        report.update(measure(Path(tmp), binaries, args.quick))
    report["environment"]["thermal_after"] = subprocess.check_output(
        ["pmset", "-g", "therm"], text=True).strip().splitlines()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
