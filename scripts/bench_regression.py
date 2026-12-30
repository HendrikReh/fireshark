#!/usr/bin/env python3
"""Alternate two Git revisions against identical synthetic inputs on one Mac."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from time import perf_counter

import bench_offline as bench
from perf_report import assess, publish

ROOT = bench.ROOT
PAIRS = {"pr": 7, "scheduled": 3, "controlled": 5, "smoke": 1}
EXAMPLES = {"dispatch_cost": "dissectors", "filter_cost": "filter", "offline_cost": "backend"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def build(source, integrated):
    """Compile the same probes on both revisions, using each revision's lockfile."""
    release = source / "target/release"
    cargo = ["cargo", "build", "--release", "--locked", "--target-dir", source / "target"]
    names = ["offline_cost"] if integrated else ["dispatch_cost", "filter_cost"]
    if integrated:
        subprocess.run([*cargo, "-p", "fireshark-cli"], cwd=source, check=True)
    args = []
    for name in names:
        package = "fireshark-" + EXAMPLES[name]
        path = Path("crates") / package / "examples" / (name + ".rs")
        if source != ROOT:
            (source / path).parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / path, source / path)
        args.extend(["-p", package, "--example", name])
    subprocess.run([*cargo, *args], cwd=source, check=True)
    binaries = {name: release / "examples" / name for name in names}
    if integrated:
        binaries["cli"] = release / "fireshark"
    return binaries


def baseline(directory, revision):
    """Use a disposable source snapshot. Never modify a developer checkout."""
    source = directory / "base"
    source.mkdir()
    archive = directory / "base.tar"
    subprocess.run(["git", "archive", "-o", archive, revision, "crates", "fixtures",
                    "Cargo.toml", "Cargo.lock", "LICENSE"], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", archive, "-C", source], check=True)
    archive.unlink()
    # include_bytes! must see exactly the same synthetic frame corpus.
    shutil.copytree(bench.index.DATA, source / "fixtures/bytes", dirs_exist_ok=True)
    return source


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def micro(binaries):
    samples = {}
    counts = bench.decode(binaries["dispatch_cost"], 1, samples)
    for name, row in counts.items():
        samples[f"{name}_allocations"] = [row["allocations_per_round"]]
        samples[f"{name}_requested_bytes"] = [row["requested_bytes_per_round"]]
    data = subprocess.check_output([binaries["filter_cost"]], text=True)
    rates = {row["metric"]: int(row["operations"]) * 1e9 / int(row["elapsed_ns"])
             for row in csv.DictReader(data.splitlines())}
    if set(rates) != {"compile", "field", "port", "predicate"}:
        raise ValueError("incomplete filter run")
    samples.update({key + "_per_s": [value] for key, value in rates.items()})
    return {"samples": samples, "evidence": {
        "decoder_mix_sizes": {k: v["frames_per_round"] for k, v in counts.items()},
        "filter_frame_masks": "passed",
    }}


def labels(hits):
    """Expected direct and effective identities in the labeled Apple history seed."""
    def identity(hit, role):
        item = hit["frame"][role + "process"]
        return item["status"], item.get("pid"), item.get("name"), hit[role + "app_candidate"]

    actual = []
    for hit in hits:
        actual.append((hit["frame"]["frame_number"], identity(hit, ""), identity(hit, "effective_")))
    helper = ("observed", 52, "TraceHelper", None)
    client = ("observed", 41, "TraceClient", "Trace")
    missing = ("missing", None, None, None)
    conflict = ("conflicting", None, None, None)
    resolver = ("observed", 7, "Resolver", None)
    reused = ("observed", 41, "NewProcess", None)
    expected = [(resolver, missing), (resolver, missing), (helper, client),
                (missing, missing), (helper, client), (helper, client), (client, missing),
                (conflict, missing), (reused, missing)]
    if actual != [(i, direct, effective) for i, (direct, effective) in enumerate(expected, 1)]:
        raise ValueError("incorrect process attribution or frame order")
    return {"frames": len(hits), "direct": 7, "missing": 1, "conflicting": 1}


def cancel_import(cli, source, directory):
    # A disposable subprocess, never a user capture or a live collector.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        target = Path(tmp) / "cancel.sqlite"
        with subprocess.Popen([cli, "index", "build", "--progress", target, source],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
            try:
                if not json.loads(proc.stderr.readline())["provisional"]:
                    raise ValueError("missing provisional frame")
                start = perf_counter()
                proc.terminate()
                status = proc.wait(timeout=10)
                elapsed = (perf_counter() - start) * 1000
                if status != -signal.SIGTERM or target.exists():
                    raise ValueError("cancelled import published an index or did not terminate")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        cleanup = perf_counter()
    return elapsed, (perf_counter() - cleanup) * 1000


def integrated(binaries, directory, mixes):
    cli = binaries["cli"]
    samples, pages = {}, {}

    def observe(key, hits):
        digest = fingerprint(hits)
        if pages.setdefault(key, digest) != digest:
            raise ValueError("query evidence changed within the run")

    corpora = bench.collect(cli, directory, mixes, 1, samples, observe)
    db = directory / "trace.sqlite"

    def read():
        return json.loads(subprocess.check_output(
            [cli, "index", "query", db, "--segment", "0", "--limit", "9"]))["hits"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        start = perf_counter()
        reads = [pool.submit(read) for _ in range(2)]
        hits = [job.result() for job in reads]
        samples["two_opens_ms"] = [(perf_counter() - start) * 1000]
    coverage = labels(hits[0])
    if hits[0] != hits[1]:
        raise ValueError("concurrent query evidence changed")
    start = perf_counter()
    audit = subprocess.check_output([cli, "index", "audit", directory / "dense.sqlite", "0"])
    samples["audit_ms"] = [(perf_counter() - start) * 1000]
    response = json.loads(subprocess.check_output([binaries["offline_cost"], directory]))
    for row in response.pop("samples"):
        for key, value in row.items():
            samples.setdefault(key, []).append(value)
    cancel, cleanup = cancel_import(cli, mixes["dense"][0], directory)
    samples["termination_ms"], samples["cleanup_ms"] = [cancel], [cleanup]
    for name in mixes:
        (directory / f"{name}.sqlite").unlink()
    return {"samples": samples, "evidence": {
        "corpora": corpora, "queries": pages, "coverage": coverage, "attribution": fingerprint(hits[0]),
        "audit": fingerprint(json.loads(audit)), "operations": response,
    }}


def run(tier, revision, directory, report, pairs):
    full = tier != "pr"
    base = baseline(directory, revision)
    builds = {"baseline": build(base, full), "candidate": build(ROOT, full)}
    machines = {side: bench.environment(list(binaries.values()))
                for side, binaries in builds.items()}
    machines["baseline"]["commit"] = revision
    report["environment"] = machines
    if full:
        needed = 512 if tier == "smoke" else 13 * 1024
        if shutil.disk_usage(directory).free < needed * bench.index.MIB:
            raise ValueError("insufficient free disk for the shared synthetic corpus")
        mixes = bench.generate(directory, tier == "smoke")
    else:
        fixtures = sorted(bench.index.DATA.glob("*.bin"))
        report["fixture_sha256"] = fingerprint({
            path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in fixtures})
    for i in range(PAIRS[tier]):
        pair = {}
        for side in (reversed(builds) if i % 2 else builds):
            print(f"Pair {i+1}/{PAIRS[tier]} · {side}", file=sys.stderr, flush=True)
            pair[side] = (integrated(builds[side], directory, mixes) if full
                          else micro(builds[side]))
        pairs.append(pair)
        # Stop on the first mismatch. A late successful run cannot hide a failure.
        if any(sample["evidence"] != pairs[0]["baseline"]["evidence"] for sample in pair.values()):
            break
    report.update(assess(pairs))
    if full:
        report["coverage"] = pairs[0]["baseline"]["evidence"]["coverage"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=PAIRS, required=True)
    parser.add_argument("--base", required=True, help="trusted local Git revision")
    parser.add_argument("--out", type=Path, required=True, help="new directory for this run")
    parser.add_argument("--storage", choices=["protected", "unprotected"])
    parser.add_argument("--load", choices=["idle", "loaded"])
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("run on macOS for the same memory and environment counters")
    if args.tier == "controlled" and not (args.storage and args.load):
        parser.error("identify the actual storage protection and load for a controlled run")
    if args.out.exists():
        parser.error("choose a new output directory to preserve previous runs")
    revision = git("rev-parse", "--verify", "--end-of-options", args.base + "^{commit}")
    report = {"version": 1, "dirty": bool(git("status", "--porcelain")), "tier": args.tier, "baseline": revision,
              "candidate": git("rev-parse", "HEAD"), "load": args.load, "storage": args.storage,
              "comparisons": {}, "parity": "failed or incomplete"}
    pairs = []
    (ROOT / "target").mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="paired-") as tmp:
            run(args.tier, revision, Path(tmp), report, pairs)
    finally:
        report["pairs"] = len(pairs)
        message = publish(args.out, report, pairs)
        print(message)
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(path, "a", encoding="utf-8") as file:
                file.write(message)
    return 0 if report["parity"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
