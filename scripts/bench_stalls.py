#!/usr/bin/env python3
"""Compare paced replay stages on synthetic files in private worker directories."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import tempfile

from bench_monitor import ROOT, corpus, trial


def observe(pool, cli, root, source, mode, size, frames, workers):
    jobs = [pool.submit(trial, cli, root, source, mode, frames, 1000) for _ in range(workers)]
    for worker, job in enumerate(jobs, 1):
        result = job.result()
        timing = result["pacing"]
        if timing["scheduled_ns"] != frames * size * 8 or result["decode_failures"]:
            raise RuntimeError("unexpected wire schedule or decode failure")
        if timing.get("checkpoint_drops", 0) > result["queue_loss"]:
            raise RuntimeError("checkpoint drops exceed total input loss")
        packets = result["packets"] or {}
        usage = result["counters"]
        yield dict(worker=worker, size=size, frames=frames, mode=mode,
                   input_loss=result["queue_loss"], writer_loss=packets.get("writer_queue_loss", 0),
                   storage_loss=packets.get("storage_loss", 0), stored=packets.get("stored_frames"),
                   ring_bytes=result["ring_bytes"], peak_bytes=usage["peak_footprint_bytes"],
                   disk_write_bytes=usage["disk_write_bytes"], logical_write_bytes=usage["logical_write_bytes"],
                   expired=packets.get("expired_segments"), segments=packets.get("segments"),
                   largest_batch_bytes=packets.get("largest_batch_bytes"),
                   cpu_us=usage["cpu_us"], elapsed_ms=result["elapsed_ms"], pacing=timing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/fireshark")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=1)
    parser.add_argument("--repeats", type=int, default=4)
    parser.add_argument("--mode", choices=("decode", "flows", "packets"))
    parser.add_argument("--short", action="store_true", help="use the original intermittent-loss workloads")
    args = parser.parse_args()
    if not 1 <= args.repeats <= 100:
        parser.error("--repeats must be between 1 and 100")
    builds = [("baseline", args.baseline.resolve(strict=True)), ("candidate", args.cli.resolve(strict=True))]
    modes = [args.mode] if args.mode else ["decode", "flows", "packets"]
    workloads = [(64, 262144), (512, 65536)] if args.short else [(64, 1000000), (512, 262144)]
    digests = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in builds}
    print(json.dumps(dict(kind="offline_fixture", platform=platform.platform(), binary_sha256=digests,
                          workers=args.workers, repeats=args.repeats, rate_mbps=1000)), flush=True)
    with tempfile.TemporaryDirectory(dir=builds[1][1].parent) as tmp, ThreadPoolExecutor(args.workers) as pool:
        root = Path(tmp)
        source = root / "input.pcap"
        for size, frames in workloads:
            corpus(source, size, frames)
            for i in range(args.repeats):
                for mode in modes:
                    for build, cli in (reversed(builds) if i % 2 else builds):
                        for row in observe(pool, cli, root, source, mode, size, frames, args.workers):
                            print(json.dumps(dict(build=build, run=i + 1, **row)), flush=True)


if __name__ == "__main__":
    main()
