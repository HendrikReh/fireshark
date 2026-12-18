#!/usr/bin/env python3
"""Compare paced replay stages on synthetic files in private worker directories."""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
import time
from threading import Barrier, Event

from bench_monitor import ROOT, corpus, trial


@contextmanager
def contention(source, count):
    """Keep independent CPU work on fixture bytes outside the timed workers."""
    completed = [0] * count
    if not count:
        yield completed
        return
    with source.open("rb") as stream:
        block = stream.read(1 << 20)
    stop = Event()
    ready = Barrier(count + 1, timeout=10)

    def hash_fixture(index):
        hashlib.sha256(block).digest()
        ready.wait()
        while not stop.is_set():
            hashlib.sha256(block).digest()
            completed[index] += len(block)

    with ThreadPoolExecutor(count) as background:
        tasks = [background.submit(hash_fixture, i) for i in range(count)]
        try:
            ready.wait()
            yield completed
        finally:
            stop.set()
            for task in tasks:
                task.result()


@contextmanager
def write_pressure(root, count):
    """Bound each competing stream to 16 MiB on the same volume and 128 MiB/s."""
    completed = [0] * count
    if not count:
        yield completed
        return
    stop = Event()
    ready = Barrier(count + 1, timeout=10)
    chunk = 64 << 10
    period = chunk / (128 << 20)

    def write_fixture(index):
        block = hashlib.shake_256(f"offline writer {index}".encode()).digest(chunk)
        pages = [block[i:i + 4096] for i in range(0, chunk, 4096)]
        with tempfile.TemporaryFile(dir=root, buffering=0) as f:
            ready.wait()
            while not stop.is_set():
                start = time.monotonic()
                if completed[index] % (16 << 20) == 0:
                    f.seek(0)
                for page in pages:
                    if f.write(page) != len(page):
                        raise OSError("short pressure write")
                os.fsync(f.fileno())
                completed[index] += chunk
                stop.wait(max(0, period - (time.monotonic() - start)))

    with ThreadPoolExecutor(count) as background:
        jobs = [background.submit(write_fixture, i) for i in range(count)]
        try:
            ready.wait()
            yield completed
        finally:
            stop.set()
            for job in jobs:
                job.result()


def observe(pool, group, root, source, mode, size, frames, args, start, progress, writes, before):
    rate = args.rate_mbps
    jobs = [pool.submit(trial, cli, root, source, mode, frames, rate,
                        flow_age_secs=args.flow_age_secs, hold_flow_ms=args.hold_flow_ms,
                        hold_packet_ms=args.hold_packet_ms, window_reads=args.window_reads,
                        scheduled_reads=args.scheduled_reads, group_start=start if args.progress else None)
            for _, cli in group]
    # Use the coordinator while it waits for the workers. The samples
    # are group totals, independent of the number of readers or workers.
    if args.progress:
        while len(progress) < 128 and wait(jobs, timeout=0.1).not_done:
            progress.append([time.monotonic_ns() - start, sum(writes) - before])
    for worker, job in enumerate(jobs, 1):
        result = job.result()
        timing = result["pacing"]
        if timing["scheduled_ns"] != frames * size * 8000 // rate or result["decode_failures"]:
            raise RuntimeError("unexpected wire schedule or decode failure")
        if timing.get("checkpoint_drops", 0) > result["queue_loss"]:
            raise RuntimeError("checkpoint drops exceed total input loss")
        if timing.get("expired_on_arrival", 0) > result["queue_loss"]:
            raise RuntimeError("expired arrivals exceed total input loss")
        if timing.get("inline_frames", 0) > result["processed"]:
            raise RuntimeError("inline frames exceed processed frames")
        packets = result["packets"] or {}
        if packets.get("storage_loss", 0) != packets.get("writer_queue_loss", 0):
            raise RuntimeError("unexpected storage loss outside the writer queue")
        usage = result["counters"]
        flows = result["flows"] or {}
        profile = packets.get("writer_profile")
        yield dict(**({"window_reads": result["window_reads"]} if "window_reads" in result else {}),
                   **({"ready_ns": result["ready_ns"]} if args.progress else {}),
                   **({"writer_profile": profile} if profile else {}),
                   **({"flow_lock_ns": result["flow_lock_ns"]} if args.hold_flow_ms else {}),
                   **({"packet_lock_ns": result["packet_lock_ns"]} if args.hold_packet_ms else {}),
                   flow_rows=flows.get("rows"), flow_expired=flows.get("expired_rows"),
                   worker=worker, size=size, frames=frames, mode=mode,
                   input_loss=result["queue_loss"], writer_loss=packets.get("writer_queue_loss", 0),
                   recent_gaps=len(packets.get("gaps", [])),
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
    parser.add_argument("--size", type=int, choices=(64, 512), help="run a single frame size")
    parser.add_argument("--load-workers", type=int, default=0,
                        help="additional CPU threads hashing fixture bytes in memory")
    parser.add_argument("--write-workers", type=int, default=0, choices=range(5),
                        help="additional bounded, synced streams on the fixture volume")
    parser.add_argument("--work-dir", type=Path, help="parent for temporary fixtures and databases")
    parser.add_argument("--rate-mbps", type=int, default=1000, help="paced rate for each replay worker")
    parser.add_argument("--flow-age-secs", type=int, default=3600,
                        help="flow retention, also bounds the periodic flush interval")
    locks = parser.add_mutually_exclusive_group()
    locks.add_argument("--hold-flow-ms", type=int, default=0,
                        help="reserve the fixture flow write lock after startup for up to 1500 ms")
    locks.add_argument("--hold-packet-ms", type=int, default=0,
                       help="hold a read lock on each fixture packet database for up to 1500 ms")
    locks.add_argument("--window-reads", type=int, default=0,
                       help="query the packet window every 100 ms during replay, up to 100 times")
    locks.add_argument("--scheduled-reads", type=int, default=0, choices=range(9),
                       help="schedule up to 8 independent window queries 100 ms apart during replay")
    parser.add_argument("--shared-pressure", action="store_true",
                        help="run both builds together, with half the workers per build")
    parser.add_argument("--progress", action="store_true",
                        help="sample competing write progress approximately every 100 ms")
    duration = parser.add_mutually_exclusive_group()
    duration.add_argument("--short", action="store_true", help="use the original intermittent-loss workloads")
    duration.add_argument("--long", action="store_true", help="replay four times the default frame count")
    args = parser.parse_args()
    if args.shared_pressure and args.workers % 2:
        parser.error("--shared-pressure requires an even worker count")
    if args.scheduled_reads and args.mode != "packets":
        parser.error("--scheduled-reads requires --mode packets")
    if not 0 <= args.window_reads <= 100 or (args.window_reads and args.mode != "packets"):
        parser.error("--window-reads requires --mode packets and a count in 0..100")
    if not 0 <= args.hold_flow_ms <= 1500:
        parser.error("--hold-flow-ms must be 0..1500")
    if args.hold_flow_ms and args.mode not in ("flows", "packets"):
        parser.error("--hold-flow-ms requires --mode flows or packets")
    if not 0 <= args.hold_packet_ms <= 1500:
        parser.error("--hold-packet-ms must be 0..1500")
    if args.hold_packet_ms and args.mode != "packets":
        parser.error("--hold-packet-ms requires --mode packets")
    if not 1 <= args.flow_age_secs <= 31_536_000:
        parser.error("--flow-age-secs must be 1..31536000")
    if not 1 <= args.rate_mbps <= 100000:
        parser.error("--rate-mbps must be 1..100000")
    if not 1 <= args.repeats <= 100:
        parser.error("--repeats must be between 1 and 100")
    if not 0 <= args.load_workers < (os.cpu_count() or 1):
        parser.error("--load-workers must be nonnegative and below the logical CPU count")
    builds = [("baseline", args.baseline.resolve(strict=True)), ("candidate", args.cli.resolve(strict=True))]
    modes = [args.mode] if args.mode else ["decode", "flows", "packets"]
    workloads = [(64, 262144), (512, 65536)] if args.short else [(64, 1000000), (512, 262144)]
    if args.size:
        workloads = [(size, count) for size, count in workloads if size == args.size]
    if args.long:
        workloads = [(size, count * 4) for size, count in workloads]
    digests = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in builds}
    print(json.dumps(dict(kind="offline_fixture", platform=platform.platform(), binary_sha256=digests,
                          flow_age_secs=args.flow_age_secs,
                          **({"hold_flow_ms": args.hold_flow_ms} if args.hold_flow_ms else {}),
                          **({"shared_pressure": True} if args.shared_pressure else {}),
                          **({"scheduled_reads": args.scheduled_reads} if args.scheduled_reads else {}),
                          **({"window_reads": args.window_reads} if args.window_reads else {}),
                          **({"hold_packet_ms": args.hold_packet_ms} if args.hold_packet_ms else {}),
                          workers=args.workers, repeats=args.repeats, rate_mbps=args.rate_mbps,
                          load_workers=args.load_workers, write_workers=args.write_workers, logical_cpus=os.cpu_count())), flush=True)
    with tempfile.TemporaryDirectory(dir=args.work_dir or builds[1][1].parent) as tmp, ThreadPoolExecutor(args.workers) as pool:
        root = Path(tmp)
        source = root / "input.pcap"
        for size, frames in workloads:
            corpus(source, size, frames)
            with contention(source, args.load_workers) as hashes, write_pressure(root, args.write_workers) as writes:
                for i in range(args.repeats):
                    for mode in modes:
                        order = builds[::-1] if i % 2 else builds
                        # Alternate launch slots within each simultaneous group.
                        groups = ([order * (args.workers // 2)] if args.shared_pressure else
                                  [[build] * args.workers for build in order])
                        for group in groups:
                            start = time.monotonic_ns()
                            hashed = sum(hashes)
                            before = sum(writes)
                            progress = []
                            rows = list(observe(pool, group, root, source, mode, size, frames, args,
                                                start, progress, writes, before))
                            pressure = dict(competing_bytes=sum(writes) - before,
                                            hashed_bytes=sum(hashes) - hashed,
                                            group_ns=time.monotonic_ns() - start)
                            if args.progress:
                                progress.append([pressure["group_ns"], pressure["competing_bytes"]])
                                pressure["write_progress"] = progress
                            for (build, _), row in zip(group, rows):
                                print(json.dumps(dict(build=build, run=i + 1, **pressure, **row)), flush=True)


if __name__ == "__main__":
    main()
