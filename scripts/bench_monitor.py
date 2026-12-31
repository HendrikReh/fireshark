#!/usr/bin/env python3
"""Offline monitoring trials. No capture device, network traffic or privileges."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import time

from bench_index import datagram

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "fixtures" / "smoke"
HELPER = (52, "TraceHelper")
CLIENT = (41, "TraceClient")
NEW = (41, "NewProcess")
RESOLVER = (7, "Resolver")
LABELS = {
    "apple-processes": [(HELPER, CLIENT), (CLIENT, None), (None, None), (NEW, None)],
    "apple-conflicts": [
        (None, HELPER), (None, None), (None, None),
        (None, (41, "ReusedPID")), ((9, "BigEndian"), None),
    ],
    "apple-history": [
        (RESOLVER, None), (RESOLVER, None), (HELPER, CLIENT), (None, None),
        (HELPER, CLIENT), (HELPER, CLIENT), (CLIENT, None), (None, None), (NEW, None),
    ],
}


def corpus(path, size, frames):
    """Repeat 64 fixture-derived UDP tuples. Source clocks represent 1 Gbit/s."""
    packets = [datagram(size, 49000 + i, False) for i in range(64)]
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for i in range(frames):
            seconds, ns = divmod(i * size * 8, 1_000_000_000)
            out.write(struct.pack("<IIII", seconds + 1700000000, ns, size, size))
            out.write(packets[i % len(packets)])


def call(cli, *args):
    raw = subprocess.check_output([cli, "monitor", *args], timeout=20)
    return json.loads(raw) if raw else None


def read_window(cli, grant, directory, origin, index, fixed):
    """Measure an independent CLI query, including any packet lock retries."""
    due = origin + index * 100_000_000
    time.sleep(max(0, due - time.monotonic_ns()) / 1e9)
    status = directory / "status.json"
    if json.loads(status.read_text())["state"] != "running":
        if fixed:
            raise RuntimeError("replay ended before scheduled window query")
        return None
    begin = time.monotonic_ns()
    page = call(cli, "window", grant)
    elapsed = time.monotonic_ns() - begin
    ids = [row["id"] for row in page["segments"]]
    if (ids != sorted(set(ids)) or len(ids) > 100 or len(page["recent_gaps"]) > 32
            or any(len(row["sha256"]) != 64 for row in page["segments"])):
        raise RuntimeError("invalid packet window during replay")
    result = dict(elapsed_ns=elapsed, segments=len(ids), start_ns=begin - origin)
    if "lock_wait_ns" in page:
        result["lock_wait_ns"] = page["lock_wait_ns"]
    if fixed:
        result["finished_running"] = json.loads(status.read_text())["state"] == "running"
    return result


def trial(cli, root, source, mode, frames, rate=0, idle=0, labels=None, flow_age_secs=3600,
          hold_flow_ms=0, hold_packet_ms=0, window_reads=0, scheduled_reads=0, group_start=None):
    with tempfile.TemporaryDirectory(dir=root) as work:
        base = Path(work)
        directory = base / "state"
        grant = base / "grant"
        duration = min(idle + 120, 86400)
        policy = dict(directory=str(directory), duration_secs=duration, snaplen=2048,
                      source=dict(kind="replay", path=str(source), rate_mbps=rate,
                                  idle_secs=idle), queue_capacity=1024)
        args = []
        if mode in ("flows", "packets"):
            policy["flows"] = dict(max_bytes=8 << 20, max_age_secs=flow_age_secs)
        if mode == "packets":
            key = base / "key"
            call(cli, "keygen", key)
            policy["packets"] = dict(key_file=str(key), max_bytes=32 << 20,
                                     max_age_secs=3600, segment_bytes=1 << 20, rotate_secs=10)
            args.append("--allow-packets")
        grant.write_text(json.dumps(policy))
        start = call(cli, "start", grant, *args)
        deadline = time.monotonic() + duration + 10
        lock_ns = 0
        reads = []
        try:
            origin = time.monotonic_ns()
            if scheduled_reads:
                # A slow query cannot prevent the next one from starting.
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(scheduled_reads) as pool:
                    jobs = [pool.submit(read_window, cli, grant, directory, origin, i, True)
                            for i in range(1, scheduled_reads + 1)]
                    reads = [job.result() for job in jobs]
            for i in range(1, window_reads + 1):
                page = read_window(cli, grant, directory, origin, i, False)
                if page is None:
                    break
                reads.append(page)
            if hold_flow_ms:
                # The bundled Unix SQLite VFS reserves PENDING_BYTE+1 on
                # BEGIN IMMEDIATE. Hold just that byte of this private fixture
                # without reading encrypted pages or sharing its key.
                import fcntl
                with (directory / "flows.sqlite").open("r+b") as db:
                    until = time.monotonic() + 5
                    while True:
                        try:
                            fcntl.lockf(db, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0x40000001)
                            break
                        except BlockingIOError:
                            if time.monotonic() >= until:
                                raise
                            time.sleep(0.005)
                    locked = time.monotonic_ns()
                    time.sleep(hold_flow_ms / 1000)
                lock_ns = time.monotonic_ns() - locked
            elif hold_packet_ms:
                # A packet reader delays COMMIT.
                import sqlite3
                from contextlib import closing
                uri = (directory / "packets.sqlite").as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True)) as db:
                    db.execute("BEGIN")
                    db.execute("SELECT id FROM records LIMIT 1").fetchone()
                    locked = time.monotonic_ns()
                    time.sleep(hold_packet_ms / 1000)
                    db.rollback()
                    lock_ns = time.monotonic_ns() - locked
            if idle:
                time.sleep(idle)
            while time.monotonic() < deadline:
                # Read atomic checkpoints directly so polling adds no worker requests.
                state = json.loads((directory / "status.json").read_text())
                if state["state"] != "running":
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("replay timeout")
        except BaseException:
            call(cli, "stop", directory)
            raise
        if state["state"] != "stopped" or state["live"] or start["id"] != state["id"]:
            raise RuntimeError(state)
        if state["received"] != frames or state["processed"] + state["queue_loss"] != frames:
            raise RuntimeError(f"unaccounted input, expected {frames}, got {state}")
        stats = state["packets"]
        if stats and stats["stored_frames"] + stats["storage_loss"] != state["processed"]:
            raise RuntimeError("unaccounted recording loss")
        ring_bytes = 0
        if stats:
            ring_bytes = (directory / "packets.sqlite").stat().st_size
            if (ring_bytes > policy["packets"]["max_bytes"]
                    or stats.get("largest_batch_bytes", 0) > 128 * 1024
                    or stats["writer_queue_loss"] > stats["storage_loss"]):
                raise RuntimeError("recording budget or loss accounting violation")
            recent = stats["gaps"]
            reported = sum(g["count"] for g in recent if g["reason"] == "writer_queue_loss")
            if (reported > stats["writer_queue_loss"]
                    or (len(recent) < 32 and reported != stats["writer_queue_loss"])):
                raise RuntimeError("gap counts disagree with writer drops")
            after = 0
            segments = 0
            while True:
                window = call(cli, "window", grant, "--after", str(after))
                if window["recent_gaps"] != recent or len(recent) > 32:
                    raise RuntimeError("published loss history differs from the final packet status")
                segments += len(window["segments"])
                next_after = window["next_after"]
                if next_after is None:
                    break
                if next_after <= after:
                    raise RuntimeError("window cursor did not advance")
                after = next_after
            if segments + stats["expired_segments"] != stats["segments"]:
                raise RuntimeError("unaccounted segment expiry")
        if not stats and (directory / "packets.sqlite").exists():
            raise RuntimeError("unexpected packet file")
        if labels is not None:
            rows = call(cli, "flows", grant)["rows"]
            return compare(rows, labels)
        ms = state["elapsed_ms"]
        pacing = state.get("pacing")
        if pacing is not None and (not rate or pacing["recovered"] > state["processed"]):
            raise RuntimeError("invalid replay timing counters")
        usage = state["usage"]
        cpu = usage["cpu_us"]
        return dict(**({"window_reads": reads} if window_reads or scheduled_reads else {}),
                    **({"ready_ns": origin - group_start} if group_start is not None else {}),
                    **({"flow_lock_ns": lock_ns} if hold_flow_ms else {}),
                    **({"packet_lock_ns": lock_ns} if hold_packet_ms else {}),
                    mode=mode, elapsed_ms=ms, frames=frames, rate_mbps=rate or None, ring_bytes=ring_bytes,
                    frames_per_second=round(1000 * frames / ms) if ms else None,
                    one_core_percent=round(cpu / (ms * 10), 3) if cpu is not None and ms else None,
                    counters=usage, pacing=pacing, queue_loss=state["queue_loss"], kernel=state["kernel"],
                    processed=state["processed"], decode_failures=state["decode_failures"],
                    truncated=state["truncated"], packets=stats, flows=state["flows"],
                    final_bytes=sum(f.stat().st_size for f in directory.iterdir()))


def compare(rows, labels):
    def role(identity):
        if identity["status"] == "observed":
            return identity["pid"], identity["name"]
        return None

    seen = set()
    counts = dict(frames=0, direct=0, effective=0, neither=0, wrong_direct=0,
                  wrong_effective=0, missed_roles=0, conflicting=0)
    for row in rows:
        first, last = row["first_frame"], row["last_frame"]
        frames = sum(row[d]["frames"] for d in ("inbound", "outbound", "unknown"))
        # Non-contiguous helper observations bracket an independent VPN copy.
        if frames == last - first + 1:
            numbers = range(first, last + 1)
        elif (first, last, frames) == (3, 6, 3):
            numbers = (3, 5, 6)
        else:
            raise RuntimeError("unexpected grouping in labeled corpus")
        direct, effective = role(row["process"]), role(row["effective_process"])
        for n in numbers:
            if n in seen:
                raise RuntimeError("duplicate observation")
            seen.add(n)
            want, app = labels[n - 1]
            counts["frames"] += 1
            counts["direct"] += direct is not None
            counts["effective"] += effective is not None
            counts["neither"] += not (direct or effective)
            counts["conflicting"] += row["process"]["status"] == "conflicting"
            counts["wrong_direct"] += direct is not None and direct != want
            counts["wrong_effective"] += effective is not None and effective != app
            counts["missed_roles"] += (direct is None and want is not None) + (effective is None and app is not None)
    if len(seen) != len(labels):
        raise RuntimeError("incomplete labeled coverage")
    return counts


def compare_recording(root, source, baseline, cli, frames, repeats, sizes, rates):
    """Alternate the two workers on identical file contents and fixed grants."""
    for size in sizes:
        corpus(source, size, frames)
        for rate in rates:
            for i in range(repeats):
                pair = [("baseline", baseline), ("candidate", cli)]
                if i % 2:
                    pair.reverse()
                for build, binary in pair:
                    result = trial(binary, root, source, "packets", frames, rate)
                    if result["pacing"] is not None:
                        if result["pacing"]["scheduled_ns"] != frames * size * 8000 // rate:
                            raise RuntimeError("replay schedule differs from the requested wire rate")
                    packets = result["packets"]
                    usage = result["counters"]
                    record = dict(
                        build=build, run=i + 1, size=size, rate_mbps=rate or None,
                        elapsed_ms=result["elapsed_ms"], pacing=result["pacing"], cpu_us=usage["cpu_us"],
                        peak_bytes=usage["peak_footprint_bytes"],
                        disk_write_bytes=usage["disk_write_bytes"],
                        ring_bytes=result["ring_bytes"], processed=result["processed"],
                        input_loss=result["queue_loss"], writer_loss=packets["writer_queue_loss"],
                        storage_loss=packets["storage_loss"], stored=packets["stored_frames"],
                        expired=packets["expired_segments"], segments=packets["segments"],
                        batches=packets.get("writer_batches"),
                        largest_batch_frames=packets.get("largest_batch_frames"),
                        largest_batch_bytes=packets.get("largest_batch_bytes"),
                    )
                    print(json.dumps(record), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/fireshark")
    parser.add_argument("--idle-seconds", type=int, default=5)
    parser.add_argument("--frames", type=int, default=65536)
    parser.add_argument("--size", type=int, choices=(64, 512, 1500), help="limit trials to one frame size")
    parser.add_argument("--baseline", type=Path, help="compare combined recording with this earlier CLI")
    parser.add_argument("--repeats", type=int, help="paired runs per workload, default 6")
    parser.add_argument("--burst-only", action="store_true", help="compare unpaced bursts only with --baseline")
    args = parser.parse_args()
    if args.burst_only and not args.baseline:
        parser.error("--burst-only requires --baseline")
    sizes = (args.size,) if args.size else (64, 512, 1500)
    if args.repeats is not None and (not args.baseline or not 1 <= args.repeats <= 100):
        parser.error("--repeats requires --baseline and a count from 1 through 100")
    if not 1 <= args.idle_seconds <= 86400 or not 1024 <= args.frames <= 1000000:
        parser.error("idle seconds 1–86400, frames 1024–1000000")
    cli = args.cli.resolve(strict=True)
    metadata = dict(platform=platform.platform(), binary_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                    kind="offline_fixture", energy=None, live_kernel_loss=None, sleep_wake=None)
    if platform.system() == "Darwin":
        for key in ("machdep.cpu.brand_string", "hw.memsize"):
            metadata[key] = subprocess.check_output(["sysctl", "-n", key], text=True).strip()
    if args.baseline:
        baseline = args.baseline.resolve(strict=True)
        metadata.update(baseline_sha256=hashlib.sha256(baseline.read_bytes()).hexdigest(),
                        frames=args.frames, repeats=args.repeats or 6)
        if args.burst_only:
            metadata["burst_only"] = True
    print(json.dumps(metadata), flush=True)
    with tempfile.TemporaryDirectory(dir=cli.parent) as tmp:
        root = Path(tmp)
        coverage = {}
        for name, labels in LABELS.items():
            counts = trial(cli, root, SMOKE / (name + ".pcapng"), "flows", len(labels), labels=labels)
            for key, n in counts.items():
                coverage[key] = coverage.get(key, 0) + n
        print(json.dumps(dict(labeled=coverage)), flush=True)
        if coverage["wrong_direct"] or coverage["wrong_effective"] or coverage["missed_roles"]:
            raise RuntimeError("attribution regression")
        source = root / "input.pcap"
        if args.baseline:
            rates = (0,) if args.burst_only else (1000, 0)
            compare_recording(root, source, baseline, cli, args.frames, metadata["repeats"], sizes, rates)
            return
        corpus(source, 64, 0)
        start = time.monotonic()
        time.sleep(args.idle_seconds)
        print(json.dumps(dict(workload="idle", mode="off", elapsed_ms=round(1000*(time.monotonic()-start)),
                              worker=None)), flush=True)
        for mode in ("flows", "packets"):
            result = trial(cli, root, source, mode, 0, idle=args.idle_seconds)
            print(json.dumps(dict(workload="idle", **result)), flush=True)
        for size in sizes:
            corpus(source, size, args.frames)
            for rate in (1000, 0):
                for mode in ("decode", "flows", "packets"):
                    result = trial(cli, root, source, mode, args.frames, rate)
                    ms = result["elapsed_ms"]
                    mbps = round(args.frames * size * 8 / ms / 1000, 2) if ms else None
                    print(json.dumps(dict(workload="paced" if rate else "burst",
                                          size=size, input_mbps=mbps, **result)), flush=True)


if __name__ == "__main__":
    main()
