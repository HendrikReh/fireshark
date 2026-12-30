#!/usr/bin/env python3
"""Measure fresh index construction and end-to-end CLI reads on macOS."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
import re
import shutil
import statistics
from struct import pack
import subprocess
import sys
import tempfile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
SEED = (FIXTURES / "smoke/apple-history.pcapng").read_bytes()
DATA = FIXTURES / "bytes"
SYN = (DATA / "ethernet_ipv4_tcp.bin").read_bytes()
TLS = (DATA / "ethernet_ipv4_tcp_tls_client_hello.bin").read_bytes()
DNS = (DATA / "ethernet_ipv4_udp_dns_response.bin").read_bytes()
QUIC = (DATA / "ethernet_ipv4_udp_quic.bin").read_bytes()
PAYLOAD = hashlib.shake_256(b"Fireshark v0.13 offline corpus").digest(16384)
MIB = 1024**2
SEGMENTS = 10
EPOCH = 1_700_000_000


def block(kind, body):
    size = 12 + len(body)
    return pack("<II", kind, size) + body + pack("<I", size)


def epb(interface, tick, frame):
    header = pack("<IIIII", interface, tick >> 32, tick & 0xFFFFFFFF, len(frame), len(frame))
    return block(6, header + frame + bytes(-len(frame) % 4))


def datagram(size, port, raw):
    # IPv4 and transport checksum fields follow the zero-offload test fixtures.
    length = size if raw else size - 14
    ip = SYN[14:16] + pack("!H", length) + SYN[18:23] + b"\x11" + SYN[24:34]
    udp = pack("!HHHH", port, 443, length - 20, 0)
    return (b"" if raw else SYN[:14]) + ip + udp + PAYLOAD[:length - 28]


def generate(path, segment, size):
    """One exact-size pcapng, without sparse extents or padding blocks."""
    tick = (EPOCH + segment * 3600) * 1_000_000
    header = SEED + block(0x0A0D0D0A, pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    header += b"".join(block(1, pack("<HHI", link, 0, 65535)) for link in (1, 101))
    with path.open("xb", buffering=4 * MIB) as out:
        out.write(header)
        remaining = size - len(header)
        group = 0
        while remaining > 12128:
            port = 1024 + group % 50000
            seq = 1 + group * 256
            syn = SYN[:34] + pack("!HHI", port, 443, seq) + SYN[42:]
            hello = TLS[:34] + pack("!HHI", port, 443, seq + 1) + TLS[42:]
            for interface, frame in (
                (0, syn), (0, hello), (0, DNS), (0, QUIC),
                (0, datagram(1514, port, False)), (1, datagram(8192, port, True)),
                (0, datagram(9014, port, False)), (1, datagram(9000, port, True)),
            ):
                if remaining <= 12128:
                    break
                record = epb(interface, tick, frame)
                out.write(record)
                remaining -= len(record)
                tick += 100
            group += 1
        out.write(epb(1, tick, datagram(remaining - 32, 65000, True)))
    if path.stat().st_size != size:
        raise RuntimeError("incorrect segment length")


def p95(values):
    return round(sorted(values)[math.ceil(len(values) * 0.95) - 1], 3)


def fresh_import(cli, index, paths):
    """Measure a new index without including source generation or verification."""
    start = perf_counter()
    command = ["/usr/bin/time", "-l", cli, "index", "build", "--progress", index, *paths]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        first_line = proc.stderr.readline()
        provisional = perf_counter() - start
        output, metrics = proc.communicate()
        elapsed = perf_counter() - start
    if proc.returncode:
        raise RuntimeError(first_line + metrics)
    first = json.loads(first_line)
    if not first["provisional"] or first["segment"] != 0 or first["frame"] != 1:
        raise RuntimeError("missing first observation")
    peak = re.search(r"(\d+)\s+maximum resident set size", metrics)
    if not peak:
        raise RuntimeError(metrics)
    segments = json.loads(output)
    if [s["bytes"] for s in segments] != [p.stat().st_size for p in paths]:
        raise RuntimeError("unexpected import size")
    return segments, {
        "index_bytes": index.stat().st_size,
        "import_seconds": round(elapsed, 3),
        "peak_import_rss_bytes": int(peak.group(1)),
        "first_provisional_ms": round(provisional * 1000, 3),
    }


def verify(cli, index, segments):
    if json.loads(subprocess.check_output([cli, "index", "verify", index])) != segments:
        raise RuntimeError("source verification failed")


def queries(cli, index, repeats, observe=None):

    def query(args):
        before = perf_counter()
        raw = subprocess.check_output([cli, "index", "query", index, "--limit", "25", *args])
        millis = (perf_counter() - before) * 1000
        page = json.loads(raw)
        if page["unavailable"] or not page["hits"]:
            raise RuntimeError("query returned no available evidence")
        return millis, page

    first_ms, page = query([])
    workloads = {
        "timeline": [],
        "continuation": ["--after", page["next_cursor"]],
        "time": ["--start-ns", str((EPOCH + 7 * 3600) * 10**9)],
        "app": ["--app", "Trace"],
        "name": ["--name", "example.com"],
        "connection": ["--segment", "5", "--stream", "20"],
    }
    samples = {key: [] for key in workloads}
    for iteration in range(repeats + 1):
        for key, args in workloads.items():
            ms, result = query(args)
            if observe:
                observe(key, result["hits"])
            if iteration:
                samples[key].append(ms)
    return first_ms, samples


def measure(cli, root, size, repeats):
    index = root / "trace.sqlite"
    paths = [root / f"part-{i}.pcapng" for i in range(SEGMENTS)]
    for i, path in enumerate(paths):
        generate(path, i, size)
    print(f"Generated {size * SEGMENTS} bytes. Starting fresh import.", file=sys.stderr)
    segments, metrics = fresh_import(cli, index, paths)
    print(f"Imported in {metrics['import_seconds']:.3f}s. Measuring queries.", file=sys.stderr)
    first_ms, samples = queries(cli, index, repeats)
    warm = [v for group in samples.values() for v in group]
    digest = hashlib.sha256("".join(s["sha256"] for s in segments).encode()).hexdigest()
    verify(cli, index, segments)
    return {
        "cpu": subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip(),
        "memory_bytes": int(subprocess.check_output(["sysctl", "-n", "hw.memsize"])),
        "macos": platform.mac_ver()[0],
        "arch": platform.machine(),
        "binary_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
        "corpus_digest": digest,
        "source_bytes": size * SEGMENTS,
        "frames": sum(s["frames"] for s in segments),
        "streams": sum(s["streams"] for s in segments),
        **metrics,
        "first_page_after_import_ms": round(first_ms, 3),
        "warm_samples_per_query": repeats,
        "warm_median_ms": round(statistics.median(warm), 3),
        "warm_p95_ms": p95(warm),
        "warm_p95_by_query_ms": {key: p95(v) for key, v in samples.items()},
        "source_verification": "passed",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="40 MiB smoke run, not acceptance data")
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/fireshark")
    parser.add_argument("--compare", type=Path, help="another Mac's JSON report for this corpus")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("uses the macOS time -l resident-set counter")
    size = (4 if args.quick else 1024) * MIB
    if shutil.disk_usage(args.cli.parent).free < size * SEGMENTS * 2:
        parser.error("need twice the corpus size free on the benchmark volume")
    with tempfile.TemporaryDirectory(dir=args.cli.parent, prefix="index-bench-") as tmp:
        report = measure(args.cli.resolve(), Path(tmp), size, 2 if args.quick else 20)
    if args.compare:
        baseline = json.loads(args.compare.read_text())
        if baseline["corpus_digest"] != report["corpus_digest"]:
            parser.error("comparison corpus differs")
        report["baseline_cpu"] = baseline["cpu"]
        report["ratio_to_baseline"] = {
            k: round(report[k] / baseline[k], 3)
            for k in ("import_seconds", "peak_import_rss_bytes", "first_provisional_ms", "warm_p95_ms")
        }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
