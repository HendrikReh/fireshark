"""Classify alternating pairs, separately from evidence parity and absolute budgets."""
import hashlib
import json
import math
import statistics

from bench_offline import summary

# (warning, owner review), in adverse percent.
LIMITS = {"throughput": (5, 10), "latency": (10, 20), "rss": (5, 10), "storage": (10, 20)}
BUDGETS = {"trace_peak_import_rss_bytes": 1024**3, "page_app_ms": 250, "page_time_ms": 250,
           "trace_first_provisional_ms": 2000, "detail_fresh_ms": 100,
           "detail_repeat_ms": 100, "detail_split_tls_ms": 100}


def metric(name):
    if name.endswith(("_allocations", "_requested_bytes")):
        return "allocation"
    if name.endswith("_per_s"):
        return "throughput"
    if name.endswith("_rss_bytes"):
        return "rss"
    if name.endswith("_index_bytes"):
        return "storage"
    if name.endswith(("_ms", "_seconds")):
        return "latency"
    raise ValueError(f"unclassified metric {name}")


def compare(name, base, candidate):
    """Report one aggregate per revision per pair. Positive changes are worse."""
    if not base or len(base) != len(candidate):
        raise ValueError("unpaired measurements")
    if any(not math.isfinite(x) or x < 0 for x in base + candidate):
        raise ValueError("invalid measurement")
    kind = metric(name)
    sign = -1 if kind == "throughput" else 1
    changes = [sign * (b - a) for a, b in zip(base, candidate)]
    row = {"baseline": summary(base), "candidate": summary(candidate),
           "absolute": statistics.median(changes), "adverse_pct": None}
    if kind == "allocation" or not all(base):
        return dict(row, status="absolute only")
    percentages = sorted(100 * change / a for change, a in zip(changes, base))
    row["adverse_pct"] = round(statistics.median(percentages), 3)
    warn, review = LIMITS[kind]

    def band(value):
        if value >= review:
            return "review"
        if value >= warn:
            return "warning"
        return "clear"

    # Discard one extreme at either end only after ten complete pairs.
    trim = len(base) // 10
    low, high = percentages[trim], percentages[-1 - trim]
    stable = len(base) >= 3 and band(low) == band(high) and high - low <= warn
    return dict(row, status=band(low) if stable else "inconclusive",
                range_pct=[round(low, 3), round(high, 3)])


def assess(pairs):
    """A missing or inconsistent observation is a hard failure, even in a fast run."""
    if not pairs:
        raise ValueError("no measurements")
    expected = pairs[0]["baseline"]["evidence"]
    names = sorted(pairs[0]["baseline"]["samples"])
    if not expected or not names:
        raise ValueError("empty evidence or measurements")
    output = {"comparisons": {}, "parity": "passed", "budgets": {}}
    for number, pair in enumerate(pairs, 1):
        for side in ("baseline", "candidate"):
            run = pair[side]
            if run["evidence"] != expected:
                return dict(output, parity=f"failed in pair {number} ({side})")
            if sorted(run["samples"]) != names:
                raise ValueError("inconsistent metric inventory")
            for key in names:
                values = run["samples"][key]
                if not values or len(values) != len(pairs[0]["baseline"]["samples"][key]):
                    raise ValueError(f"incomplete samples for {key}")
                if any(not math.isfinite(v) or v < 0 for v in values):
                    raise ValueError(f"invalid sample for {key}")
    for name in names:
        def aggregate(side):
            # One independent observation per run. Use the tail for query/detail latency.
            return [summary(pair[side]["samples"][name])[
                "p95" if name.endswith("_ms") else "median"] for pair in pairs]

        candidate = aggregate("candidate")
        output["comparisons"][name] = compare(name, aggregate("baseline"), candidate)
        if name in BUDGETS:
            output["budgets"][name] = {"target": BUDGETS[name], "worst": max(candidate)}
    return output


def markdown(report):
    lines = [f"## Offline performance · {report['tier']}", "",
             f"Evidence parity **{report['parity']}** · {report['pairs']} pairs",
             f"Baseline `{report['baseline']}` · candidate `{report['candidate']}`", ""]
    if report.get("dirty"):
        lines.append("The candidate includes local changes beyond the recorded commit.")
    if "coverage" in report:
        c = report["coverage"]
        lines.append(f"Labeled process records · {c['frames']} frames, {c['direct']} observed, "
                     f"{c['missing']} missing, {c['conflicting']} conflicting.")
    if report["comparisons"]:
        lines += ["Positive changes are adverse. Deltas are medians of paired changes.",
                  "", "| Metric | Base median | Candidate median | Paired change | Signal |", "|---|---:|---:|---:|---|"]
        for name, row in report["comparisons"].items():
            delta = row["adverse_pct"]
            label = f"{delta:+.2f}%" if delta is not None else f"{row['absolute']:+.3f} units"
            lines.append(f"| {name} | {row['baseline']['median']:.3f} | "
                         f"{row['candidate']['median']:.3f} | {label} | {row['status']} |")
        if report["budgets"]:
            lines += ["", "### Absolute observations", "", "| Metric | Worst candidate | Target |",
                      "|---|---:|---:|"]
            for key, row in report["budgets"].items():
                lines.append(f"| {key} | {row['worst']:.3f} | {row['target']} |")
    return "\n".join(lines) + "\n"


def publish(out, report, pairs):
    """Never include captures, database files, local paths or command output."""
    out.mkdir(parents=True, exist_ok=False)
    files = {"report.json": json.dumps(report, indent=2, allow_nan=False) + "\n",
             "report.md": markdown(report),
             "samples.json": json.dumps(pairs, allow_nan=False) + "\n"}
    hashes = []
    for name, data in files.items():
        raw = data.encode()
        (out / name).write_bytes(raw)
        hashes.append(f"{hashlib.sha256(raw).hexdigest()}  {name}\n")
    (out / "SHA256SUMS").write_text("".join(hashes))
    return files["report.md"]
