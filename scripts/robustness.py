"""Replay the reviewed synthetic inputs of each declared libFuzzer binary."""

import hashlib
import os
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "target" / "robustness"
SEED = 24301
TIMEOUT = 15


def build():
    version = "rustc unavailable"
    try:
        version = subprocess.check_output(["rustc", "--version"], text=True).strip()
        subprocess.run(
            ["cargo", "build", "--locked", "--manifest-path", "fuzz/Cargo.toml",
             "--bins", "--target-dir", BUILD],
            cwd=ROOT, check=True, timeout=600,
        )
        return version, True
    except (OSError, subprocess.SubprocessError) as error:
        print(f"Target build failed: {error}")
        return version, False


def replay(target, fixtures):
    # Pass individual files. A directory would enable mutation and corpus writes.
    command = [BUILD / "debug" / target, f"-seed={SEED}", "-runs=1", "-timeout=5", *fixtures]
    try:
        run = subprocess.run(command, cwd=ROOT, timeout=TIMEOUT, capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        return "failed", "time limit exceeded"
    except OSError as error:
        return "skipped", str(error)
    if run.returncode:
        print(run.stderr)
        return "failed", f"exit {run.returncode}"
    # A zero exit alone cannot establish that the driver ran every fixture.
    for path in fixtures:
        if f"Executed {path} in " not in run.stderr:
            return "skipped", f"no replay confirmation for {path}"
    return "passed", "1 input" if len(fixtures) == 1 else f"{len(fixtures)} inputs"


def report(manifest, version, built):
    targets = {entry["name"] for entry in manifest["bin"]}
    inventory = manifest["package"]["metadata"].get("robustness", {})
    lines = [
        "## Synthetic regression replay",
        "",
        f"Toolchain `{version}` · seed {SEED} · one pass · {TIMEOUT} seconds per target",
        "",
        "| Target | Owner | Corpus SHA-256 prefix | Status | Detail |",
        "|---|---|---|---|---|",
    ]
    success = bool(targets)
    for target in sorted(targets | inventory.keys()):
        spec = inventory.get(target, {})
        owner = spec.get("owner")
        fixtures = spec.get("fixtures", [])
        corpus = "—"
        if target not in targets:
            status, detail = "skipped", "removed from manifest binaries"
        elif not owner or not fixtures:
            status, detail = "skipped", "missing owner or corpus"
        elif not built:
            status, detail = "skipped", "build failed"
        else:
            try:
                digest = hashlib.sha256()
                for path in fixtures:
                    data = (ROOT / path).read_bytes()
                    if not data:
                        raise ValueError(f"empty fixture {path}")
                    digest.update(path.encode())
                    digest.update(hashlib.sha256(data).digest())
                corpus = digest.hexdigest()[:16]
                status, detail = replay(target, fixtures)
            except (OSError, ValueError) as error:
                status, detail = "skipped", str(error)
        success &= status == "passed"
        lines.append(f"| `{target}` | {owner or 'unassigned'} | {corpus} | {status} | {detail} |")
    return "\n".join(lines) + "\n", success


def main():
    manifest = tomllib.loads((ROOT / "fuzz/Cargo.toml").read_text())
    summary, success = report(manifest, *build())
    print(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as output:
            output.write(summary)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
