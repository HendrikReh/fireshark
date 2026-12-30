"""Check repository documentation against local build outputs. No remote URLs."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "debug"
CLI = BIN / "fireshark"
MCP = BIN / "fireshark-mcp"
PARITY = "docs/references/feature-parity.md"
USER = "docs/guides/analysis.md"
HANDOFF = "docs/guides/case-handoff.md"
TUTORIAL = "docs/tutorials/first-investigation.md"
FILTERS = "docs/reference/display-filters.md"
DEVELOPER = "docs/development/contributing.md"


def run(*command, stdin="", timeout=20, expected_error=None):
    result = subprocess.run(command, cwd=ROOT, text=True, input=stdin,
                            capture_output=True, timeout=timeout)
    if expected_error is not None:
        if result.returncode != 1 or result.stdout or result.stderr.strip() != expected_error:
            raise ValueError(f"expected exit 1 and diagnostic {expected_error!r}")
        return ""
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"{command[0]} exited {result.returncode}")
    return result.stdout


def documents():
    # Include new guides before staging. Git omits ignored outputs such as
    # target/, but can still list an unstaged deletion from the index.
    paths = run("git", "ls-files", "-z", "--cached", "--others",
                "--exclude-standard", "--", "*.md")
    docs = {}
    for path in paths.rstrip("\0").split("\0"):
        source = ROOT / path
        if source.is_file() and source.resolve().is_relative_to(ROOT):
            docs[path] = source.read_text(encoding="utf-8").splitlines()
    return docs


def inventory(catalog):
    """Generate the sets afresh. Descriptions and grouping remain human-authored."""
    help_text = run(CLI, "--help").split("Commands:\n", 1)[-1].split("\n\n", 1)[0]
    commands = set(re.findall(r"^  ([a-z][\w-]*)\s", help_text, re.M)) - {"help"}

    # No monitor grant and no tools/call. Only ask the local stdio server for names.
    requests = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "docs", "version": "1"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list", "params": {}},
    ]
    messages = "".join(json.dumps({"jsonrpc": "2.0", **r}) + "\n" for r in requests)
    replies = [json.loads(line) for line in run(MCP, stdin=messages).splitlines()]
    result = next((r.get("result") for r in replies if r.get("id") == 2), None)
    if not result or not result.get("tools") or result.get("nextCursor"):
        raise ValueError("incomplete fireshark-mcp tools/list response")
    tools = {t["name"] for t in result["tools"]}

    fields = [f["name"] for f in catalog["fields"]]
    if not fields or len(set(fields)) != len(fields) or not commands:
        raise ValueError("invalid field catalog or incomplete fireshark --help")

    cargo = ["cargo", "metadata", "--offline", "--locked", "--format-version", "1", "--no-deps"]
    metadata = json.loads(run(*cargo))
    crates = {p["name"] for p in metadata["packages"]}
    graph = {p["name"].removeprefix("fireshark-"): sorted(
        d["name"].removeprefix("fireshark-") for d in p["dependencies"]
        if d["kind"] is None and d["name"] in crates) for p in metadata["packages"]}
    fuzz = json.loads(run(*cargo, "--manifest-path", "fuzz/Cargo.toml"))
    targets = [t["name"] for p in fuzz["packages"] for t in p["targets"] if "bin" in t["kind"]]
    return {"commands": sorted(commands), "tools": sorted(tools),
            "fields": sorted(fields), "crates": graph, "fuzz targets": sorted(targets)}


def check_inventory(docs, current):
    errors = []

    def compare(path, heading, column, expected, owner):
        lines = docs.get(path, [])
        start = next((i for i, line in enumerate(lines) if line.startswith(heading)), None)
        if start is None:
            errors.append(f"{path}:1: missing {heading}")
            return
        if path == PARITY:
            label = f"{heading} ({len(expected)} {owner})"
            if lines[start] != label:
                errors.append(f"{path}:{start + 1}: expected {label}")
        seen = set()
        for number, line in enumerate(lines[start + 1:], start + 2):
            if line.startswith("#"):
                break
            if not line.startswith("|"):
                continue
            cells = line.split("|")
            if len(cells) <= column:
                continue
            for name in re.findall(r"`([^`]+)`", cells[column]):
                if name not in expected:
                    errors.append(f"{path}:{number}: unknown {owner} entry {name}")
                seen.add(name)
        for missing in sorted(set(expected) - seen):
            errors.append(f"{path}:{start + 1}: missing {owner} entry {missing}")

    compare(PARITY, "### CLI", 1, current["commands"], "commands")
    compare(PARITY, "### MCP", 2, current["tools"], "tools")
    compare(FILTERS, "### Supported Fields", 1, current["fields"], "fields")

    path = "crates/README.md"
    graph = current["crates"]
    seen = set()
    for number, line in enumerate(docs.get(path, []), 1):
        if line.startswith("## Crate Index"):
            break
        if not line.startswith("| ") or line.startswith("| Crate |"):
            continue
        _, names, dependencies, *_ = line.split("|")
        deps = [] if dependencies.strip() == "None" else sorted(dependencies.strip().split(", "))
        for name in names.strip().split(", "):
            if name not in graph or graph[name] != deps:
                errors.append(f"{path}:{number}: {name} dependencies disagree with cargo metadata")
            seen.add(name)
    for name in sorted(graph.keys() - seen):
        errors.append(f"{path}:1: missing crate {name} from cargo metadata")
    path = "fuzz/README.md"
    targets = set(current["fuzz targets"])
    for number, line in enumerate(docs.get(path, []), 1):
        if match := re.match(r"^- `fuzz_targets/(\w+)\.rs`", line):
            if match[1] not in targets:
                errors.append(f"{path}:{number}: unexpected fuzz target {match[1]}")
            targets.discard(match[1])
    for missing in sorted(targets):
        errors.append(f"{path}:1: missing target {missing} from fuzz/Cargo.toml")
    return errors


# Inline links, images and reference definitions in the repository's Markdown.
LINK = re.compile(r'\]\(\s*(<[^>]+>|(?:[^()\s]|\([^()\n]*\))+)(?:\s+"[^"]*")?\s*\)')
DEFINITION = re.compile(r'^\s*\[[^]]+\]:\s*(<[^>]+>|\S+)')
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def markdown(lines):
    """Yield prose for link checks and explicitly marked fixture commands."""
    fence = None
    checked = False
    for number, line in enumerate(lines, 1):
        if fence:
            if re.fullmatch(rf" {{0,3}}{fence[0]}{{{len(fence)},}}\s*", line):
                fence = None
            elif checked and line.strip() and not line.lstrip().startswith("#"):
                yield number, line.strip(), True
            continue
        match = FENCE.match(line)
        if match:
            fence = match[1]
            checked = match[2].strip() in {"sh docs-check", "bash docs-check"}
        else:
            yield number, line, False


def anchors(lines):
    names = set()
    for _, line, checked in markdown(lines):
        if checked:
            continue
        names.update(re.findall(r'<(?:a|h[1-6])\s+(?:id|name)="([^"]+)"', line))
        heading = HEADING.match(line)
        if not heading:
            continue
        text = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", heading[1]).lower()
        slug = re.sub(r"[^\w -]", "", re.sub("<[^>]+>", "", text)).replace(" ", "-")
        name, suffix = slug, 0
        while name in names:
            suffix += 1
            name = f"{slug}-{suffix}"
        names.add(name)
    return names


def check_links(root, docs):
    headings = {name: anchors(lines) for name, lines in docs.items()}
    errors = []
    count = 0
    for path, lines in docs.items():
        for number, line, checked in markdown(lines):
            if checked:
                continue
            line = re.sub(r"`+[^`]*`+", "", line)
            targets = LINK.findall(line)
            targets.extend(re.findall(r'<(?:a|img|source)\b[^>]*?\b(?:href|src|srcset)="([^"]+)"', line))
            if definition := DEFINITION.match(line):
                targets.append(definition[1])
            for target in targets:
                url = urlsplit(target.strip("<>"))
                if url.scheme or url.netloc:
                    continue
                count += 1
                source = root / path
                rel = unquote(url.path)
                file = source if not rel else (root if rel.startswith("/") else source.parent) / rel.lstrip("/")
                file = file.resolve()
                problem = None
                if not file.is_relative_to(root) or not file.exists():
                    problem = "missing or outside repository"
                elif url.fragment:
                    if file.is_dir():
                        file /= "README.md"
                    key = file.relative_to(root).as_posix()
                    if unquote(url.fragment) not in headings.get(key, set()):
                        problem = "missing anchor"
                if problem:
                    errors.append(f"{path}:{number}: {problem}: {target}")
    return count, errors


# Each tuple names all positional arguments. Nothing in a document can select
# another executable, a recording, an export destination or a capture device.
FIXTURES = {
    "summary": [("dns-records.pcap",), ("quic.pcapng",), ("apple-history.pcapng",),
                ("icmp-details.pcap",)],
    "detail": [("dns-records.pcap", "1"), ("quic.pcapng", "12"), ("apple-history.pcapng", "5")],
    "services": [("services.pcap",), ("apple-history.pcapng",)],
    "history": [("apple-history.pcapng",)],
    "search": [("apple-history.pcapng",)],
    "changes": [("changes-before.pcapng", "changes-after.pcapng")],
    "case": [("verify", "quic.pcapng", "quic-v1.0.3.json")],
}
OPTIONS = {"--json", "--failures"}
WITH_VALUE = {"-f", "--filter", "--name", "--sort", "--limit", "--by",
              "--app", "--role", "--process", "--process-index", "--section", "--text"}


def example_args(line):
    tokens = shlex.split(line)
    if tokens[:6] == ["cargo", "run", "--locked", "-p", "fireshark-cli", "--"]:
        tokens = ["fireshark", *tokens[6:]]
    if len(tokens) < 3 or tokens[0] != "fireshark" or tokens[1] not in FIXTURES:
        raise ValueError("expected an approved offline fireshark command")
    _, command, *args = tokens
    for fixture in FIXTURES[command]:
        paths = [f"fixtures/smoke/{arg}" if "." in arg else arg for arg in fixture]
        if args[:len(paths)] == paths:
            break
    else:
        raise ValueError("expected a reviewed synthetic fixture and arguments")
    for path in paths:
        if path.startswith("fixtures/") and ((ROOT / path).resolve() != ROOT / path):
            raise ValueError(f"fixture must not be a symlink: {path}")
    rest = iter(args[len(paths):])
    for option in rest:
        if option in WITH_VALUE:
            value = next(rest, "")
            if not value or value.startswith("-"):
                raise ValueError(f"missing value for {option}")
        elif option not in OPTIONS:
            raise ValueError(f"unexpected argument {option} in checked example")
    return tokens[1:]


# Expected frame numbers distinguish a missing field from a negative comparison.
TCP_FILTERS = {
    "tcp.urgent_pointer == 5": [23],
    "tcp.urgent_pointer.raw == 5": [23, 24],
    "tcp.port == 51514 and tcp.port == 23": [23, 24, 25],
    "tcp.port != 23": [],
    "not (tcp.port == 23)": list(range(1, 23)),
}
PREFIX_FILTERS = {"host 2001:db8::/32": list(range(10, 23))}


def check_examples(docs):
    errors = []
    count = 0
    expected = {
        (DEVELOPER, "dns.answer"): "## 6. How to Add a New Filter Field",
        (DEVELOPER, "typed comparison"): "## 6. How to Add a New Filter Field",
        (USER, "dns.answer"): "### DNS A Record Queries",
        **{(FILTERS, query): "### Supported Fields" for query in TCP_FILTERS},
        **{(FILTERS, query): "### CIDR Notation" for query in PREFIX_FILTERS},
        (HANDOFF, "case verify"): "# Export and verify an offline case",
        (TUTORIAL, "Trace history"): "## Identify the process",
    }
    for path, lines in docs.items():
        for number, line, checked in markdown(lines):
            if not checked:
                continue
            try:
                args = example_args(line)
                if (args[:2] == ["summary", "fixtures/smoke/dns-records.pcap"]
                        and 'dns.qtype == "A"' in args):
                    run(CLI, *args, expected_error=(
                        "error: filter error: expected integer for 'dns.qtype' at position 13"
                    ))
                    expected.pop((path, "typed comparison"), None)
                    count += 1
                    continue
                output = run(CLI, *args)
                count += 1
                if path == TUTORIAL and args[0] == "history":
                    rows = json.loads(output)["connections"]
                    if (len(rows) != 1 or rows[0]["frame_numbers"] != [3, 5, 6]
                            or rows[0]["outcome"] != "reset_observed"):
                        raise ValueError("expected the Trace reset on frames 3, 5 and 6")
                    expected.pop((path, "Trace history"), None)
                if args[0] == "case":
                    if not json.loads(output)["verified"]:
                        raise ValueError("case did not verify")
                    expected.pop((path, "case verify"), None)
                if args[:2] == ["summary", "fixtures/smoke/icmp-details.pcap"]:
                    comparisons = {**TCP_FILTERS, **PREFIX_FILTERS}
                    query = next((arg for arg in args if arg in comparisons), None)
                    if query is None or "--json" not in args:
                        raise ValueError("expected a documented comparison and --json")
                    frames = comparisons[query]
                    if [json.loads(row)["index"] for row in output.splitlines()] != frames:
                        raise ValueError(f"expected {query} on frames {frames}")
                    expected.pop((path, query), None)
                elif args[:2] == ["summary", "fixtures/smoke/dns-records.pcap"]:
                    if "--json" not in args or not any("dns.answer" in arg for arg in args):
                        raise ValueError("expected dns.answer and --json in DNS example")
                    if [json.loads(row)["index"] for row in output.splitlines()] != [1]:
                        raise ValueError("expected only DNS frame 1")
                    expected.pop((path, "dns.answer"), None)
                elif not output.strip():
                    raise ValueError("fixture example returned no results")
            except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
                errors.append(f"{path}:{number}: {error}")
    for (path, name), heading in expected.items():
        number = next((i for i, line in enumerate(docs.get(path, []), 1) if line == heading), 1)
        errors.append(f"{path}:{number}: missing successful docs-check example for {name}")
    return count, errors


def filter_tables(catalog):
    """Render the checked-in reference from the same JSON available to readers."""
    def code(names):
        return ", ".join(f"`{name}`" for name in names)

    def cell(text):
        return text.replace("|", r"\|").replace("\n", " ")

    protocols = ["| Expression | Matches |", "|---|---|"]
    for protocol in sorted(catalog["protocols"], key=lambda p: p["keyword"]):
        names = code([protocol["keyword"], *protocol["aliases"]])
        protocols.append(f'| {names} | {cell(protocol["label"])} |')

    fields = ["| Field | Type | Protocol | Values | Presence | Meaning |", "|---|---|---|---|---|---|"]
    by_type = {}
    for f in sorted(catalog["fields"], key=lambda f: f["name"]):
        kind = f["value_type"]
        if by_type.setdefault(kind, f["operators"]) != f["operators"]:
            raise ValueError(f'{f["name"]} needs a separate operator row')
        layers = code(f["protocols"]) or "any"
        fields.append(f'| `{f["name"]}` | {kind} | {layers} | {f["multiplicity"]} | '
                      f'{f["presence"]} | {cell(f["help"])} |')

    operators = ["| Field type | Supported operators |", "|---|---|"]
    for kind, symbols in sorted(by_type.items()):
        operators.append(f"| {kind} | {code(symbols)} |")
    return {"protocols": protocols, "operators": operators, "fields": fields}


def sync_filter_tables(lines, catalog, *, write=False):
    errors = []
    for name, rows in filter_tables(catalog).items():
        start, end = f"<!-- catalog {name} -->", f"<!-- end catalog {name} -->"
        if lines.count(start) != 1 or lines.count(end) != 1 or lines.index(start) >= lines.index(end):
            raise ValueError(f"{FILTERS}:1: missing or invalid markers for {name}")
        first, last = lines.index(start) + 1, lines.index(end)
        if write:
            lines[first:last] = rows
        elif lines[first:last] != rows:
            errors.append(f"{FILTERS}:{first + 1}: stale {name} table. Run just docs-fields")
    return errors


def main():
    catalog = json.loads(run(CLI, "fields", "--json"))
    if sys.argv[1:] == ["--write-fields"]:
        path = ROOT / FILTERS
        lines = path.read_text(encoding="utf-8").splitlines()
        sync_filter_tables(lines, catalog, write=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    current = inventory(catalog)
    if sys.argv[1:] == ["--inventory"]:
        print(json.dumps(current, indent=2, sort_keys=True))
        return 0
    docs = documents()
    links, errors = check_links(ROOT, docs)
    errors.extend(check_inventory(docs, current))
    errors.extend(sync_filter_tables(docs[FILTERS], catalog))
    examples, failures = check_examples(docs)
    errors.extend(failures)
    for error in errors:
        print(error, file=sys.stderr)
    print(f"{links} repository links, {examples} fixture examples, " +
          ", ".join(f"{len(items)} {kind}" for kind, items in current.items()))
    return int(bool(errors))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Documentation discovery failed: {error}")
