"""Package the verified viewer and command-line tools for one Fireshark release."""
import argparse
import hashlib
import os
import plistlib
import re
import subprocess
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
import macos_release as mac

REPO = "HendrikReh/fireshark"
BINARIES = ("fireshark", "fireshark-mcp", "fireshark-collector")


def tools_zip(archive, team):
    # Sign copies so that release signing never modifies Cargo's cached binaries.
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        signer = mac.identity(team) if team else None
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for name in BINARIES:
                binary = stage / name
                shutil.copy(Path("target/release") / name, binary)
                if signer:
                    mac.sign(binary, signer)
                output.write(binary, name)
            for name in ("LICENSE", "COPYRIGHT"):
                output.write(name)
        extracted = stage / "check"
        mac.run("ditto", "-x", "-k", archive, extracted)
        for name in BINARIES:
            binary = extracted / name
            if team:
                mac.verify(binary, team)
            mac.run("lipo", binary, "-verify_arch", "arm64")
        if team:
            # Apple records the binaries' tickets online. A raw executable cannot be stapled.
            mac.notarize(archive)


def paths(folder, tag):
    return (folder / f"Fireshark-{tag}-macOS-arm64.zip",
            folder / f"fireshark-{tag}-aarch64-apple-darwin.zip", folder / "SHA256SUMS")


def checksums(viewer, tools):
    return "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                   for path in (viewer, tools))


def check_tag(tag):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"]):
        raise SystemExit("Publish from a clean checkout")
    remote = subprocess.check_output(["gh", "api", f"repos/{REPO}/commits/{tag}",
                                      "--jq", ".sha"], text=True).strip()
    if remote != head:
        raise SystemExit("Remote tag must point to HEAD")


def verify_published(tag):
    # Read the actual downloads. Never execute release artifacts on the runner.
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        viewer, tools, digest = paths(folder, tag)
        for path in (viewer, tools, digest):
            mac.run("gh", "release", "download", tag, "--repo", REPO,
                    "--pattern", path.name, "--dir", folder)
        if digest.read_text() != checksums(viewer, tools):
            raise SystemExit("Release checksum mismatch")
        mac.run("ditto", "-x", "-k", viewer, folder / "viewer")
        app = folder / "viewer/Fireshark.app"
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        if "v" + info["FiresharkReleaseVersion"] != tag:
            raise SystemExit("Release version mismatch")
        mac.verify(app, None)
        mac.verify(app / "Contents/Helpers/fireshark", None)
        mac.run("ditto", "-x", "-k", tools, folder / "tools")
        for name in BINARIES:
            binary = folder / "tools" / name
            mac.verify(binary, None)
            mac.run("codesign", "--verify", "--check-notarization", binary)


def package(tag, *, local=False, publish=False):
    team = None if local else mac.team_id()
    if publish and (not team or os.environ.get("GITHUB_ACTIONS")):
        raise SystemExit("Publish on the configured signing Mac")
    if publish:
        check_tag(tag)
    out = Path("target/dist")
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        viewer, tools, digest = paths(Path(tmp), tag)
        mac.app_zip(Path("target/Fireshark.app"), viewer, team, ["Contents/Helpers/fireshark"])
        tools_zip(tools, team)
        for path in (viewer, tools):
            mac.run("unzip", "-tq", path)
        digest.write_text(checksums(viewer, tools))
        subprocess.run(["shasum", "-a", "256", "-c", digest.name], cwd=tmp, check=True)
        if publish:
            check_tag(tag)
            notes = Path("docs/releases") / (tag + ".md")
            flags = ["--notes-file", notes] if notes.is_file() else ["--generate-notes"]
            if "-" in tag:
                flags += ["--prerelease", "--latest=false"]
            mac.run("gh", "release", "create", tag, "--repo", REPO, "--verify-tag",
                    "--title", f"Fireshark {tag}", *flags, viewer, tools, digest)
        for path in (viewer, tools, digest):
            path.replace(out / path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--local", action="store_true")
    mode.add_argument("--publish", action="store_true")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", args.tag):
        raise SystemExit("Expected a release tag")
    if args.verify:
        verify_published(args.tag)
    else:
        package(args.tag, local=args.local, publish=args.publish)
