"""Package the verified viewer and command-line tools for one Fireshark release."""
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
import ci_macos
import macos_release as mac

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


def package(tag):
    credentials = ci_macos.take_credentials()
    team = mac.team_id()
    out = Path("target/dist")
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        viewer = Path(tmp) / f"Fireshark-{tag}-macOS-arm64.zip"
        tools = Path(tmp) / f"fireshark-{tag}-aarch64-apple-darwin.zip"
        checksums = Path(tmp) / "SHA256SUMS"
        with ci_macos.hosted_keychain(team, credentials):
            mac.app_zip(Path("target/Fireshark.app"), viewer, team, ["Contents/Helpers/fireshark"])
            tools_zip(tools, team)
        checksums.write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in (viewer, tools)))
        for path in (viewer, tools, checksums):
            path.replace(out / path.name)


if __name__ == "__main__":
    package(sys.argv[1])
