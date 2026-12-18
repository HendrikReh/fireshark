"""Short-lived signing credentials for release steps on GitHub-hosted Macs."""
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

import macos_release as mac

SECRET_NAMES = ("MACOS_P12_BASE64", "MACOS_P12_PASSWORD", "MACOS_APPLE_ID", "MACOS_APP_PASSWORD")


def take_credentials():
    # Keep secrets out of child processes, including SwiftPM and GitHub CLI.
    credentials = {name: os.environ.pop(name, "") for name in SECRET_NAMES}
    if not os.environ.get("GITHUB_ACTIONS"):
        return None
    if not os.environ.get("MACOS_TEAM_ID"):
        if any(credentials.values()):
            raise SystemExit("Missing MACOS_TEAM_ID for configured signing credentials")
        os.environ.pop("MACOS_TEAM_ID", None)
        return None
    if not all(credentials.values()):
        raise SystemExit("Signing is required but the macos-signing environment is incomplete")
    return credentials


def private_command(*args):
    # CalledProcessError would include command-line passwords in a traceback.
    result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise SystemExit(f"Signing credential setup failed ({args[0]} {args[1]})")


def install_intermediate(chain):
    # A fresh keychain may pair the .p12 with its key but find no valid identities.
    developer = os.environ.get("DEVELOPER_DIR") or subprocess.check_output(
        ["xcode-select", "--print-path"], text=True).strip()
    intermediate = (Path(developer).parent / "SharedFrameworks" / "DVTFoundation.framework"
                    / "Resources" / "DeveloperIDCA-G2.cer")
    if intermediate.is_file():
        mac.run("security", "verify-cert", "-c", intermediate, "-L", "-p", "basic")
        mac.run("security", "add-certificates", "-k", chain, intermediate)


@contextmanager
def hosted_keychain(team, credentials):
    if not credentials:
        yield
        return
    with tempfile.TemporaryDirectory() as folder:
        chain = str(Path(folder) / "signing.keychain-db")
        p12 = Path(folder) / "identity.p12"
        password = secrets.token_hex(32)
        private_command("security", "create-keychain", "-p", password, chain)
        try:
            private_command("security", "set-keychain-settings", "-lut", "7200", chain)
            private_command("security", "unlock-keychain", "-p", password, chain)
            install_intermediate(chain)
            p12.write_bytes(base64.b64decode(credentials["MACOS_P12_BASE64"], validate=True))
            private_command("security", "import", p12, "-k", chain, "-P",
                            credentials["MACOS_P12_PASSWORD"], "-T", "/usr/bin/codesign")
            p12.unlink()
            private_command("security", "set-key-partition-list", "-S", "apple-tool:,apple:",
                            "-s", "-k", password, chain)
            private_command("xcrun", "notarytool", "store-credentials", mac.PROFILE,
                            "--keychain", chain, "--team-id", team, "--apple-id",
                            credentials["MACOS_APPLE_ID"], "--password", credentials["MACOS_APP_PASSWORD"])
            os.environ["MACOS_KEYCHAIN"] = chain
            yield
        finally:
            os.environ.pop("MACOS_KEYCHAIN", None)
            mac.run("security", "delete-keychain", chain)
