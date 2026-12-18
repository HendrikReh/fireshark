"""Exercise the hosted signing boundary with dummy credentials only."""
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import ci_macos as ci


class CredentialsTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "MACOS_TEAM_ID": ""}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_partial_configuration_fails(self):
        self.assertIsNone(ci.take_credentials())
        os.environ["MACOS_P12_PASSWORD"] = "unused"
        with self.assertRaises(SystemExit):
            ci.take_credentials()
        os.environ["MACOS_TEAM_ID"] = "AB12345678"
        with self.assertRaises(SystemExit):
            ci.take_credentials()

    def test_cleanup_even_when_signing_fails(self):
        os.environ["MACOS_TEAM_ID"] = "AB12345678"
        os.environ.update(dict.fromkeys(ci.SECRET_NAMES, "dGVzdA=="))
        creds = ci.take_credentials()
        self.assertFalse(set(ci.SECRET_NAMES).intersection(os.environ))
        with patch.object(ci, "private_command"), patch.object(ci, "install_intermediate") as install, \
                patch.object(ci.mac, "run") as run:
            with self.assertRaises(RuntimeError):
                with ci.hosted_keychain(ci.mac.team_id(), creds):
                    chain = os.environ["MACOS_KEYCHAIN"]
                    self.assertFalse(Path(chain).with_name("identity.p12").exists())
                    raise RuntimeError()
            install.assert_called_once_with(chain)
            run.assert_called_once_with("security", "delete-keychain", chain)
            self.assertNotIn("MACOS_KEYCHAIN", os.environ)

    def test_intermediate_verified_before_import(self):
        os.environ["DEVELOPER_DIR"] = "/Xcode.app/Contents/Developer"
        with patch.object(Path, "is_file", return_value=True), patch.object(ci.mac, "run") as run:
            ci.install_intermediate("temp.keychain-db")
        verify, install = run.call_args_list
        self.assertEqual(verify.args[:2], ("security", "verify-cert"))
        self.assertEqual(install.args[:4], ("security", "add-certificates", "-k", "temp.keychain-db"))
        self.assertEqual(install.args[-1].name, "DeveloperIDCA-G2.cer")

    def test_setup_errors_do_not_echo_passwords(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaises(SystemExit) as error:
                ci.private_command("security", "import", "-P", "test-password")
        self.assertNotIn("test-password", str(error.exception))


if __name__ == "__main__":
    unittest.main()
