"""Synthetic offline first-enrollment tests; never use deployed credentials."""
from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from app.sealed_credentials import unseal_sudo, verify_password, verify_token
from ssh_mcp_secrets import cli, init

OAUTH = "synthetic-oauth-credential-" + "a" * 36
CONSOLE = "synthetic-console-password"
METRICS = "synthetic-bearer-" + "b" * 36
SUDO = "synthetic-sudo-password"
ISSUER = "https://demo.example.org"
HOST = {"alias": "demo-node-a", "username": "demo-user", "address": "demo.example.org",
        "port": 22, "principals": ["demo-operator"], "environment": "non-production",
        "access": "restricted", "privileged_access": "restricted", "max_parallel": 1}


class InitTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="synthetic-init-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inventory = self.root / "inventory.json"
        self.inventory.write_text(json.dumps({"version": 1, "hosts": [HOST]}))
        self.inventory.chmod(0o600)
        self.metrics = self.root / "metrics"
        self.metrics.write_text(METRICS + "\n")
        self.metrics.chmod(0o600)
        self.dest = self.root / "enrollment"

    def args(self, **overrides):
        params = dict(output_dir=self.dest, inventory=self.inventory,
                      expected_inventory=hashlib.sha256(self.inventory.read_bytes()).hexdigest(),
                      deployment="lab", issuer=ISSUER, metrics_file=self.metrics,
                      jenkins_metrics=False, sudo_hosts=["demo-node-a"])
        params.update(overrides)
        return params

    def init(self, **overrides):
        with patch.object(cli.getpass, "getpass", side_effect=[
                OAUTH, OAUTH, CONSOLE, CONSOLE, SUDO, SUDO]):
            init.initialize(**self.args(**overrides))

    def test_complete_bundle_and_second_independent_key(self):
        self.init()
        path = self.dest / "ssh-mcp-secrets"
        first = json.loads(path.read_bytes())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o700)
        self.assertEqual(set(p.name for p in self.dest.iterdir()),
                         {"ssh-mcp-secrets", "identity.pub"})
        self.assertTrue(verify_password(OAUTH, first["oauth_login_verifier"], "oauth-login"))
        self.assertTrue(verify_password(CONSOLE, first["viewer_verifier"], "console-login"))
        self.assertTrue(verify_token(METRICS, first["metrics_verifier"]))
        self.assertEqual(unseal_sudo(CONSOLE, first["sealed_sudo"]["demo-node-a"],
                                    deployment="lab", issuer=ISSUER,
                                    alias="demo-node-a", username="demo-user"), SUDO)
        key = serialization.load_ssh_private_key(first["ssh_private_key"].encode(), password=None)
        self.assertEqual(key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                        serialization.PublicFormat.OpenSSH),
                         (self.dest / "identity.pub").read_bytes().strip())
        for clear in (OAUTH, CONSOLE, SUDO, METRICS):
            self.assertNotIn(clear.encode(), path.read_bytes())
        second = self.root / "other"
        self.init(output_dir=second)
        other = json.loads((second / "ssh-mcp-secrets").read_bytes())
        for name in ("oauth_signing_key", "ssh_private_key", "viewer_generation",
                     "oauth_login_verifier", "viewer_verifier", "sealed_sudo"):
            self.assertNotEqual(first[name], other[name])
        self.assertEqual(first["metrics_verifier"], other["metrics_verifier"])

    def test_no_overwrite_and_invalid_input(self):
        self.dest.mkdir()
        with self.assertRaises(cli.RotationError):
            self.init()
        self.dest.rmdir()
        for bad in ({"expected_inventory": "0" * 64}, {"expected_inventory": "bad"},
                    {"sudo_hosts": ["missing"]}, {"sudo_hosts": ["demo-node-a", "demo-node-a"]},
                    {"output_dir": Path("relative")}, {"issuer": "http://example.org"}):
            with self.subTest(bad=bad), self.assertRaises(cli.RotationError):
                self.init(**bad)
        self.assertFalse(self.dest.exists())
        self.metrics.chmod(0o644)
        with self.assertRaises(cli.RotationError):
            self.init()
        self.metrics.chmod(0o600)
        self.metrics.write_text("short")
        with self.assertRaises(cli.RotationError):
            self.init()
        self.assertFalse(self.dest.exists())

    def test_rejected_inventory_and_symlinks(self):
        for host in (dict(HOST, privileged_access="none"), dict(HOST, unexpected="field"),
                     dict(HOST, port=0), dict(HOST, username="invalid user")):
            self.inventory.write_text(json.dumps({"version": 1, "hosts": [host]}))
            with self.assertRaises(ValueError):
                self.init()
        self.inventory.write_text(json.dumps({"version": 1, "hosts": [HOST]}))
        link = self.root / "link"
        link.symlink_to(self.metrics)
        with self.assertRaises(OSError):
            self.init(metrics_file=link)
        alias = self.root / "redirected"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(cli.RotationError):
            self.init(output_dir=alias / "enrollment")
        self.dest.symlink_to(self.root / "missing")
        with self.assertRaises(cli.RotationError):
            self.init()
        self.dest.unlink()

    def test_unconfirmed_or_reused_passwords(self):
        for answers in ([OAUTH, CONSOLE], [OAUTH, OAUTH, OAUTH, OAUTH, SUDO, SUDO]):
            with patch.object(cli.getpass, "getpass", side_effect=answers):
                with self.assertRaises(cli.RotationError):
                    init.initialize(**self.args())
        self.assertFalse(self.dest.exists())
        with patch.object(cli.getpass, "getpass", side_effect=init.getpass.GetPassWarning):
            with self.assertRaises(cli.RotationError):
                init.initialize(**self.args())

    def test_input_change_and_concurrent_destination_fail_closed(self):
        with patch.object(init, "_metrics", side_effect=[METRICS, METRICS + "changed"]):
            with self.assertRaises(cli.RotationError):
                self.init()
        self.assertFalse(self.dest.exists())
        original = init._prepare

        def create_dest(*args, **kwargs):
            result = original(*args, **kwargs)
            self.dest.mkdir()
            (self.dest / "unrelated").write_text("keep")
            return result

        with patch.object(init, "_prepare", side_effect=create_dest):
            with self.assertRaises(FileExistsError):
                self.init()
        self.assertEqual((self.dest / "unrelated").read_text(), "keep")
        self.assertFalse((self.dest / "ssh-mcp-secrets").exists())

    def test_cli_tty_gate_and_success_output(self):
        args = ["init", "--output-dir", str(self.dest), "--inventory", str(self.inventory),
                "--expected-inventory-sha256", self.args()["expected_inventory"],
                "--deployment", "lab", "--issuer", ISSUER, "--metrics-file", str(self.metrics)]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch.object(cli.sys.stdin, "isatty", return_value=False):
            self.assertEqual(cli.main(args), 1)
        self.assertFalse(self.dest.exists())
        with redirect_stdout(out), redirect_stderr(err), \
             patch.object(cli.sys.stdin, "isatty", return_value=True), \
             patch.object(cli.sys.stderr, "isatty", return_value=True), \
             patch.object(cli.getpass, "getpass", side_effect=[OAUTH, OAUTH, CONSOLE, CONSOLE]):
            self.assertEqual(cli.main(args), 0)
        self.assertIn("INIT=PASS", out.getvalue())
        self.assertNotIn(METRICS, out.getvalue() + err.getvalue())
        self.assertEqual(json.loads((self.dest / "ssh-mcp-secrets").read_bytes())["sealed_sudo"], {})

    def test_rename_failure_and_postpublication_uncertainty(self):
        with patch.object(init.os, "rename", side_effect=OSError("synthetic rename failure")):
            with self.assertRaises(OSError):
                self.init()
        self.assertFalse(self.dest.exists())
        original = cli._sync

        def fail_after_publish(path):
            if path == self.root:
                raise OSError("synthetic fsync failure")
            original(path)

        with patch.object(cli, "_sync", side_effect=fail_after_publish):
            with self.assertRaises(cli.CommitUncertain):
                self.init()
        self.assertTrue((self.dest / "ssh-mcp-secrets").is_file())

    def test_jenkins_token_input_requires_root_and_protected_contract(self):
        with patch.object(init.os, "geteuid", return_value=1001):
            with self.assertRaises(cli.RotationError):
                init._metrics(self.metrics, jenkins=True)
        with patch.object(init.os, "geteuid", return_value=0), \
             patch("ssh_mcp_secrets.batch._trusted_jenkins", return_value=(METRICS + "\n").encode()) as read:
            self.assertEqual(init._metrics(self.metrics, jenkins=True), METRICS)
            read.assert_called_once_with(self.metrics)
