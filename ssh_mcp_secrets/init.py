"""First-time offline enrollment. Never changes a running service or host."""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
from typing import Any
import warnings

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.sealed_credentials import from_legacy, validate_v2_secrets
from app.ssh_executor import HostSpec
from ssh_mcp_secrets import cli


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--expected-inventory-sha256", required=True)
    parser.add_argument("--deployment", required=True, choices=("lab", "production"))
    parser.add_argument("--issuer", required=True)
    token = parser.add_mutually_exclusive_group(required=True)
    token.add_argument("--metrics-file", type=Path)
    token.add_argument("--jenkins-metrics-file", type=Path)
    parser.add_argument("--sudo-host", action="append", default=[])


def _absolute(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or path.parent.resolve(strict=True) != path.parent:
        raise cli.RotationError("Absolute path without redirected parents required")


def _inventory(path: Path, expected: str, selected: list[str]) -> dict[str, str]:
    _absolute(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        raise cli.RotationError("Untrusted approved inventory")
    raw = cli._read_file(path, private=False, maximum=262144)
    if cli._SHA.fullmatch(expected) is None:
        raise cli.RotationError("Expected inventory checksum required")
    cli._check_expected(cli._digest(raw), expected)
    data = cli._decode(raw)
    if set(data) != {"version", "hosts"} or type(data["version"]) is not int:
        raise cli.RotationError("Invalid approved inventory")
    hosts = cli._parse_hosts(raw)
    if len(set(selected)) != len(selected) or set(selected) - set(hosts):
        raise cli.RotationError("Duplicate or unsigned privileged host")
    eligible: dict[str, str] = {}
    for item in data["hosts"]:
        required = {"alias", "address", "port", "username", "principals",
                    "environment", "access", "max_parallel"}
        if set(item) not in (required, required | {"privileged_access"}):
            raise cli.RotationError("Invalid signed host shape")
        # Runtime bootstrap supplies these two paths; only the signed fields
        # are accepted from the operator inventory.
        host = HostSpec.model_validate(dict(item, identity_file=Path("/identity"),
                                           known_hosts_file=Path("/known_hosts")))
        if host.alias in selected:
            if host.privileged_access == "none":
                raise cli.RotationError("Selected host does not permit privileged access")
            eligible[host.alias] = host.username
    return eligible


def _metrics(path: Path, *, jenkins: bool) -> str:
    _absolute(path)
    if jenkins:
        from ssh_mcp_secrets.batch import _trusted_jenkins
        if os.geteuid() != 0:
            raise cli.RotationError("Root required for Jenkins token input")
        raw = _trusted_jenkins(path)
    else:
        cli._private_dir(path.parent)
        raw = cli._read_file(path, private=True)
    value = raw.decode("utf-8").strip()
    if not 32 <= len(value) <= 8192 or any(not 33 <= ord(ch) <= 126 for ch in value):
        raise cli.RotationError("Invalid protected metrics bearer token")
    return value


def _confirmed(label: str) -> str:
    # A getpass fallback must never echo a credential even if a caller
    # supplied a TTY that ceased to support hidden input.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return cli._prompt(label, confirm=True)
        except getpass.GetPassWarning:
            raise cli.RotationError("Hidden terminal input unavailable") from None


def _prepare(metrics: str, hosts: dict[str, str], *, deployment: str,
             issuer: str) -> tuple[dict[str, Any], bytes]:
    oauth = _confirmed("New OAuth password")
    console = _confirmed("New Console password")
    sudo = {alias: _confirmed("New sudo credential for " + alias) for alias in hosts}
    signing = secrets.token_urlsafe(48)
    if len({oauth, console, metrics, signing, *sudo.values()}) != 4 + len(sudo):
        raise cli.RotationError("Independent credentials must be distinct")
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode("ascii")
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH) + b"\n"
    # Use the established in-memory conversion routine on newly prepared
    # inputs, never a persisted legacy file or another instance's secrets.
    value = from_legacy({"version": 1, "oauth_login_key": oauth,
                         "viewer_password": console, "oauth_signing_key": signing,
                         "metrics_token": metrics, "ssh_private_key": private,
                         "sudo_passwords": sudo},
                        console_password=console, hosts=hosts,
                        deployment=deployment, issuer=issuer)
    return value, public


def initialize(*, output_dir: Path, inventory: Path, expected_inventory: str,
               deployment: str, issuer: str, metrics_file: Path,
               jenkins_metrics: bool, sudo_hosts: list[str]) -> None:
    """Prepare a new private bundle; the operator separately enrolls hosts."""
    cli._binding(deployment, issuer)
    _absolute(output_dir)
    cli._private_dir(output_dir.parent)
    if os.path.lexists(output_dir):
        raise cli.RotationError("Initialization destination must be absent")
    hosts = _inventory(inventory, expected_inventory, sudo_hosts)
    metrics = _metrics(metrics_file, jenkins=jenkins_metrics)
    value, public = _prepare(metrics, hosts, deployment=deployment, issuer=issuer)
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    if len(raw) > 65536:
        raise cli.RotationError("Prepared sealed revision exceeds size bound")
    validate_v2_secrets(cli._decode(raw))

    # Stage both complete files in a private sibling. Reserve the final
    # name exclusively with mkdir before renaming the bundle over our own
    # empty reservation. No previously existing directory can be replaced.
    with tempfile.TemporaryDirectory(prefix=".ssh-mcp-init-", dir=output_dir.parent) as temp:
        stage = Path(temp)
        cli._private_dir(stage)
        cli._write_new(stage / "ssh-mcp-secrets", raw)
        cli._write_new(stage / "identity.pub", public)
        cli._sync(stage)
        if (cli._read_file(stage / "ssh-mcp-secrets", private=True) != raw
                or cli._read_file(stage / "identity.pub", private=True) != public):
            raise cli.RotationError("Staged enrollment readback differs")
        if (_inventory(inventory, expected_inventory, sudo_hosts) != hosts
                or _metrics(metrics_file, jenkins=jenkins_metrics) != metrics):
            raise cli.RotationError("Approved enrollment inputs changed")
        cli._private_dir(output_dir.parent)
        output_dir.mkdir(mode=0o700)
        try:
            os.rename(stage, output_dir)
            cli._sync(output_dir.parent)
            cli._private_dir(output_dir)
            if (cli._read_file(output_dir / "ssh-mcp-secrets", private=True) != raw
                    or cli._read_file(output_dir / "identity.pub", private=True) != public):
                raise cli.CommitUncertain("Initialization readback differs")
        except BaseException:
            if not stage.exists():
                raise cli.CommitUncertain("Initialization may have committed; inspect destination",
                                          expected_digest=cli._digest(raw)) from None
            output_dir.rmdir()
            raise
