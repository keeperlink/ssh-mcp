"""First-time offline enrollment. Never changes a running service or host."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import getpass
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Callable, Iterator
from urllib.parse import quote_plus
import warnings

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.sealed_credentials import from_legacy, validate_v2_secrets
from app.host_inventory import HostSpec
from app.runtime_files import _https_url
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


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_STAGE_PREFIX = ".ssh-mcp-init-"


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    """Walk and pin an owner-trusted directory chain, never following links."""
    if path.anchor != "/" or ".." in path.parts:
        raise cli.RotationError("Absolute path without traversal required")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            info = os.fstat(fd)
            if (info.st_uid not in (0, os.geteuid())
                    or (info.st_mode & 0o022
                        and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
                raise cli.RotationError("Untrusted directory ancestor")
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError:
                raise cli.RotationError("Untrusted directory path") from None
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if (info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022):
            raise cli.RotationError("Untrusted input or output directory")
        yield fd
    finally:
        os.close(fd)


def _private_dir_fd(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise cli.RotationError("Credential directory must be operator-owned and mode 0700")


def _read_at(parent: int, name: str, *, private: bool = False,
             jenkins: bool = False, maximum: int = 65536) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 1 <= info.st_size <= maximum
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022
                or (private and (info.st_uid != os.geteuid()
                                 or stat.S_IMODE(info.st_mode) != 0o600))
                or (jenkins and (info.st_uid != 0 or info.st_gid != 1000
                                 or stat.S_IMODE(info.st_mode) != 0o640))):
            raise cli.RotationError("Untrusted enrollment file owner, mode, links or size")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        if len(raw) != info.st_size:
            raise cli.RotationError("Enrollment file changed while reading")
        return raw
    finally:
        os.close(fd)


def _inventory(path: Path, expected: str, selected: list[str]) -> dict[str, str]:
    with _directory(path.parent) as parent:
        raw = _read_at(parent, path.name, maximum=262144)
    if cli._SHA.fullmatch(expected) is None:
        raise cli.RotationError("Expected inventory checksum required")
    cli._check_expected(cli._digest(raw), expected)
    # Managed startup reads UTF-8 text, unlike json.loads(bytes).
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=cli._unique)
    if type(data) is not dict:
        raise cli.RotationError("Expected inventory JSON object")
    if set(data) != {"version", "hosts"} or type(data["version"]) is not int:
        raise cli.RotationError("Invalid approved inventory")
    hosts = cli._parse_hosts(raw)
    if len(set(selected)) != len(selected) or set(selected) - set(hosts):
        raise cli.RotationError("Duplicate or unsigned privileged host")
    eligible: dict[str, str] = {}
    accounts: set[tuple[str, int, str]] = set()
    for item in data["hosts"]:
        required = {"alias", "address", "port", "username", "principals",
                    "environment", "access", "max_parallel"}
        if set(item) not in (required, required | {"privileged_access"}):
            raise cli.RotationError("Invalid signed host shape")
        host = HostSpec.model_validate(dict(item, identity_file=Path("/identity"),
                                           known_hosts_file=Path("/known_hosts")))
        if host.alias in selected:
            if host.privileged_access == "none":
                raise cli.RotationError("Selected host does not permit privileged access")
            account = (host.address.lower(), host.port, host.username)
            if account in accounts:
                raise cli.RotationError("Selected aliases share a remote account")
            accounts.add(account)
            eligible[host.alias] = host.username
    return eligible


def _metrics(path: Path, *, jenkins: bool) -> str:
    if jenkins:
        from ssh_mcp_secrets.batch import _check_jenkins_dir_info, _jenkins_location
        if os.geteuid() != 0:
            raise cli.RotationError("Root required for Jenkins token input")
        root, _ = _jenkins_location(path)
        with _directory(root) as root_fd, _directory(path.parent) as parent:
            _check_jenkins_dir_info(os.fstat(root_fd))
            _check_jenkins_dir_info(os.fstat(parent))
            raw = _read_at(parent, path.name, jenkins=True)
    else:
        with _directory(path.parent) as parent:
            _private_dir_fd(parent)
            raw = _read_at(parent, path.name, private=True)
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
    # Reserve most of the 16 KiB browser form for its signed request and fields.
    if len(quote_plus(oauth)) > 4096 or any(ch in oauth for ch in ("\r", "\n")):
        raise cli.RotationError("New OAuth password exceeds browser form budget")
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


def _write_at(parent: int, name: str, raw: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _rename_no_replace(parent: int, source: str, destination: str) -> None:
    """Linux atomic directory publication; fail closed if unavailable."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        raise cli.RotationError("Atomic no-replace directory publication unavailable") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _absent(parent: int, name: str) -> None:
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise cli.RotationError("Initialization destination must be absent")


def _same_directory(path: Path, original: int) -> None:
    with _directory(path) as current:
        if not os.path.samestat(os.fstat(original), os.fstat(current)):
            raise cli.RotationError("Output directory changed during initialization")


def _publish(parent: int, output_dir: Path, raw: bytes, public: bytes,
             *, precheck: Callable[[], None]) -> None:
    name = _STAGE_PREFIX + secrets.token_hex(16)
    os.mkdir(name, mode=0o700, dir_fd=parent)
    stage = os.open(name, _DIR_FLAGS, dir_fd=parent)
    try:
        _private_dir_fd(stage)
        _write_at(stage, "ssh-mcp-secrets", raw)
        _write_at(stage, "identity.pub", public)
        os.fsync(stage)
        if (_read_at(stage, "ssh-mcp-secrets", private=True) != raw
                or _read_at(stage, "identity.pub", private=True) != public):
            raise cli.RotationError("Staged enrollment readback differs")
        precheck()
        _same_directory(output_dir.parent, parent)
        _rename_no_replace(parent, name, output_dir.name)
        os.fsync(parent)
        with _directory(output_dir) as committed:
            _private_dir_fd(committed)
            if (not os.path.samestat(os.fstat(stage), os.fstat(committed))
                    or _read_at(committed, "ssh-mcp-secrets", private=True) != raw
                    or _read_at(committed, "identity.pub", private=True) != public):
                raise cli.CommitUncertain("Initialization readback differs")
    except BaseException:
        try:
            stage_info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            raise cli.CommitUncertain("Initialization may have committed; inspect destination",
                                      expected_digest=cli._digest(raw)) from None
        if not os.path.samestat(stage_info, os.fstat(stage)):
            raise cli.CommitUncertain("Initialization staging name changed; inspect destination",
                                      expected_digest=cli._digest(raw)) from None
        for leaf in ("ssh-mcp-secrets", "identity.pub"):
            try:
                os.unlink(leaf, dir_fd=stage)
            except FileNotFoundError:
                pass
        os.rmdir(name, dir_fd=parent)
        raise
    finally:
        os.close(stage)


def initialize(*, output_dir: Path, inventory: Path, expected_inventory: str,
               deployment: str, issuer: str, metrics_file: Path,
               jenkins_metrics: bool, sudo_hosts: list[str]) -> None:
    """Prepare a new private bundle; the operator separately enrolls hosts."""
    cli._binding(deployment, issuer)
    if not _https_url(issuer, origin_only=True):
        raise cli.RotationError("Managed enrollment requires an HTTPS issuer")
    if output_dir.anchor != "/" or not output_dir.name or ".." in output_dir.parts:
        raise cli.RotationError("Absolute enrollment destination required")
    with _directory(output_dir.parent) as parent:
        _private_dir_fd(parent)
        _absent(parent, output_dir.name)
        hosts = _inventory(inventory, expected_inventory, sudo_hosts)
        metrics = _metrics(metrics_file, jenkins=jenkins_metrics)
        value, public = _prepare(metrics, hosts, deployment=deployment, issuer=issuer)
        raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
        if len(raw) > 65536:
            raise cli.RotationError("Prepared sealed revision exceeds size bound")
        validate_v2_secrets(cli._decode(raw))

        def precheck() -> None:
            if (_inventory(inventory, expected_inventory, sudo_hosts) != hosts
                    or _metrics(metrics_file, jenkins=jenkins_metrics) != metrics):
                raise cli.RotationError("Approved enrollment inputs changed")
            _private_dir_fd(parent)

        _publish(parent, output_dir, raw, public, precheck=precheck)
