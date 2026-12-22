"""Microsoft apt repository and mdatp package lifecycle."""

from __future__ import annotations

import logging
import platform
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from models import DesiredState
from system import CommandError, TransientCommandError, atomic_write, retry, run

MICROSOFT_KEY_URL = "https://packages.microsoft.com/keys/microsoft.asc"
MICROSOFT_KEY_FINGERPRINT = "BC528686B50D79E339D3721CEB3E94ADBE1229CF"
KEYRING_PATH = Path("/usr/share/keyrings/juju-mdatp-microsoft.gpg")
SOURCE_PATH = Path("/etc/apt/sources.list.d/juju-microsoft-mdatp.list")
SUPPORTED_RELEASES = {"22.04", "24.04", "26.04"}
SUPPORTED_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
logger = logging.getLogger(__name__)


class PlatformError(RuntimeError):
    """The host is not supported by the charm."""


def platform_details() -> tuple[str, str]:
    """Return the supported Ubuntu release and apt architecture."""
    values: dict[str, str] = {}
    try:
        lines = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
        for line in lines:
            key, separator, value = line.partition("=")
            if separator:
                values[key] = value.strip('"')
    except OSError as error:
        raise PlatformError("cannot identify the operating system") from error
    if values.get("ID") != "ubuntu":
        raise PlatformError("Microsoft Defender subordinate requires Ubuntu")
    release = values.get("VERSION_ID", "")
    if release not in SUPPORTED_RELEASES:
        raise PlatformError(f"Ubuntu {release or 'unknown'} is not supported")
    machine = platform.machine()
    try:
        architecture = SUPPORTED_ARCHITECTURES[machine]
    except KeyError as error:
        raise PlatformError(f"architecture {machine} is not supported") from error
    return release, architecture


def reconcile_repository(state: DesiredState) -> bool:
    """Install the verified key and repository source."""
    release, architecture = platform_details()
    _ensure_dependencies()
    changed = _install_key()
    mirror = state.repository_mirror or "https://packages.microsoft.com"
    parsed = urlparse(mirror)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise CommandError("repository mirror is invalid")
    source = (
        f"deb [arch={architecture} signed-by={KEYRING_PATH}] "
        f"{mirror}/ubuntu/{release}/{state.channel} "
        f"{release_to_codename(release)} main\n"
    )
    changed = atomic_write(SOURCE_PATH, source) or changed
    # Refresh on full reconciliation so automatic upgrades can see new package
    # versions even when the source file itself is unchanged.
    _apt_update()
    return changed


def install_or_upgrade() -> str:
    """Install or upgrade mdatp and return its package version."""
    env = {
        **dict(__import__("os").environ),
        "DEBIAN_FRONTEND": "noninteractive",
    }
    retry(
        lambda: run(
            [
                "/usr/bin/apt-get",
                "install",
                "--yes",
                "--no-install-recommends",
                "mdatp",
            ],
            timeout=900,
            env=env,
        )
    )
    version = package_version()
    if not version:
        raise CommandError("mdatp did not install successfully")
    return version


def package_version() -> str | None:
    """Return the installed mdatp package version."""
    result = run(
        ["/usr/bin/dpkg-query", "--show", "--showformat=${Version}", "mdatp"],
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def remove() -> None:
    """Remove mdatp and only the repository files owned by this charm."""
    installed = package_version() is not None
    if installed:
        env = {
            **dict(__import__("os").environ),
            "DEBIAN_FRONTEND": "noninteractive",
        }
        retry(
            lambda: run(
                ["/usr/bin/apt-get", "purge", "--yes", "mdatp"],
                timeout=900,
                env=env,
            )
        )
    source_removed = False
    try:
        SOURCE_PATH.unlink()
        source_removed = True
    except FileNotFoundError:
        pass
    try:
        KEYRING_PATH.unlink()
    except FileNotFoundError:
        pass
    if source_removed:
        try:
            _apt_update()
        except (CommandError, TransientCommandError):
            logger.warning("unable to refresh apt after repository removal")


def release_to_codename(release: str) -> str:
    """Return Ubuntu's apt codename."""
    codenames = {
        "22.04": "jammy",
        "24.04": "noble",
        "26.04": "resolute",
    }
    try:
        return codenames[release]
    except KeyError as error:
        raise PlatformError(f"Ubuntu {release} is not supported") from error


def _ensure_dependencies() -> None:
    requirements = ("curl", "gpg", "apt-transport-https", "libplist-utils")
    missing = [
        package
        for package in requirements
        if run(
            ["/usr/bin/dpkg-query", "--show", "--showformat=${Status}", package],
            check=False,
        ).stdout
        != "install ok installed"
    ]
    if not missing:
        return
    env = {
        **dict(__import__("os").environ),
        "DEBIAN_FRONTEND": "noninteractive",
    }
    _apt_update()
    retry(
        lambda: run(
            [
                "/usr/bin/apt-get",
                "install",
                "--yes",
                *missing,
            ],
            env=env,
        )
    )


def _install_key() -> bool:
    try:
        with urllib.request.urlopen(MICROSOFT_KEY_URL, timeout=30) as response:
            key_data = response.read()
    except OSError as error:
        raise TransientCommandError("Microsoft signing key could not be downloaded") from error
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "microsoft.asc"
        target = Path(directory) / "microsoft.gpg"
        source.write_bytes(key_data)
        result = run(
            [
                "/usr/bin/gpg",
                "--batch",
                "--show-keys",
                "--with-colons",
                "--fingerprint",
                str(source),
            ]
        )
        fingerprints = [
            line.split(":")[9].replace(" ", "").upper()
            for line in result.stdout.splitlines()
            if line.startswith("fpr:")  # codespell:ignore fpr
        ]
        if MICROSOFT_KEY_FINGERPRINT not in fingerprints:
            raise CommandError("Microsoft signing key fingerprint did not match")
        run(
            [
                "/usr/bin/gpg",
                "--batch",
                "--yes",
                "--dearmor",
                "--output",
                str(target),
                str(source),
            ]
        )
        target.chmod(0o644)
        if KEYRING_PATH.exists() and KEYRING_PATH.read_bytes() == target.read_bytes():
            return False
        atomic_write_bytes(KEYRING_PATH, target.read_bytes(), mode=0o644)
        return True


def _apt_update() -> None:
    retry(lambda: run(["/usr/bin/apt-get", "update"], timeout=900))


def atomic_write_bytes(path: Path, content: bytes, mode: int) -> None:
    """Atomically write a binary keyring."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(name)
    try:
        os_module = __import__("os")
        os_module.fchmod(descriptor, mode)
        with os_module.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os_module.fsync(stream.fileno())
        os_module.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()
