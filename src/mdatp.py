"""Microsoft Defender for Endpoint workload operations."""

from __future__ import annotations

import json
from pathlib import Path

from models import DesiredState
from packages import package_version
from system import CommandError, atomic_write, remove_if_present, run

ONBOARDING_PATH = Path("/etc/opt/microsoft/mdatp/mdatp_onboard.json")
MANAGED_CONFIG_PATH = Path("/etc/opt/microsoft/mdatp/managed/mdatp_managed.json")
SERVICE_NAME = "mdatp"


class HealthError(CommandError):
    """Defender is installed but not healthy."""


def reconcile(state: DesiredState, *, onboarding: str, proxy: str | None) -> bool:
    """Converge the Defender configuration and service."""
    changed = False
    changed = atomic_write(ONBOARDING_PATH, onboarding, mode=0o600) or changed
    changed = (
        atomic_write(
            MANAGED_CONFIG_PATH,
            state.managed_preferences(proxy),
            mode=0o644,
        )
        or changed
    )
    run(["/usr/bin/systemctl", "enable", "--now", SERVICE_NAME])
    if changed:
        run(["/usr/bin/systemctl", "restart", SERVICE_NAME])
    _set_device_tag(state.device_tag)
    return changed


def health() -> dict[str, str]:
    """Return a non-secret subset of mdatp health."""
    result = run(["/usr/bin/mdatp", "health", "--output", "json"])
    try:
        health_data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise HealthError("mdatp health returned invalid JSON") from error
    if not isinstance(health_data, dict):
        raise HealthError("mdatp health returned an invalid response")
    keys = (
        "healthy",
        "app_version",
        "product_expiration",
        "real_time_protection_enabled",
        "real_time_protection_available",
        "automatic_definition_update_enabled",
        "cloud_enabled",
        "licensed",
        "edr_machine_tags",
    )
    summary = {
        key: str(health_data[key])
        for key in keys
        if key in health_data and health_data[key] is not None
    }
    if health_data.get("healthy") is not True:
        raise HealthError("Microsoft Defender reports unhealthy")
    return summary


def version() -> str | None:
    """Return the installed package version."""
    return package_version()


def scan(scan_type: str, path: str | None = None, *, ignore_exclusions: bool = False) -> str:
    """Run an on-demand scan and return concise, non-secret output."""
    if scan_type not in {"quick", "full", "custom"}:
        raise ValueError("scan type must be quick, full, or custom")
    command = ["/usr/bin/mdatp", "scan", scan_type]
    if scan_type == "custom":
        if not path or not path.startswith("/"):
            raise ValueError("custom scans require an absolute path")
        command.extend(["--path", path])
        if ignore_exclusions:
            command.append("--ignore-exclusions")
    elif path:
        raise ValueError("path is only valid for custom scans")
    result = run(command, timeout=86400)
    output = result.stdout.strip()
    return output[-2000:] if output else "scan completed"


def remove() -> None:
    """Remove files owned by this charm."""
    remove_if_present(MANAGED_CONFIG_PATH)
    remove_if_present(ONBOARDING_PATH)


def _set_device_tag(tag: str) -> None:
    if not tag:
        result = run(
            [
                "/usr/bin/mdatp",
                "edr",
                "tag",
                "remove",
                "--name",
                "GROUP",
            ],
            check=False,
        )
        if result.returncode not in {0, 1, 2}:
            raise CommandError("unable to clear the Microsoft Defender device tag")
        return
    run(
        [
            "/usr/bin/mdatp",
            "edr",
            "tag",
            "set",
            "--name",
            "GROUP",
            "--value",
            tag,
        ]
    )
