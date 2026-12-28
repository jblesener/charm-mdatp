"""Microsoft Defender for Endpoint workload operations."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from models import DesiredState
from packages import package_version
from system import CommandError, atomic_write, failure_detail, remove_if_present, run

ONBOARDING_PATH = Path("/etc/opt/microsoft/mdatp/mdatp_onboard.json")
MANAGED_CONFIG_PATH = Path("/etc/opt/microsoft/mdatp/managed/mdatp_managed.json")
SERVICE_NAME = "mdatp"
TAG_UNCHANGED_MARKER = "same as the current value"
TAG_SET_ATTEMPTS = 12
TAG_SET_DELAY = 5
HEALTH_WAIT_ATTEMPTS = 12
HEALTH_WAIT_DELAY = 5
# Fields of `mdatp health --output json` to return from the refresh-health action.
# Juju allows only lowercase letters, digits, hyphens and periods in result names.
HEALTH_RESULTS = {
    "healthy": "healthy",
    "licensed": "licensed",
    "appVersion": "app-version",
    "productExpiration": "product-expiration",
    "realTimeProtectionEnabled": "real-time-protection-enabled",
    "realTimeProtectionAvailable": "real-time-protection-available",
    "automaticDefinitionUpdateEnabled": "automatic-definition-update-enabled",
    "cloudEnabled": "cloud-enabled",
    "edrDeviceTags": "edr-device-tags",
}

logger = logging.getLogger(__name__)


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
    _wait_until_healthy()
    return changed


def _wait_until_healthy() -> None:
    """Give Defender about a minute to report healthy after a (re)start or boot.

    Returns either way; the caller's health() check decides the final status.
    """
    for attempt in range(HEALTH_WAIT_ATTEMPTS):
        if attempt:
            time.sleep(HEALTH_WAIT_DELAY)
        try:
            if _health_data().get("healthy") is True:
                return
        except CommandError:
            pass
    logger.warning("Microsoft Defender did not report healthy within the wait period")


def health() -> dict[str, str]:
    """Return a non-secret subset of mdatp health, keyed by action result name."""
    health_data = _health_data()
    summary = {}
    for field, name in HEALTH_RESULTS.items():
        value = health_data.get(field)
        # Settings that an administrator can manage are nested, for example
        # {"displayValue": true, "isManaged": false, "value": true}.
        if isinstance(value, dict):
            value = value.get("value")
        if value is not None:
            summary[name] = json.dumps(value) if isinstance(value, (dict, list)) else str(value)
    if health_data.get("healthy") is not True:
        raise HealthError("Microsoft Defender reports unhealthy")
    return summary


def _health_data() -> dict[str, object]:
    """Return the Defender health response as structured data."""
    result = run(["/usr/bin/mdatp", "health", "--output", "json"])
    try:
        health_data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise HealthError("mdatp health returned invalid JSON") from error
    if not isinstance(health_data, dict):
        raise HealthError("mdatp health returned an invalid response")
    return health_data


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
            logger.warning(
                "mdatp edr tag remove exited with status %s: %s",
                result.returncode,
                failure_detail(result),
            )
            raise CommandError("unable to clear the Microsoft Defender device tag")
        return
    # Right after boot Defender can take a while before it accepts tag changes or
    # reports its tags, so retry the whole check-and-set for about a minute.
    for attempt in range(TAG_SET_ATTEMPTS):
        if attempt:
            time.sleep(TAG_SET_DELAY)
        if _current_group_device_tag() == tag:
            return
        result = run(
            [
                "/usr/bin/mdatp",
                "edr",
                "tag",
                "set",
                "--name",
                "GROUP",
                "--value",
                tag,
            ],
            check=False,
        )
        if result.returncode == 0:
            return
        output = f"{result.stdout}\n{result.stderr}"
        # mdatp exits 2 when the tag already has this value.
        if result.returncode == 2 and TAG_UNCHANGED_MARKER in output.lower():
            return
        logger.warning(
            "mdatp edr tag set exited with status %s (attempt %s/%s): %s",
            result.returncode,
            attempt + 1,
            TAG_SET_ATTEMPTS,
            failure_detail(result),
        )
    raise CommandError(
        f"unable to set the Microsoft Defender device tag (status {result.returncode})"
    )


def _current_group_device_tag() -> str | None:
    """Return the GROUP device tag, or None when Defender does not report it.

    `mdatp health --output json` omits the tags, so read the single field, which
    prints a JSON list such as [{"key":"GROUP","value":"example"}].
    """
    try:
        result = run(
            ["/usr/bin/mdatp", "health", "--field", "edr_device_tags"],
            check=False,
        )
    except CommandError:
        return None
    if result.returncode != 0:
        return None
    try:
        tags = json.loads(result.stdout.strip() or "[]")
    except json.JSONDecodeError:
        return None
    if not isinstance(tags, list):
        return None
    for item in tags:
        if (
            isinstance(item, dict)
            and item.get("key") == "GROUP"
            and isinstance(item.get("value"), str)
        ):
            return item["value"]
    return None
