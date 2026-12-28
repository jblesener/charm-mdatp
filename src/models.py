"""Validated desired state for the charm."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass


class ConfigurationError(ValueError):
    """The requested charm configuration is invalid."""


@dataclass(frozen=True)
class ScanSchedule:
    """Defender scheduled-scan configuration."""

    cadence: str
    scan_type: str
    time_of_day: str
    day_of_week: int


@dataclass(frozen=True)
class DesiredState:
    """Non-secret charm configuration."""

    channel: str
    repository_mirror: str
    real_time_protection: bool
    pua_protection: str
    cloud_protection: bool
    automatic_sample_submission: bool
    automatic_definition_update: bool
    schedule: ScanSchedule
    device_tag: str

    @classmethod
    def from_config(cls, config: Mapping[str, object]) -> DesiredState:
        """Build desired state from typed Juju configuration."""
        schedule = ScanSchedule(
            cadence=_string(config, "scheduled-scan"),
            scan_type=_string(config, "scheduled-scan-type"),
            time_of_day=_string(config, "scheduled-scan-time"),
            day_of_week=_integer(config, "scheduled-scan-day"),
        )
        if schedule.cadence not in {"disabled", "daily", "weekly"}:
            raise ConfigurationError("scheduled-scan must be disabled, daily, or weekly")
        if schedule.scan_type not in {"quick", "full"}:
            raise ConfigurationError("scheduled-scan-type must be quick or full")
        _validate_time(schedule.time_of_day)
        if not 1 <= schedule.day_of_week <= 7:
            raise ConfigurationError("scheduled-scan-day must be from 1 to 7")

        pua_protection = _string(config, "pua-protection")
        if pua_protection not in {"off", "audit", "block"}:
            raise ConfigurationError("pua-protection must be off, audit, or block")

        channel = _string(config, "repository-channel")
        if channel not in {"prod", "insiders-slow", "insiders-fast"}:
            raise ConfigurationError("unsupported repository-channel")

        mirror = _string(config, "repository-mirror").rstrip("/")
        if mirror and not mirror.startswith(("https://", "http://")):
            raise ConfigurationError("repository-mirror must be an HTTP(S) URL")
        if any(character.isspace() for character in mirror):
            raise ConfigurationError("repository-mirror must not contain whitespace")

        device_tag = _string(config, "device-tag").strip()
        if device_tag and (
            len(device_tag) > 128
            or any(character in device_tag for character in ("\n", "\r", "\x00"))
        ):
            raise ConfigurationError("device-tag is invalid")

        return cls(
            channel=channel,
            repository_mirror=mirror,
            real_time_protection=_boolean(config, "real-time-protection"),
            pua_protection=pua_protection,
            cloud_protection=_boolean(config, "cloud-protection"),
            automatic_sample_submission=_boolean(config, "automatic-sample-submission"),
            automatic_definition_update=_boolean(config, "automatic-definition-update"),
            schedule=schedule,
            device_tag=device_tag,
        )

    def managed_preferences(self, proxy: str | None) -> str:
        """Render Microsoft's managed JSON profile."""
        antivirus: dict[str, object] = {
            # Defender ignores a managed "disabled" level, so use the supported level that
            # turns real-time protection off.
            "enforcementLevel": ("real_time" if self.real_time_protection else "on_demand"),
            "threatTypeSettings": [
                {
                    "key": "potentially_unwanted_application",
                    "value": self.pua_protection,
                }
            ],
        }
        if self.schedule.cadence != "disabled":
            antivirus["scheduledScan"] = "enabled"

        cloud: dict[str, object] = {
            "enabled": self.cloud_protection,
            "automaticDefinitionUpdateEnabled": (self.automatic_definition_update),
            "automaticSampleSubmissionConsent": (
                "safe" if self.automatic_sample_submission else "none"
            ),
        }
        if proxy:
            cloud["proxy"] = proxy

        profile: dict[str, object] = {
            "antivirusEngine": antivirus,
            "cloudService": cloud,
        }
        if self.schedule.cadence == "daily":
            profile["scheduledScan"] = {
                "dailyConfiguration": {
                    "timeOfDay": _minutes_since_midnight(self.schedule.time_of_day)
                }
            }
        elif self.schedule.cadence == "weekly":
            profile["scheduledScan"] = {
                "weeklyConfiguration": {
                    "dayOfWeek": self.schedule.day_of_week,
                    "scanType": self.schedule.scan_type,
                    "timeOfDay": _minutes_since_midnight(self.schedule.time_of_day),
                }
            }
        return json.dumps(profile, indent=2, sort_keys=True) + "\n"


def _string(config: Mapping[str, object], key: str) -> str:
    value = config.get(key, "")
    if not isinstance(value, str):
        raise ConfigurationError(f"{key} must be a string")
    return value


def _boolean(config: Mapping[str, object], key: str) -> bool:
    value = config.get(key)
    if not isinstance(value, bool):
        raise ConfigurationError(f"{key} must be a boolean")
    return value


def _integer(config: Mapping[str, object], key: str) -> int:
    value = config.get(key)
    if not isinstance(value, int):
        raise ConfigurationError(f"{key} must be an integer")
    return value


def _validate_time(value: str) -> None:
    try:
        hour, minute = (int(part) for part in value.split(":"))
    except (TypeError, ValueError) as error:
        raise ConfigurationError("scheduled-scan-time must use HH:MM") from error
    if len(value) != 5 or not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise ConfigurationError("scheduled-scan-time must use HH:MM")


def _minutes_since_midnight(value: str) -> int:
    _validate_time(value)
    hour, minute = (int(part) for part in value.split(":"))
    return hour * 60 + minute
