import pytest

from models import DesiredState
from packages import (
    PlatformError,
    reconcile_repository,
    release_to_codename,
)


def _state(**overrides):
    config = {
        "repository-channel": "prod",
        "repository-mirror": "",
        "real-time-protection": True,
        "pua-protection": "block",
        "cloud-protection": True,
        "automatic-sample-submission": True,
        "automatic-definition-update": True,
        "scheduled-scan": "disabled",
        "scheduled-scan-type": "quick",
        "scheduled-scan-time": "03:00",
        "scheduled-scan-day": 1,
        "device-tag": "",
    }
    config.update(overrides)
    return DesiredState.from_config(config)


def test_repository_uses_selected_channel_and_platform(monkeypatch):
    source = []
    updates = []
    monkeypatch.setattr("packages.platform_details", lambda: ("24.04", "arm64"))
    monkeypatch.setattr("packages._ensure_dependencies", lambda: None)
    monkeypatch.setattr("packages._install_key", lambda: False)
    monkeypatch.setattr(
        "packages.atomic_write",
        lambda path, content: source.append((path, content)) or True,
    )
    monkeypatch.setattr("packages._apt_update", lambda: updates.append(True))

    assert reconcile_repository(_state(**{"repository-channel": "insiders-slow"}))
    assert len(source) == 1
    assert "arch=arm64" in source[0][1]
    assert "/ubuntu/24.04/insiders-slow noble main" in source[0][1]
    assert updates == [True]


@pytest.mark.parametrize(
    ("release", "expected"),
    [("22.04", "jammy"), ("24.04", "noble"), ("26.04", "resolute")],
)
def test_supported_release_codenames(release, expected):
    assert release_to_codename(release) == expected


def test_unknown_release_is_rejected():
    with pytest.raises(PlatformError):
        release_to_codename("20.04")
