import json

import pytest

from mdatp import _set_device_tag, health, scan
from system import CommandError


def test_health_returns_only_selected_fields(monkeypatch):
    payload = {
        "healthy": True,
        "licensed": True,
        "org_id": "tenant-secret",
        "device_id": "device-secret",
    }
    monkeypatch.setattr(
        "mdatp.run",
        lambda *args, **kwargs: type(
            "Result", (), {"stdout": json.dumps(payload), "returncode": 0}
        )(),
    )
    result = health()
    assert result == {"healthy": "True", "licensed": "True"}
    assert "org_id" not in result


def test_health_rejects_unhealthy_agent(monkeypatch):
    monkeypatch.setattr(
        "mdatp.run",
        lambda *args, **kwargs: type(
            "Result", (), {"stdout": '{"healthy": false}', "returncode": 0}
        )(),
    )
    with pytest.raises(CommandError, match="unhealthy"):
        health()


def test_scan_builds_argv_without_shell(monkeypatch):
    seen = []
    monkeypatch.setattr(
        "mdatp.run",
        lambda command, **kwargs: (
            seen.append(command) or type("Result", (), {"stdout": "done", "returncode": 0})()
        ),
    )
    assert scan("custom", "/tmp/unsafe; echo no", ignore_exclusions=True) == "done"
    assert seen == [
        [
            "/usr/bin/mdatp",
            "scan",
            "custom",
            "--path",
            "/tmp/unsafe; echo no",
            "--ignore-exclusions",
        ]
    ]


def test_scan_rejects_path_for_quick_scan():
    with pytest.raises(ValueError, match="custom scans"):
        scan("quick", "/")


def test_setting_existing_device_tag_accepts_status_two(monkeypatch):
    responses = iter(
        [
            type("Result", (), {"stdout": "", "returncode": 2})(),
            type(
                "Result",
                (),
                {
                    "stdout": json.dumps(
                        {
                            "healthy": True,
                            "edr_device_tags": [{"key": "GROUP", "value": "atcdev-microk8s"}],
                        }
                    ),
                    "returncode": 0,
                },
            )(),
        ]
    )
    monkeypatch.setattr("mdatp.run", lambda *args, **kwargs: next(responses))

    _set_device_tag("atcdev-microk8s")


def test_setting_device_tag_rejects_unconverged_status_two(monkeypatch):
    responses = iter(
        [
            type("Result", (), {"stdout": "", "returncode": 2})(),
            type(
                "Result",
                (),
                {
                    "stdout": json.dumps(
                        {
                            "healthy": True,
                            "edr_device_tags": [{"key": "GROUP", "value": "different-tag"}],
                        }
                    ),
                    "returncode": 0,
                },
            )(),
        ]
    )
    monkeypatch.setattr("mdatp.run", lambda *args, **kwargs: next(responses))

    with pytest.raises(CommandError, match="status 2"):
        _set_device_tag("atcdev-microk8s")
