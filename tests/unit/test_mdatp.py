import json
import re

import pytest

from mdatp import HEALTH_RESULTS, _set_device_tag, _wait_until_healthy, health, scan
from system import CommandError


def _managed(value):
    return {"displayValue": True, "isManaged": False, "value": value}


# The format comes from mdatp 101.26102.0001; the values are those of a healthy machine.
HEALTH_JSON = {
    "$type": "getHealthAllResult",
    "appVersion": "101.26102.0001",
    "automaticDefinitionUpdateEnabled": _managed(True),
    "cloudEnabled": _managed(True),
    "edrDeviceTags": _managed([{"key": "GROUP", "value": "example"}]),
    "edrMachineId": "machine-secret",
    "healthIssues": [],
    "healthy": True,
    "licensed": True,
    "machineGuid": "guid-secret",
    "orgId": "tenant-secret",
    "productExpiration": None,
    "realTimeProtectionAvailable": True,
    "realTimeProtectionEnabled": _managed(False),
}


def test_health_returns_only_selected_fields(monkeypatch):
    monkeypatch.setattr("mdatp.run", lambda *args, **kwargs: _result(json.dumps(HEALTH_JSON)))
    assert health() == {
        "healthy": "True",
        "licensed": "True",
        "app-version": "101.26102.0001",
        "real-time-protection-enabled": "False",
        "real-time-protection-available": "True",
        "automatic-definition-update-enabled": "True",
        "cloud-enabled": "True",
        "edr-device-tags": '[{"key": "GROUP", "value": "example"}]',
    }


def test_health_result_names_are_valid_in_juju():
    # Juju rejects the whole action if one name is invalid, and ops.testing doesn't check them.
    for name in HEALTH_RESULTS.values():
        assert re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", name)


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


def _result(stdout="", returncode=0, stderr=""):
    return type("Result", (), {"stdout": stdout, "stderr": stderr, "returncode": returncode})()


UNCHANGED = "Configuration not updated\n\tNew setting value is the same as the current value\n"
GROUP_TAG = '[{"key":"GROUP","value":"atcdev-microk8s"}]'


def _fake_run(field_results, set_results):
    """Fake run(): `health --field` and `edr tag set` each answer from their own list."""
    seen = []
    fields = iter(field_results)
    sets = iter(set_results)

    def fake(command, **kwargs):
        seen.append(command)
        if command[1:3] == ["edr", "tag"]:
            return next(sets)
        assert command[1:] == ["health", "--field", "edr_device_tags"]
        return next(fields)

    return fake, seen


def _set_calls(seen):
    return [command for command in seen if command[1:3] == ["edr", "tag"]]


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr("mdatp.time.sleep", lambda seconds: None)


def test_setting_device_tag_skips_set_when_already_current(monkeypatch):
    fake, seen = _fake_run([_result(GROUP_TAG)], [])
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")

    assert _set_calls(seen) == []


def test_setting_device_tag_sets_new_value(monkeypatch):
    fake, seen = _fake_run([_result("[]")], [_result("Configuration updated")])
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")

    assert _set_calls(seen) == [
        ["/usr/bin/mdatp", "edr", "tag", "set", "--name", "GROUP", "--value", "atcdev-microk8s"]
    ]


def test_setting_device_tag_accepts_unchanged_message(monkeypatch):
    # Real mdatp output when the tag already has this value but health has not loaded it.
    fake, seen = _fake_run([_result("")], [_result(UNCHANGED, returncode=2)])
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")

    assert len(_set_calls(seen)) == 1


def test_setting_device_tag_accepts_unchanged_message_on_stderr(monkeypatch):
    fake, _ = _fake_run([_result(returncode=1)], [_result(stderr=UNCHANGED, returncode=2)])
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")


def test_setting_device_tag_retries_while_defender_starts(monkeypatch):
    # Right after boot: health cannot report tags and set fails without the marker.
    fake, seen = _fake_run(
        [_result(returncode=1), _result("not json"), _result("[]")],
        [
            _result("daemon is not running", returncode=2),
            _result(returncode=1),
            _result(UNCHANGED, returncode=2),
        ],
    )
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")

    assert len(_set_calls(seen)) == 3


def test_setting_device_tag_stops_when_tag_appears(monkeypatch):
    fake, seen = _fake_run(
        [_result("[]"), _result(GROUP_TAG)],
        [_result("daemon is not running", returncode=2)],
    )
    monkeypatch.setattr("mdatp.run", fake)

    _set_device_tag("atcdev-microk8s")

    assert len(_set_calls(seen)) == 1


def test_setting_device_tag_gives_up_after_retries(monkeypatch):
    fake, seen = _fake_run(
        [_result('[{"key":"GROUP","value":"different-tag"}]')] * 12,
        [_result("daemon is not running", returncode=2)] * 12,
    )
    monkeypatch.setattr("mdatp.run", fake)

    with pytest.raises(CommandError, match="status 2"):
        _set_device_tag("atcdev-microk8s")

    assert len(_set_calls(seen)) == 12


def test_setting_device_tag_logs_mdatp_output(monkeypatch, caplog):
    fake, _ = _fake_run(
        [_result("[]")] * 12,
        [_result("daemon is not running, token=fake-value", returncode=1)] * 12,
    )
    monkeypatch.setattr("mdatp.run", fake)

    with pytest.raises(CommandError, match="status 1"):
        _set_device_tag("atcdev-microk8s")

    assert "daemon is not running" in caplog.text
    assert "fake-value" not in caplog.text


def test_clearing_device_tag_logs_unexpected_failure(monkeypatch, caplog):
    fake, _ = _fake_run([], [_result("daemon is not running", returncode=3)])
    monkeypatch.setattr("mdatp.run", fake)

    with pytest.raises(CommandError, match="^unable to clear the Microsoft Defender device tag$"):
        _set_device_tag("")

    assert "exited with status 3: daemon is not running" in caplog.text


def test_wait_until_healthy_returns_once_healthy(monkeypatch):
    responses = iter(
        [
            _result('{"healthy": false}'),
            _result(returncode=1),
            _result('{"healthy": true}'),
        ]
    )
    calls = []
    monkeypatch.setattr(
        "mdatp.run", lambda command, **kwargs: calls.append(command) or next(responses)
    )

    _wait_until_healthy()

    assert len(calls) == 3


def test_wait_until_healthy_gives_up_without_raising(monkeypatch, caplog):
    calls = []
    monkeypatch.setattr(
        "mdatp.run",
        lambda command, **kwargs: calls.append(command) or _result('{"healthy": false}'),
    )

    _wait_until_healthy()

    assert len(calls) == 12
    assert "did not report healthy" in caplog.text
