import json

import pytest

from models import ConfigurationError, DesiredState


def defaults(**overrides):
    values = {
        "repository-channel": "prod",
        "repository-mirror": "",
        "real-time-protection": True,
        "cloud-protection": True,
        "automatic-sample-submission": True,
        "automatic-definition-update": True,
        "scheduled-scan": "daily",
        "scheduled-scan-type": "quick",
        "scheduled-scan-time": "03:15",
        "scheduled-scan-day": 1,
        "device-tag": "juju-prod",
    }
    values.update(overrides)
    return values


def test_managed_preferences_are_deterministic():
    state = DesiredState.from_config(defaults())
    result = json.loads(state.managed_preferences("http://proxy.example:3128"))
    assert result["antivirusEngine"] == {
        "enforcementLevel": "real_time",
        "scheduledScan": "enabled",
    }
    assert result["scheduledScan"]["dailyConfiguration"]["timeOfDay"] == 195
    assert result["cloudService"]["proxy"] == "http://proxy.example:3128"
    assert result["cloudService"]["automaticSampleSubmissionConsent"] == "safe"


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"scheduled-scan-time": "25:00"}, "HH:MM"),
        ({"repository-channel": "custom"}, "repository-channel"),
        ({"repository-mirror": "file:///tmp/repo"}, "HTTP"),
        ({"device-tag": "bad\nvalue"}, "device-tag"),
    ],
)
def test_invalid_configuration_is_rejected(override, message):
    with pytest.raises(ConfigurationError, match=message):
        DesiredState.from_config(defaults(**override))


def test_weekly_configuration_includes_scan_type():
    state = DesiredState.from_config(
        defaults(**{"scheduled-scan": "weekly", "scheduled-scan-day": 7})
    )
    result = json.loads(state.managed_preferences(None))
    weekly = result["scheduledScan"]["weeklyConfiguration"]
    assert weekly == {"dayOfWeek": 7, "scanType": "quick", "timeOfDay": 195}
