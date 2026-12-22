import pytest

from secret_utils import SecretConfigurationError, _validate_onboarding


def test_onboarding_accepts_nonempty_json_object():
    _validate_onboarding('{"tenantId":"test"}')


@pytest.mark.parametrize("content", ["", "[]", "{}", '"string"', "not-json"])
def test_onboarding_rejects_invalid_content(content):
    with pytest.raises(SecretConfigurationError):
        _validate_onboarding(content)
