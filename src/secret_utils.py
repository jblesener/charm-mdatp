"""Safe access to Juju user secrets."""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

import ops


class SecretConfigurationError(ValueError):
    """A required or optional secret is unusable."""


@dataclass(frozen=True)
class CharmSecrets:
    """Resolved secret values."""

    onboarding: str
    proxy: str | None


def resolve_secrets(charm: ops.CharmBase) -> CharmSecrets:
    """Resolve all configured Juju secrets without exposing their values."""
    onboarding = _secret_content(
        charm,
        "onboarding-secret",
        "onboarding",
        label="mdatp-onboarding",
        required=True,
    )
    if onboarding is None:
        raise SecretConfigurationError("onboarding-secret is required")
    proxy = _secret_content(
        charm,
        "proxy-secret",
        "proxy",
        label="mdatp-proxy",
        required=False,
    )
    _validate_onboarding(onboarding)
    if proxy is not None:
        try:
            parsed = urlparse(proxy)
            port = parsed.port
        except ValueError as error:
            raise SecretConfigurationError("proxy-secret contains an invalid port") from error
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or any(character.isspace() for character in proxy)
        ):
            raise SecretConfigurationError("proxy-secret must contain a valid HTTP(S) proxy URL")
        if parsed.username is not None or parsed.password is not None:
            raise SecretConfigurationError(
                "Microsoft Defender does not support authenticated proxies"
            )
        if (
            parsed.path not in {"", "/"}
            or parsed.params
            or parsed.query
            or parsed.fragment
            or port == 0
        ):
            raise SecretConfigurationError(
                "proxy-secret must be a static proxy URL without a path or query"
            )
    return CharmSecrets(onboarding=onboarding, proxy=proxy)


def _secret_content(
    charm: ops.CharmBase,
    config_key: str,
    secret_key: str,
    *,
    label: str,
    required: bool,
) -> str | None:
    secret_id = charm.config.get(config_key)
    if not secret_id:
        if required:
            raise SecretConfigurationError(
                f"{config_key} is required and must be granted to this charm"
            )
        return None
    if not isinstance(secret_id, str):
        raise SecretConfigurationError(f"{config_key} must be a Juju secret URI")
    try:
        secret = charm.model.get_secret(id=secret_id, label=label)
        content = secret.get_content(refresh=True)
    except ops.SecretNotFoundError as error:
        raise SecretConfigurationError(
            f"{config_key} was not found or is not granted to this charm"
        ) from error
    value = content.get(secret_key)
    if not value:
        raise SecretConfigurationError(f"{config_key} must contain a '{secret_key}' key")
    return value


def _validate_onboarding(content: str) -> None:
    try:
        onboarding = json.loads(content)
    except json.JSONDecodeError as error:
        raise SecretConfigurationError(
            "onboarding secret must contain a JSON onboarding package"
        ) from error
    if not isinstance(onboarding, dict) or not onboarding:
        raise SecretConfigurationError("onboarding secret must contain a non-empty JSON object")
