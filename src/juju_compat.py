"""Small Juju 3.6 and 4.x compatibility adapters."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import ops


def action_params(event: ops.ActionEvent) -> Mapping[str, Any]:
    """Return action parameters for supported Juju and ops versions."""
    return dict(event.params)


def set_action_failure(event: ops.ActionEvent, message: str) -> None:
    """Fail an action without relying on version-specific result rendering."""
    event.fail(message)
