#!/usr/bin/env python3
"""Juju subordinate charm for Microsoft Defender for Endpoint."""

from __future__ import annotations

import logging

import ops

import juju_compat
import mdatp
import packages
from models import ConfigurationError, DesiredState
from secret_utils import SecretConfigurationError, resolve_secrets
from system import CommandError, TransientCommandError

logger = logging.getLogger(__name__)


class MdatpCharm(ops.CharmBase):
    """Install and reconcile Microsoft Defender on the principal machine."""

    def __init__(self, framework: ops.Framework):
        super().__init__(framework)
        framework.observe(self.on.install, self._on_install)
        framework.observe(self.on.start, self._on_full_reconcile)
        framework.observe(self.on.config_changed, self._on_full_reconcile)
        framework.observe(self.on.upgrade_charm, self._on_full_reconcile)
        framework.observe(self.on.secret_changed, self._on_full_reconcile)
        framework.observe(self.on.update_status, self._on_update_status)
        # Juju 4 can remove a unit before its stop hook runs, but it waits for this hook.
        framework.observe(self.on["juju-info"].relation_broken, self._on_stop)
        framework.observe(self.on.stop, self._on_stop)
        framework.observe(self.on.remove, self._on_remove)
        framework.observe(self.on.scan_action, self._on_scan_action)
        framework.observe(self.on.refresh_health_action, self._on_refresh_health_action)

    def _on_install(self, event: ops.InstallEvent) -> None:
        self._reconcile(event, full=True)

    def _on_full_reconcile(self, event: ops.HookEvent) -> None:
        self._reconcile(event, full=True)

    def _on_update_status(self, event: ops.UpdateStatusEvent) -> None:
        self._reconcile(event, full=False)

    def _reconcile(self, event: ops.HookEvent | ops.ActionEvent, *, full: bool) -> dict[str, str]:
        self.unit.status = ops.MaintenanceStatus("reconciling Defender")
        try:
            self._set_log_level()
            state = DesiredState.from_config(self.config)
            charm_secrets = resolve_secrets(self)
            if full:
                packages.reconcile_repository(state)
                version = packages.install_or_upgrade()
                self.unit.set_workload_version(version)
                mdatp.reconcile(
                    state,
                    onboarding=charm_secrets.onboarding,
                    proxy=charm_secrets.proxy,
                )
            health = mdatp.health()
            self.unit.status = ops.ActiveStatus("Microsoft Defender is healthy")
            return health
        except SecretConfigurationError as error:
            if (
                "is required" in str(error)
                or "not granted" in str(error)
                or "was not found" in str(error)
            ):
                self.unit.status = ops.WaitingStatus(str(error))
            else:
                self.unit.status = ops.BlockedStatus(str(error))
        except (ConfigurationError, packages.PlatformError) as error:
            self.unit.status = ops.BlockedStatus(str(error))
        except TransientCommandError as error:
            logger.warning("Transient Defender reconciliation failure: %s", error)
            self.unit.status = ops.MaintenanceStatus(
                "temporary Defender reconciliation failure; retrying"
            )
            if isinstance(event, ops.HookEvent):
                event.defer()
        except CommandError as error:
            logger.error("Defender reconciliation failed: %s", error)
            self.unit.status = ops.BlockedStatus(
                "Microsoft Defender reconciliation failed; see debug-log"
            )
        return {}

    def _on_scan_action(self, event: ops.ActionEvent) -> None:
        params = juju_compat.action_params(event)
        scan_type = params.get("type", "quick")
        path = params.get("path")
        ignore_exclusions = params.get("ignore-exclusions", False)
        if not isinstance(scan_type, str):
            juju_compat.set_action_failure(event, "type must be a string")
            return
        if path is not None and not isinstance(path, str):
            juju_compat.set_action_failure(event, "path must be a string")
            return
        if scan_type == "custom" and (not path or not path.startswith("/")):
            juju_compat.set_action_failure(event, "custom scans require an absolute path")
            return
        if scan_type != "custom" and path:
            juju_compat.set_action_failure(event, "path is only valid for custom scans")
            return
        try:
            mdatp.health()
            output = mdatp.scan(
                scan_type,
                path,
                ignore_exclusions=bool(ignore_exclusions),
            )
        except (ValueError, CommandError) as error:
            juju_compat.set_action_failure(event, str(error))
            return
        event.set_results({"result": output})

    def _on_refresh_health_action(self, event: ops.ActionEvent) -> None:
        self.unit.status = ops.MaintenanceStatus("refreshing Defender health")
        health = self._reconcile(event, full=True)
        if not health:
            juju_compat.set_action_failure(
                event, "Microsoft Defender reconciliation did not complete"
            )
            return
        event.set_results(dict(health))

    def _on_stop(self, _event: ops.StopEvent | ops.RelationBrokenEvent) -> None:
        self.unit.status = ops.MaintenanceStatus("removing Defender")
        self._remove()

    def _on_remove(self, _event: ops.RemoveEvent) -> None:
        self._remove()

    def _remove(self) -> None:
        try:
            mdatp.remove()
            packages.remove()
        except (CommandError, TransientCommandError) as error:
            logger.warning("Defender cleanup failed: %s", error)

    def _set_log_level(self) -> None:
        level = self.config.get("log-level", "info")
        if level not in {"debug", "info", "warning", "error"}:
            raise ConfigurationError("log-level must be debug, info, warning, or error")
        logging.getLogger().setLevel(str(level).upper())


if __name__ == "__main__":  # pragma: nocover
    ops.main(MdatpCharm)
