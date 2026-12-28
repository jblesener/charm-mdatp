import pytest
from ops import testing

from charm import MdatpCharm

ONBOARDING = '{"tenantId":"00000000-0000-0000-0000-000000000000"}'


@pytest.fixture
def mocked_host(monkeypatch: pytest.MonkeyPatch):
    calls = []
    monkeypatch.setattr(
        "charm.packages.reconcile_repository",
        lambda state: calls.append(("repository", state.channel)),
    )
    monkeypatch.setattr(
        "charm.packages.install_or_upgrade",
        lambda: calls.append(("package", None)) or "101.1.1",
    )
    monkeypatch.setattr(
        "charm.mdatp.reconcile",
        lambda state, onboarding, proxy: calls.append(("defender", onboarding, proxy)),
    )
    monkeypatch.setattr("charm.mdatp.health", lambda: {"healthy": "true", "licensed": "true"})
    return calls


def test_install_waits_for_required_secret(mocked_host):
    state = testing.Context(MdatpCharm).run(
        testing.Context(MdatpCharm).on.install(), testing.State()
    )
    assert isinstance(state.unit_status, testing.WaitingStatus)
    assert mocked_host == []


def test_start_reconciles_granted_onboarding_secret(mocked_host):
    ctx = testing.Context(MdatpCharm)
    secret = testing.Secret(tracked_content={"onboarding": ONBOARDING}, owner=None)
    state = ctx.run(
        ctx.on.start(),
        testing.State(
            secrets={secret},
            config={"onboarding-secret": secret.id},
        ),
    )

    assert state.unit_status == testing.ActiveStatus("Microsoft Defender is healthy")
    assert state.workload_version == "101.1.1"
    assert mocked_host[-1] == ("defender", ONBOARDING, None)


def test_invalid_onboarding_is_blocked_without_host_changes(mocked_host):
    ctx = testing.Context(MdatpCharm)
    secret = testing.Secret(tracked_content={"onboarding": "not-json"}, owner=None)
    state = ctx.run(
        ctx.on.config_changed(),
        testing.State(
            secrets={secret},
            config={"onboarding-secret": secret.id},
        ),
    )
    assert isinstance(state.unit_status, testing.BlockedStatus)
    assert "JSON" in state.unit_status.message
    assert mocked_host == []


def test_invalid_log_level_is_blocked_without_host_changes(mocked_host):
    ctx = testing.Context(MdatpCharm)
    state = ctx.run(ctx.on.config_changed(), testing.State(config={"log-level": "verbose"}))
    assert isinstance(state.unit_status, testing.BlockedStatus)
    assert "log-level" in state.unit_status.message
    assert mocked_host == []


def test_authenticated_proxy_secret_is_blocked(mocked_host):
    ctx = testing.Context(MdatpCharm)
    onboarding = testing.Secret(tracked_content={"onboarding": ONBOARDING}, owner=None)
    proxy = testing.Secret(
        tracked_content={"proxy": "http://user:password@proxy.example:3128"},
        owner=None,
    )
    state = ctx.run(
        ctx.on.config_changed(),
        testing.State(
            secrets={onboarding, proxy},
            config={
                "onboarding-secret": onboarding.id,
                "proxy-secret": proxy.id,
            },
        ),
    )
    assert isinstance(state.unit_status, testing.BlockedStatus)
    assert "authenticated proxies" in state.unit_status.message
    assert mocked_host == []


def test_secret_rotation_reconciles_new_revision(
    mocked_host,
):
    ctx = testing.Context(MdatpCharm)
    secret = testing.Secret(
        tracked_content={"onboarding": ONBOARDING},
        latest_content={"onboarding": '{"tenantId":"rotated"}'},
        owner=None,
    )
    state = ctx.run(
        ctx.on.secret_changed(secret),
        testing.State(
            secrets={secret},
            config={"onboarding-secret": secret.id},
        ),
    )
    assert isinstance(state.unit_status, testing.ActiveStatus)
    assert mocked_host[-1][1] == '{"tenantId":"rotated"}'


def test_update_status_only_checks_health(mocked_host):
    ctx = testing.Context(MdatpCharm)
    secret = testing.Secret(tracked_content={"onboarding": ONBOARDING}, owner=None)
    state = ctx.run(
        ctx.on.update_status(),
        testing.State(
            secrets={secret},
            config={"onboarding-secret": secret.id},
        ),
    )
    assert isinstance(state.unit_status, testing.ActiveStatus)
    assert mocked_host == []


def test_scan_action_validates_custom_path(monkeypatch: pytest.MonkeyPatch):
    ctx = testing.Context(MdatpCharm)
    monkeypatch.setattr("charm.mdatp.health", lambda: {"healthy": "true"})
    monkeypatch.setattr(
        "charm.mdatp.scan",
        lambda *_args, **_kwargs: pytest.fail("scan should not run"),
    )
    try:
        ctx.run(ctx.on.action("scan", params={"type": "custom"}), testing.State())
    except testing.ActionFailed:
        pass
    assert "absolute path" in getattr(ctx, "_action_failure_message")


def test_scan_action_returns_result(monkeypatch: pytest.MonkeyPatch):
    ctx = testing.Context(MdatpCharm)
    monkeypatch.setattr("charm.mdatp.health", lambda: {"healthy": "true"})
    monkeypatch.setattr(
        "charm.mdatp.scan",
        lambda scan_type, path, ignore_exclusions: "scan completed",
    )
    ctx.run(ctx.on.action("scan", params={"type": "quick"}), testing.State())
    assert ctx.action_results == {"result": "scan completed"}


def test_scan_action_defaults_to_quick(monkeypatch: pytest.MonkeyPatch):
    ctx = testing.Context(MdatpCharm)
    calls = []
    monkeypatch.setattr("charm.mdatp.health", lambda: {"healthy": "true"})
    monkeypatch.setattr(
        "charm.mdatp.scan",
        lambda scan_type, path, ignore_exclusions: (
            calls.append((scan_type, path, ignore_exclusions)) or "scan completed"
        ),
    )

    ctx.run(ctx.on.action("scan"), testing.State())

    assert calls == [("quick", None, False)]
    assert ctx.action_results == {"result": "scan completed"}


def test_relation_broken_removes_defender(monkeypatch: pytest.MonkeyPatch):
    calls = []
    monkeypatch.setattr("charm.mdatp.remove", lambda: calls.append("files"))
    monkeypatch.setattr("charm.packages.remove", lambda: calls.append("package"))
    ctx = testing.Context(MdatpCharm)
    relation = testing.SubordinateRelation("juju-info")
    ctx.run(ctx.on.relation_broken(relation), testing.State(relations={relation}))
    assert calls == ["files", "package"]


def test_stop_removes_only_through_lifecycle_helpers(
    monkeypatch: pytest.MonkeyPatch,
):
    calls = []
    monkeypatch.setattr("charm.mdatp.remove", lambda: calls.append("files"))
    monkeypatch.setattr("charm.packages.remove", lambda: calls.append("package"))
    state = testing.Context(MdatpCharm).run(testing.Context(MdatpCharm).on.stop(), testing.State())
    assert calls == ["files", "package"]
    assert isinstance(state.unit_status, testing.MaintenanceStatus)
