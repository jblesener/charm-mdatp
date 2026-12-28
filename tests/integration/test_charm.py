import hashlib
import json
import os
import pathlib
import time

import jubilant
import pytest

ONBOARDING_PATH = "/etc/opt/microsoft/mdatp/mdatp_onboard.json"
OWNED_PATHS = (
    ONBOARDING_PATH,
    "/etc/opt/microsoft/mdatp/managed/mdatp_managed.json",
    "/etc/apt/sources.list.d/juju-microsoft-mdatp.list",
    "/usr/share/keyrings/juju-mdatp-microsoft.gpg",
)
# Defender needs kernel features that aren't dependable in a LXD container, so use containers
# only for the tests that don't need a tenant, on hosts that can't run virtual machines.
MACHINE_CONSTRAINTS = {
    "virt-type": os.environ.get("MACHINE_VIRT_TYPE", "virtual-machine"),
    "cores": "2",
    "mem": "4G",
    "root-disk": "20G",
}

needs_tenant = pytest.mark.skipif(
    not os.environ.get("MDE_ONBOARDING_FILE"),
    reason="requires a tenant onboarding package in MDE_ONBOARDING_FILE",
)
without_tenant = pytest.mark.skipif(
    bool(os.environ.get("MDE_ONBOARDING_FILE")),
    reason="the tenant tests cover installation",
)


def _mdatp_unit(juju: jubilant.Juju) -> str:
    return next(iter(juju.status().get_units("mdatp")))


def _waiting_for_secret(status: jubilant.Status) -> bool:
    units = status.get_units("mdatp").values()
    return bool(units) and all(
        unit.is_waiting and "onboarding-secret is required" in unit.workload_status.message
        for unit in units
    )


def _installed_items(juju: jubilant.Juju) -> set[str]:
    """Return which of the package and the charm's files are on the machine."""
    task = juju.exec(
        "dpkg-query --show --showformat='${Package} ${db:Status-Status}\\n' mdatp 2>/dev/null"
        " | grep ' installed$';"
        f" ls -d {' '.join(OWNED_PATHS)} 2>/dev/null; true",
        unit="principal/0",
    )
    return set(task.stdout.splitlines())


@pytest.fixture(scope="module")
def deployed(charm: pathlib.Path, juju: jubilant.Juju) -> jubilant.Juju:
    """Deploy the charm beside a principal, without any onboarding secret."""
    base = os.environ.get("CHARM_BASE", "ubuntu@24.04")
    principal = os.environ.get("PRINCIPAL_CHARM", "ubuntu")
    juju.deploy(principal, app="principal", base=base, constraints=MACHINE_CONSTRAINTS)
    juju.deploy(charm, app="mdatp", base=base)
    juju.integrate("principal:juju-info", "mdatp:juju-info")
    return juju


@pytest.fixture(scope="module")
def onboarded(deployed: jubilant.Juju) -> tuple[jubilant.Juju, jubilant.SecretURI]:
    """Onboard the deployed charm to the test tenant."""
    onboarding = pathlib.Path(os.environ["MDE_ONBOARDING_FILE"]).read_text(encoding="utf-8")
    secret = deployed.add_secret("integration-mdatp-onboarding", {"onboarding": onboarding})
    deployed.grant_secret(secret, "mdatp")
    deployed.config("mdatp", {"onboarding-secret": secret})
    deployed.wait(jubilant.all_active, error=jubilant.any_error, timeout=1800)
    return deployed, secret


def test_waits_for_onboarding_secret(deployed: jubilant.Juju):
    deployed.wait(_waiting_for_secret, error=jubilant.any_error, timeout=1200)


@without_tenant
def test_installs_but_blocks_with_unusable_onboarding(deployed: jubilant.Juju):
    secret = deployed.add_secret("dummy-onboarding", {"onboarding": '{"dummy": "not a tenant"}'})
    deployed.grant_secret(secret, "mdatp")
    deployed.config("mdatp", {"onboarding-secret": secret})

    def blocked_as_unhealthy(status: jubilant.Status) -> bool:
        units = status.get_units("mdatp").values()
        return bool(units) and all(
            unit.is_blocked and "reconciliation failed" in unit.workload_status.message
            for unit in units
        )

    deployed.wait(blocked_as_unhealthy, error=jubilant.any_error, timeout=1800)
    service = deployed.exec("systemctl is-active mdatp", unit="principal/0")
    assert service.stdout.strip() == "active"


@needs_tenant
def test_deployment_is_healthy_and_scannable(
    onboarded: tuple[jubilant.Juju, jubilant.SecretURI],
):
    juju, _ = onboarded
    unit = _mdatp_unit(juju)
    health = juju.run(unit, "refresh-health", wait=900)
    assert health.results["healthy"].lower() == "true"
    assert health.results["app-version"]
    assert "real-time-protection-enabled" in health.results
    scan = juju.run(unit, "scan", {"type": "custom", "path": "/etc/apt"}, wait=900)
    assert scan.results["result"]


@needs_tenant
def test_secret_rotation_converges(onboarded: tuple[jubilant.Juju, jubilant.SecretURI]):
    juju, secret = onboarded
    original = pathlib.Path(os.environ["MDE_ONBOARDING_FILE"]).read_text(encoding="utf-8")
    # Juju ignores an update with identical content, so change only the formatting.
    rotated = json.dumps(json.loads(original), indent=2)
    if rotated == original:
        rotated = json.dumps(json.loads(original), indent=4)
    juju.update_secret(secret, {"onboarding": rotated})

    # Compare digests so that a failure never prints the onboarding package.
    expected = hashlib.sha256(rotated.encode()).hexdigest()
    deadline = time.monotonic() + 600
    while True:
        task = juju.exec("sha256sum", ONBOARDING_PATH, unit="principal/0")
        if task.stdout.split()[0] == expected:
            break
        assert time.monotonic() < deadline, "the rotated secret was not written to the machine"
        time.sleep(10)
    juju.wait(jubilant.all_active, error=jubilant.any_error, timeout=1200)


def test_removal_cleans_the_machine(deployed: jubilant.Juju):
    if not os.environ.get("MDE_ONBOARDING_FILE"):
        # The dummy onboarding leaves the unit blocked, and Juju 4 removes a blocked unit without
        # running its stop and remove hooks: https://github.com/juju/juju/issues/23787
        # Clear the secret first, as the README tells users to do.
        deployed.config("mdatp", reset="onboarding-secret")
        deployed.wait(_waiting_for_secret, error=jubilant.any_error, timeout=600)

    # Without this, the test would pass on a machine where nothing was installed.
    assert _installed_items(deployed) == {"mdatp installed", *OWNED_PATHS}

    # Keep the principal, so that the machine can be inspected afterwards.
    deployed.remove_relation("principal:juju-info", "mdatp:juju-info")
    # Check the principal's own list: get_units("mdatp") is empty as soon as the relation goes,
    # while the unit is still running its stop and remove hooks.
    deployed.wait(
        lambda status: not status.apps["principal"].units["principal/0"].subordinates,
        error=jubilant.any_error,
        timeout=1200,
    )
    assert _installed_items(deployed) == set()
