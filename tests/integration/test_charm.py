import os
import pathlib

import jubilant
import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("MDE_ONBOARDING_FILE"),
    reason="live integration requires MDE_ONBOARDING_FILE",
)


@pytest.fixture(scope="module")
def deployed(charm: pathlib.Path, juju: jubilant.Juju) -> jubilant.Juju:
    principal = os.environ.get("PRINCIPAL_CHARM", "ubuntu")
    onboarding_file = os.environ["MDE_ONBOARDING_FILE"]
    assert pathlib.Path(onboarding_file).is_file()

    juju.deploy(principal, app="principal")
    juju.deploy(charm, app="mdatp")
    secret_uri = juju.add_secret(
        "integration-mdatp-onboarding",
        {"onboarding": pathlib.Path(onboarding_file).read_text()},
    )
    juju.grant_secret(secret_uri, "mdatp")
    juju.config("mdatp", {"onboarding-secret": secret_uri})
    juju.integrate("principal:juju-info", "mdatp:juju-info")
    juju.wait(jubilant.all_active, timeout=1200)
    return juju


def test_deployment_is_healthy_and_scannable(deployed: jubilant.Juju):
    status = deployed.status()
    assert status.apps["mdatp"].is_active
    result = deployed.run("mdatp/0", "refresh-health")
    assert result.results["healthy"].lower() == "true"
    scan = deployed.run("mdatp/0", "scan", params={"type": "quick"})
    assert scan.results["result"]


def test_secret_rotation_converges(deployed: jubilant.Juju):
    onboarding_file = pathlib.Path(os.environ["MDE_ONBOARDING_FILE"])
    secret = next(
        secret for secret in deployed.secrets() if secret.label == "integration-mdatp-onboarding"
    )
    deployed.update_secret(secret.uri, {"onboarding": onboarding_file.read_text()})
    deployed.wait(jubilant.all_active, timeout=1200)


def test_removal_cleans_the_subordinate(
    deployed: jubilant.Juju,
):
    deployed.remove_application("principal")
    deployed.wait(lambda status: "principal" not in status.apps)
