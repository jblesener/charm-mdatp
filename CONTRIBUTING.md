# Contributing

## Development

Use an isolated environment managed by `uv`/`tox`:

```sh
uv lock
tox run -e lint,unit
charmcraft pack
```

Source behavior is kept behind mockable host boundaries in `packages.py`,
`mdatp.py`, and `system.py`. Tests must never access the host package database,
systemd, real secrets, or the Defender cloud.

Dependabot opens weekly pull requests for `uv.lock` and the pinned GitHub Actions.
It never changes the version ranges in `pyproject.toml`, so widen those by hand to allow
a new major version.

## Security

- Never commit onboarding packages, tenant IDs, proxy credentials, or action
  logs containing real tenant data.
- Keep command execution argv-based; do not add `shell=True`.
- Preserve safe status/error messages and redact secret values.
- Replace managed files atomically and remove only charm-owned paths.
- Update the pinned Microsoft signing-key fingerprint only after independently
  verifying a documented Microsoft key rotation.

## Integration tests

The integration tests deploy the packed charm beside a principal in a LXD
virtual machine. With a machine controller bootstrapped on LXD:

```sh
charmcraft pack --platform ubuntu-24.04-amd64
export MDE_ONBOARDING_FILE=/absolute/path/to/test-onboarding.json
tox run -e integration
```

Without `MDE_ONBOARDING_FILE`, only the tests that don't need a Defender tenant
run: deployment, integration, waiting for the secret, package installation with a
dummy onboarding file, and removal. With it, the tests also cover onboarding,
health, scans, and secret rotation. Use a test tenant, because each run onboards
a new device.

Set `CHARM_BASE` (default `ubuntu@24.04`) to match a charm packed for another
base, and `PRINCIPAL_CHARM` (default `ubuntu`) to use another principal. If your
host can't run virtual machines, set `MACHINE_VIRT_TYPE=container` to run the
tests that don't need a tenant.

The `Integration tests` workflow runs on pull requests and on every change to
`main`, under Juju 3.6 and 4. It reads the onboarding package from the
`MDE_ONBOARDING_CONTENT` repository secret:

```sh
gh secret set MDE_ONBOARDING_CONTENT < test-onboarding.json
```

The tenant tests run in a separate, non-blocking step. If the secret is missing, as
it is for pull requests from forks, the step is skipped and the workflow shows a
notice. If the tests fail, the workflow shows a warning but still passes.

New Ubuntu bases need a corresponding charm build/CI job, Microsoft support
matrix verification, and a real package-install test. Defender preference keys
must be checked against Microsoft's current Linux configuration-profile schema
before they are added.

Release publication is restricted to protected version-tag workflows. Review
[RELEASING.md](RELEASING.md) before changing build targets, GitHub environments,
Charmhub credentials, or channel promotion policy.
