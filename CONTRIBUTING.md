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

## Security

- Never commit onboarding packages, tenant IDs, proxy credentials, or action
  logs containing real tenant data.
- Keep command execution argv-based; do not add `shell=True`.
- Preserve safe status/error messages and redact secret values.
- Replace managed files atomically and remove only charm-owned paths.
- Update the pinned Microsoft signing-key fingerprint only after independently
  verifying a documented Microsoft key rotation.

## Live integration

Opt-in integration tests deploy a subordinate beside a principal and require
`MDE_ONBOARDING_FILE`. They exercise install, health, rotation, scans, upgrade,
and removal. Run them separately under Juju 3.6 and 4.x:

```sh
export MDE_ONBOARDING_FILE=/path/to/test-onboarding.json
export PRINCIPAL_CHARM=ubuntu
tox run -e integration
```

New Ubuntu bases need a corresponding charm build/CI job, Microsoft support
matrix verification, and a real package-install test. Defender preference keys
must be checked against Microsoft's current Linux configuration-profile schema
before they are added.

Release publication is restricted to protected version-tag workflows. Review
[RELEASING.md](RELEASING.md) before changing build targets, GitHub environments,
Charmhub credentials, or channel promotion policy.
