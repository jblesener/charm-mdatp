# Releasing `mdatp`

This document is for maintainers publishing the charm to
[Charmhub](https://charmhub.io/). It covers the GitHub workflow, the current
Charmcraft credential model, and promotion controls. It intentionally does not
cover storing or publishing a Microsoft Defender onboarding package.

## Supported artifacts

Each release builds six machine charm artifacts:

| Ubuntu base | Architecture | Charmcraft platform |
| --- | --- | --- |
| 22.04 LTS | amd64 | `ubuntu-22.04-amd64` |
| 22.04 LTS | arm64 | `ubuntu-22.04-arm64` |
| 24.04 LTS | amd64 | `ubuntu-24.04-amd64` |
| 24.04 LTS | arm64 | `ubuntu-24.04-arm64` |
| 26.04 LTS | amd64 | `ubuntu-26.04-amd64` |
| 26.04 LTS | arm64 | `ubuntu-26.04-arm64` |

The workflows use GitHub's native `ubuntu-24.04` and `ubuntu-24.04-arm`
runners, then let Charmcraft/LXD select the requested build base. Native
architecture runners are intentional because dependencies such as PyYAML
contain compiled Python extensions; cross-building an arm64 charm on amd64 is
not a safe substitute for validating a native artifact.

Before adding or removing a base, verify that both:

1. Microsoft still supports Defender for Endpoint on that Ubuntu
   release/architecture and publishes `mdatp` in its corresponding apt
   repository; and
2. Charmcraft and Juju support the base.

## Publish policy

The normal CI workflow may build artifacts for pull requests and pushes, but
it never has Charmhub credentials. A push of a `v<major>.<minor>.<patch>` tag
runs `.github/workflows/publish.yml`. That workflow rebuilds all six artifacts
from the tagged commit, validates their manifests, uploads only to
`latest/edge`, and creates a GitHub Release with checksums.

Beta, candidate, and stable are promotion channels, not build targets. Promote
an already tested Charmhub revision rather than rebuilding the tag or uploading
directly to a stable channel.

## One-time Charmhub registration

Use an account that is permitted to own or collaborate on the charm name.
Register the name after reviewing `charmcraft.yaml`:

```sh
charmcraft login
charmcraft register mdatp
charmcraft names
```

If `mdatp` is already registered, do not re-register it. Ask the Charmhub
owner to grant the release identity the minimum necessary collaboration role.
Prefer a dedicated release account rather than a maintainer's personal account.

## Authenticate GitHub to Charmhub

Charmcraft's currently documented non-interactive authentication mechanism is
an exported login credential:

```sh
charmcraft login
charmcraft login --export=secret.txt --channel=latest/edge --permission=package-manage --permission=package-view --charm=mdatp --ttl 31536000
charmcraft whoami
```

Create a GitHub deployment environment named `publish` and add one
environment secret named `CHARMHUB_CREDENTIALS` containing the exact exported
value from secret.txt. Configure the environment with:

- required reviewers for production publication;
- the repository's protected release tags or default branch as the permitted
  deployment ref, as appropriate for the tag workflow;
- no unreviewed fork access; and
- access limited to maintainers responsible for Charmhub releases.

Create a separate `publish-stable` environment for the stable promotion path.
It should have at least the same reviewers and normally a stricter approval
policy. Add the same credential only if stable promotion is performed by this
workflow; otherwise keep the credential limited to `publish`.

`CHARMHUB_CREDENTIALS` is a bearer credential. Do not put it in:

- a repository variable or organization variable;
- workflow inputs, command-line arguments, debug output, or artifacts;
- a local `.env` file, shell history, commit, issue, or pull request;
- Charmhub's public charm documentation.

GitHub does not need a user-created `GITHUB_TOKEN`; Actions provides the
workflow's context-bound token. Its `contents: write` permission is scoped to
the trusted publish job that creates the GitHub Release.

### OIDC/workload identity

GitHub OIDC is preferred for cloud services that support it, but this project
must not claim an OIDC flow until Charmhub and Charmcraft document an end-to-end
GitHub token exchange. The currently supported `charming-actions/upload-charm`
contract accepts credentials exported by `charmcraft login --export`; it does
not accept a GitHub OIDC token directly.

Before switching:

1. confirm official Charmhub workload-identity/GitHub OIDC support and the
   accepted Charmcraft version;
2. update only the publish job to request `id-token: write`;
3. constrain the trust policy to this repository, release tag ref, and
   `publish` environment;
4. prove that the job receives a short-lived Charmhub credential;
5. remove `CHARMHUB_CREDENTIALS`; and
6. document and audit the trust policy.

Do not remove the export flow merely because another cloud service supports
GitHub OIDC.

## Pre-release checklist

- Confirm the intended revision is merged and protected checks are green.
- Verify Microsoft's current Linux prerequisites and package matrix still
  cover every base/architecture in `charmcraft.yaml`.
- Run the normal CI checks, including all six artifact builds.
- Inspect the artifacts and generated `manifest.yaml` entries. Do not force a
  pack that fails a Charmcraft analyzer.
- Review dependency, Defender profile, proxy, onboarding, and cleanup changes
  as security-sensitive.
- Confirm no onboarding package, tenant ID, proxy credential, or exported
  Charmcraft credential is present in the worktree, artifacts, workflow
  output, or git history.
- Decide the release version and update any changelog/release notes.
- Use a clean local checkout for the final tag.

## Publish to `latest/edge`

Create a version tag from the validated commit:

```sh
git switch main
git pull --ff-only
git status --short
git tag -s v1.2.3
git push origin v1.2.3
```

The publish workflow then:

1. rebuilds all six platforms from the tag;
2. runs `charmcraft analyse` and rejects real errors or unexpected warnings;
3. verifies each manifest's base and architecture;
4. requires the protected `publish` environment;
5. uploads the complete set to `latest/edge`; and
6. publishes a GitHub Release with all charm files and `SHA256SUMS`.

Publication is idempotent: the workflow attempts every platform independently,
so an existing artifact cannot prevent a changed platform from uploading.
Transient connection failures are retried, and an upload accepted by Charmhub
before a connection dropped is recovered by releasing its reported existing
revision. The workflow then verifies that every artifact is released to
`latest/edge` by hash before continuing. Re-running also refreshes the assets on
an existing GitHub Release instead of failing because the tag was published
previously.

Approve the environment deployment only after confirming the tag, actor, and
source commit. After publication, verify:

```sh
charmcraft status mdatp
charmcraft revisions mdatp
sha256sum -c SHA256SUMS
```

Record the Git tag, source commit, six uploaded Charmhub revisions, release
actor, and resulting edge channel revisions in the release notes or change
record.

Charmcraft 4.5 analyzes the packed environment with the runner's interpreter.
Its `pip-check` analyzer therefore warns when a 22.04/Python 3.10 or
26.04/non-3.12 charm is checked on the 24.04/Python 3.12 runner. The workflow
allows only that named cross-base warning and still fails on every other lint
warning or error. The framework detector may similarly report `unknown`
because the uv plugin installs `ops` under `site-packages`; entrypoint, Python
language, config, action, and metadata checks remain mandatory.

## Promote a tested revision

Deploy and test the edge revision on representative machines before promotion.
At minimum, exercise install, onboarding secret rotation, health, scan actions,
configuration changes, upgrade, and removal on one amd64 and one arm64 model.

Run `.github/workflows/promote.yml` with the exact Charmhub revision and select
`beta` or `candidate`. Stable uses the more restrictive `publish-stable`
environment. The workflow maps the target to `latest/<channel>` and records the
decision in the GitHub job summary.

The equivalent reviewed local command is:

```sh
charmcraft promote mdatp --from-channel latest/edge --to-channel latest/beta
```

Use `charmcraft status mdatp` after each promotion. Promotion is a mapping
change: it does not rebuild the charm.

## Roll back

Roll back by promoting the prior known-good Charmhub revision into the affected
channel. Do not recreate an old build with a new revision unless the source
artifact is no longer available or the issue requires new code.

For example, if revision `42` was known good:

```sh
charmcraft release mdatp --revision 42 --channel latest/candidate
charmcraft release mdatp --revision 42 --channel latest/stable
```

Document the incident, bad revision, known-good revision, channels changed, and
the actors who approved the rollback.

## Credential rotation and incident response

Rotate `CHARMHUB_CREDENTIALS` when a release maintainer loses access, when
the credential is suspected to have appeared in logs, or on the organization's
normal credential cadence.

1. Revoke or disable the old release identity/session in Charmhub or
   Charmcraft.
2. Generate a new export with the dedicated release account.
3. Replace the protected environment secret.
4. Run a no-publish permission/authentication check if available.
5. Record the rotation without retaining either credential.
6. Review GitHub audit logs, workflow logs, Charmhub revisions, and GitHub
   Releases for unexpected activity.

If the credential was exposed, treat it as compromised: stop publication,
revoke first, then investigate. Never preserve the leaked credential for
debugging.
