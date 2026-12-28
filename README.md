# Community charm for Microsoft Defender

This charm installs and manages Microsoft Defender for Endpoint (`mdatp`) on
Ubuntu Juju machines. Deploy it as a subordinate of the applications whose
machines require endpoint protection.

This is a community project. It is not affiliated with or endorsed by Microsoft.

## Prerequisites

- Juju 3.6 or 4.x.
- Ubuntu 22.04, 24.04, or 26.04 on amd64 or arm64.
- An appropriate Microsoft Defender for Endpoint server license and tenant.
- A Linux onboarding package downloaded from Microsoft Defender's onboarding
  page.
- Outbound connectivity to Microsoft's package and Defender cloud endpoints.
  TLS-intercepting and authenticated proxies are unsupported by Microsoft.

## Deploy

Deploy the charm from Charmhub. There is no stable release yet, so use the
`latest/edge` channel:

```sh
juju deploy mdatp --channel latest/edge
```

Match the base of the principal, for example with `--base ubuntu@22.04`.

Create a Juju secret from the JSON onboarding file:

```sh
juju add-secret mdatp-onboarding onboarding#file=mdatp_onboard.json
```

The command prints the secret URI, `secret:<secret-id>`. Grant the secret to the
application, then set `onboarding-secret` to the URI:

```sh
juju grant-secret mdatp-onboarding mdatp
juju config mdatp onboarding-secret=secret:<secret-id>
```

Integrate `mdatp` with a deployed principal application. As a subordinate, `mdatp`
has no units until you do this:

```sh
juju integrate <principal-application>:juju-info mdatp:juju-info
```

The onboarding file is never stored in charm configuration and is not written
to logs. Rotate the secret with:

```sh
juju update-secret mdatp-onboarding onboarding#file=new_onboard.json
```

The unit remains `waiting` until the onboarding secret exists and is granted.
It becomes `active` only after the package, service, onboarding, managed
configuration, and a JSON health check succeed.

## Configuration

| Option | Purpose |
| --- | --- |
| `onboarding-secret` | Required. Secret with an `onboarding` key containing the JSON onboarding file. Until it is set and granted, the unit stays `waiting` and the charm doesn't install or configure Defender |
| `proxy-secret` | Optional secret with a `proxy` key containing an unauthenticated static HTTP(S) proxy URL. Defender uses it for cloud traffic; the charm doesn't use it for package downloads |
| `repository-channel` | Microsoft channel: `prod`, `insiders-slow`, or `insiders-fast`. Changing it requires a reinstall of `mdatp`, which the charm doesn't do |
| `repository-mirror` | Optional Microsoft-compatible package mirror root (HTTP(S) URL). The signing key still comes from `packages.microsoft.com` |
| `real-time-protection` | Enable or disable Defender real-time protection |
| `pua-protection` | Potentially unwanted application policy: `off`, `audit`, or `block` |
| `cloud-protection` | Enable or disable cloud-delivered protection |
| `automatic-sample-submission` | Enable or disable automatic sample submission, with `safe` consent when enabled |
| `automatic-definition-update` | Enable automatic definition updates |
| `scheduled-scan` | Scan schedule: `disabled`, `daily` (always a quick scan), or `weekly` |
| `scheduled-scan-type` | Scan type for `weekly` scans only: `quick` or `full` |
| `scheduled-scan-time` | Start time of `daily` and `weekly` scans, in 24-hour `HH:MM` format |
| `scheduled-scan-day` | Day for `weekly` scans only: `1` (Sunday) through `7` (Saturday) |
| `device-tag` | Microsoft Defender `GROUP` tag for portal device-group rules |
| `log-level` | Charm log level: `debug`, `info`, `warning`, or `error` |

The charm writes managed Defender JSON to
`/etc/opt/microsoft/mdatp/managed/mdatp_managed.json`. Enterprise policies
managed by the Defender portal take precedence over local managed preferences.
The `device-tag` option assigns a tag consumed by portal rules; it does not
create or modify Defender portal device groups.

## Operations

Run a quick, full, or custom scan:

```sh
juju run mdatp/0 scan type=quick
juju run mdatp/0 scan type=full
juju run mdatp/0 scan type=custom path=/var/log
```

Refresh package/configuration and Defender health:

```sh
juju run mdatp/0 refresh-health
```

If Defender is healthy, the action returns `healthy`, `licensed`, `app-version`,
`real-time-protection-enabled`, `real-time-protection-available`,
`automatic-definition-update-enabled`, `cloud-enabled` and `edr-device-tags`, plus
`product-expiration` when Defender reports one.

Normal config reconciliation installs the newest `mdatp` package available from
the selected channel. Transient apt lock or network failures are retried. A
repository failure never removes a working Defender installation.

When the charm is removed, it removes `mdatp`, the charm-owned repository/keyring
entries, managed preferences, and onboarding data. It does not remove unrelated
Microsoft repositories or packages.

On Juju 4, removing the charm while a unit is `blocked` can skip this
cleanup and leave Defender installed, because of
[a Juju bug](https://github.com/juju/juju/issues/23787). If `juju status` shows a
`blocked` unit, clear the onboarding secret and wait for the unit to change to
`waiting` before you remove the charm:

```sh
juju config mdatp --reset onboarding-secret
juju status mdatp --watch 5s
juju remove-relation <principal-application>:juju-info mdatp:juju-info
```

## Juju compatibility

The charm uses an Operator Framework range shared by Juju 3.6 and 4.x and
declares only cross-version metadata. Action definitions explicitly reject
unknown properties because Juju 3 and 4 otherwise use different defaults.
Compatibility integration tests run the same lifecycle on both controller
branches.

## Development

```sh
uv lock
tox run -e lint,unit
charmcraft pack
```

To deploy a locally packed charm, use its path:

```sh
juju deploy ./mdatp_ubuntu-24.04-amd64.charm --base ubuntu@24.04
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor workflow.
See [SECURITY.md](SECURITY.md) to report a vulnerability.
See [RELEASING.md](RELEASING.md) for multi-base GitHub builds, Charmhub
authentication, edge publication, channel promotion, rollback, and credential
rotation.

## Trademarks

Microsoft and Microsoft Defender are trademarks of the Microsoft group of companies.
