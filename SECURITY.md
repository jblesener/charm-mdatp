# Security policy

## Supported versions

Security fixes are made on `main` and released as a new charm revision. Only the
newest revision in each Charmhub channel is supported, and older revisions don't
get separate fixes. To update a deployed charm:

```sh
juju refresh mdatp
```

The charm supports the Ubuntu bases listed in [charmcraft.yaml](charmcraft.yaml)
on Juju 3.6 and 4.

## Report a vulnerability

Don't open a public issue for a security problem. Instead,
[report it privately on GitHub](https://github.com/jblesener/charm-mdatp/security/advisories/new).

Include:

- The charm revision, Juju version, and Ubuntu base
- What an attacker could do, and what access they would need
- Steps to reproduce the problem

Don't include onboarding packages, tenant IDs, proxy credentials, or unredacted
logs. If you may have exposed an onboarding package, tell your Microsoft Defender
administrator.

We'll reply in the private report, and publish a GitHub security advisory once a
fix is available.

## Problems in Microsoft Defender

This policy covers the charm, not Microsoft Defender for Endpoint itself. Report
vulnerabilities in Defender or its packages to the
[Microsoft Security Response Center](https://msrc.microsoft.com/report/vulnerability).
