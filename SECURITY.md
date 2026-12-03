# Security Policy

Blackbook is a secrets engine. Its threat model and cryptographic design are
documented in [Architecture & cryptography](https://brian-summers.github.io/blackbook/security/architecture/).
Please read this before reporting.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.**

Use GitHub's **[Private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)**
(Security → *Report a vulnerability* on this repository). If that is
unavailable, contact the maintainers privately and we will open a draft
advisory.

Please include:

- affected version / commit,
- a description of the issue and its impact,
- reproduction steps or a proof of concept,
- any suggested remediation.

We aim to acknowledge a report within **72 hours** and to agree on a disclosure
timeline with you. We support coordinated disclosure and will credit reporters
who wish to be named.

## Supported versions

This project is pre-1.0. Security fixes land on `main` and the latest tagged
release. Pin to a tag and watch releases for advisories.

| Version | Supported |
|---------|-----------|
| `main` / latest tag | ✅ |
| older tags | ❌ |

## Verifying a release image

Release images are built only by `.github/workflows/release.yml`, from a tag on
`main`, after the full test suite, a vulnerability scan and an end-to-end test
have passed. Each one carries a build-provenance attestation signed through
Sigstore, which ties the image digest to this repository, the workflow and the
commit. Check it before you deploy:

```bash
gh attestation verify oci://ghcr.io/brian-summers/blackbook:<version> --repo brian-summers/blackbook
```

In production, deploy by digest (`ghcr.io/brian-summers/blackbook@sha256:…`,
as printed in the release notes) rather than by a tag, so the image can't
change underneath you.

The `blackbook` crate on crates.io is published by the same workflow, after
the same checks, through crates.io's trusted publishing: crates.io accepts it
only from that workflow on this repository. Install it with `--locked` to
build with the dependency versions those checks ran on.

## Scope

In scope: the Blackbook server and CLI, the cryptographic envelopes, the
authentication/authorization path (mTLS + token, ACLs, K-of-N, MFA), the
tunnel handshake, and the Docker/Postgres hardening shipped in this repo.

The web console (`bbk web`) is in scope too. It must serve nothing but its
static page without the per-launch token it prints; it must answer only
requests that name its loopback address (or the address it was explicitly
bound to) and come from no foreign `Origin`; it must refuse the commands its
allow-list excludes, any working directory that holds credentials, and any
local path outside its working directory or into `~/.bbk`; it must bind every
address it is given or none; and it must never render data from the server
as HTML. A way around any of these is
a vulnerability. README "The web console" lists exactly what it enforces.

Out of scope: issues that require a pre-compromised host or root on the machine
running the CLI (the CLI, and the web console for whoever holds its token,
run at the launching user's trust level by design); the operator losing or mishandling the master-key provider
(keyfile / passphrase); and self-inflicted misconfiguration such as binding the
web console or API to a public interface without a proxy.

## Operator responsibilities

Blackbook's guarantees depend on the operator:

- **Back up the master-key provider** (`secrets/master_keyfile` or the master
  passphrase) **separately from the data volume.** Losing it makes all data
  unrecoverable; leaking it alongside a data-volume copy breaks at-rest secrecy.
- **Change every default password** in `.env` before first boot.
- **Keep credential bundles secret** — `admin-bundle.json` and any
  `client create -o …` output carry a live token and private key. They are
  gitignored; keep them out of images and backups too.
- **Bind to loopback** (the default) unless you intentionally front the service
  with a TLS-terminating proxy and firewall.
