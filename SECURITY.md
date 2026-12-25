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

A new advisory against a dependency, or a CVE with a fix in the image's OS
packages, is found by a nightly check and released as a patch version
automatically (see "Security patches" in CONTRIBUTING.md).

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
That includes transport: the server and the CLI must use TLS 1.3 with the
post-quantum `X25519MLKEM768` key exchange and nothing else, and the CLI must
send nothing to a server address that isn't `https://`.

The web console (`bbk web`) is in scope too. It must serve nothing but its
static page without the per-launch token it prints; it must answer only
requests that name its loopback address (or the loopback name it was
explicitly bound to) and come from no foreign `Origin`; it must refuse the
commands its allow-list excludes, any working directory that holds
credentials, and any local path outside its working directory or into
`~/.bbk`; it must bind every address it is given or none, and refuse any
address off loopback (all interfaces only inside a container); and it must
never render data from the server as HTML. A way around any of these is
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
  unrecoverable, and the CA with it: the CA and server private keys rest on
  the volume sealed under the master key. Leaking it alongside a data-volume
  copy breaks at-rest secrecy, including the CA key, which can mint server
  certificates every client trusts. If that happens, replace the CA too (`bbk rotate-ca`).
- **Change every default password** in `.env` before first boot.
- **Log in as the admin soon after first boot.** Until that first login the
  data volume holds the first-run `admin-bundle.json` (a live admin token and
  private key), and so does any backup or copy of the volume taken in that
  window. The server deletes it, overwriting it first, at the admin's first
  authenticated request, and checks again at every start.
- **Keep credential bundles secret** — your copy of `admin-bundle.json` and
  any `client create -o …` output carry a live token and private key. They
  are gitignored; keep them out of images and backups too, and delete them
  once you've logged in.
- **Bind to loopback** (the default) unless you intentionally front the service
  with a TLS-terminating proxy and firewall.
- **Treat logs from servers older than 0.5.0 as sensitive**, and rotate the
  resident files uploaded to them. See below.

## Fixed in 0.5.0

A source review in November 2026 found these in **0.4.1 and every earlier
release**. 0.5.0 fixes them; there are no patches for older versions.
[Upgrading to 0.5.0](https://brian-summers.github.io/blackbook/deployment/#upgrading-to-050)
covers what the upgrade needs from you.

| ID | Severity | What was wrong |
|---|---|---|
| BB-01 | Critical | **K-of-N approval could be bypassed by any single reader.** An approval for an item the reader had stored themselves also released a same-named, protected item in another domain. |
| BB-02 | High | **Two-factor could be replaced without the old authenticator.** A client's certificate and token were enough to enroll a new one and pass every `--mfa-required` check. |
| BB-03 | High | **The web console accepted commands from anyone who could reach it,** including a web page open in the same browser (DNS rebinding). |
| BB-04 | High | **A secret's name could run script in the web console** of whoever listed it, and so run commands as them. |
| BB-05 | High | **A malicious login bundle could write files anywhere** the user could, through the profile name. |
| BB-07 | High | **Server logs held item, client and domain names,** and the server's half of resident files' keys. |
| BB-08 | High | **The audit log could be cut short or emptied** by someone with database access, and still verify. |
| BB-09 | High | **The key that opens a saved profile was left on disk** after any passphrase prompt. |
| BB-10 | High | **The data volume kept the first admin's credentials and the CA's private key** in plaintext. |
| BB-11 | High | **`bbk tunnel accept` would connect anywhere the other side asked,** for any client. |

BB-06 was in sharing the keys of external items, which is new in 0.5.0; it was
fixed before any release had it.

The review also found lower-severity issues. Some are fixed in 0.5.0 as well;
the rest will be listed here as they're fixed.

## Fixed after 0.5.1

Going back over the 0.5.0 fixes in December 2026 found that some left a gap.
These are fixed on `main` and in the first release after 0.5.1.

| ID | Severity | What was still wrong |
|---|---|---|
| BB-08 | High | **The server's database role could still delete audit entries.** The server noticed while it ran, but forgot what it had found when it restarted, and `bbk audit --verify` then passed again; entries from the minute before a crash could go without a trace. The role can now only append, findings are kept until someone deals with them, and the checkpoint follows each entry within seconds. **An existing database needs [one command](https://brian-summers.github.io/blackbook/deployment/#audit-log-integrity)** for the first part. |
| BB-09 | High | **An unlocked profile's key was still in a plain file** on Windows, on macOS, in the Docker wrapper's volume and on Linux without a private `$XDG_RUNTIME_DIR`. It stayed there past its expiry until `bbk` next ran, so a backup or a stolen disk could hold it. It's now kept in memory, or sealed ([details](https://brian-summers.github.io/blackbook/security/architecture/)). `bbk` deletes what older versions left when it next starts, but a backup of `~/.bbk` made with one may hold a key. If such a backup may have leaked, treat the profile in it as exposed: have an admin run `client rotate` for it, then log in with `--replace` and store its `--external` items again. |
| BB-10 | High | **The CA's private key couldn't be replaced.** 0.5.0 sealed it on the data volume, but backups of the volume made with 0.4.1 or older still hold it in plaintext, and whoever has it can pose as the server to every client. `bbk rotate-ca` now replaces it. **If such a backup may have leaked, [run it](https://brian-summers.github.io/blackbook/deployment/#replacing-the-ca).** |

These are lower-severity findings of the same review, in 0.5.1 and every
earlier release:

| ID | Severity | What was wrong |
|---|---|---|
| BB-12 | Medium | **Limits on uses could be exceeded by racing.** Requests sent at the same moment each passed a rule's `--max-uses` or `--rate`, or an advance approval's `--max-uses`, before any was counted. A limit below 1 was accepted, and limited nothing. |
| BB-14 | Medium | **Overwriting an item silently ignored the protections asked for.** `put --overwrite --mfa-required` (or `--quorum`, or any other) reported success and left the item as unprotected as it was. Check items you meant to protect that way: `bbk ls` shows what each one has. |
| BB-21 | Medium | **A reader without the key could use up a one-time external item.** Through `bbk mcp`, or an old `bbk`, such a read counted, and deleted a `--delete-on-read` item, though it got only an envelope it couldn't open. |
| BB-22 | Medium | **The right to sign was the right to issue any token.** A managed key's `sign` and `hmac` signed the input of a JSON Web Token like anything else, with claims and a lifetime of the caller's choosing, and verification accepted tokens that never expire. |
| BB-25 | Medium | **`rekey-dek` could lose the master key, and couldn't change the keyfile.** Interrupted between its two writes, it left a volume nothing opens. And it only ever re-wrapped under the current keyfile or passphrase. |
| BB-32 | Low | **Refused uploads left their data on disk,** which could fill it. |

## Logs from older servers

A Blackbook server older than 0.5.0 logged every request line in full,
query string included. Its logs (`docker compose logs blackbook`, journald, or
wherever your log driver ships them) therefore hold:

- the **names** of secrets, files, managed keys, clients and domains, which
  the database itself stores only encrypted;
- for every **resident file** (`--external-data` or `--external`) uploaded to
  it, the server's half of the file's split key, in plaintext. Whoever has
  that log line and the client's half can decrypt the file without passing any
  of the server's checks: ACLs, MFA, K-of-N, revocation.

After upgrading:

1. **Treat the old logs as sensitive.** Restrict who can read them, including
   copies in log aggregators, support bundles and backups, and delete them
   once you no longer need them.
2. **Rotate every resident file uploaded before the upgrade**, with the
   upgraded `bbk`, on the machine that holds it:
    `bbk file get NAME ./copy`, then
    `bbk file put ./copy --name NAME --external-data --overwrite`, then delete
    `./copy` securely. The download counts as a read, and a `--no-overwrite`
    file has to be removed (`bbk file rm`) and uploaded again instead.

    The upload makes a new split key and destroys the local ciphertext it
    replaces, so the half in the old logs opens nothing that's left. Copies of
    `~/.bbk/resident` in backups still hold the old ciphertext. A `bbk` older
    than 0.5.0 can't upload to the upgraded server: it gets an "update bbk"
    error instead of sending a key half in a URL again.

The upgraded server logs each request as its method, route pattern, status
and duration, nothing more. Its other log lines name items by opaque id, and
no log line carries a token, key material or a request body.
