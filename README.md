# Blackbook Secrets Engine

<img width="1024" height="1024" alt="Blackbook secrets engine logo" src="https://github.com/user-attachments/assets/fb60334e-c31f-42ff-a29b-bf4f5b70cba8" />

[![CI](https://github.com/brian-summers/blackbook/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/brian-summers/blackbook/actions/workflows/ci.yml)
[![Security](https://github.com/brian-summers/blackbook/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/brian-summers/blackbook/actions/workflows/security.yml)
[![CodeQL](https://github.com/brian-summers/blackbook/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/brian-summers/blackbook/actions/workflows/github-code-scanning/codeql)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/brian-summers/blackbook/badge)](https://scorecard.dev/viewer/?uri=github.com/brian-summers/blackbook)

The utmost in paranoid security. **Blackbook** is a self-hosted, open-source secrets manager written in Rust: an end-to-end-encrypted alternative to HashiCorp Vault with highest-security defaults, layers of encryption, rich ACLs, and a tamper-evident audit log, all served over mTLS. Stores secrets as strings or file objects. Open source for security's sake, with in-depth documentation on the internal workings. Deploys as a Docker container and can be driven from a pure CLI, a local web console, or AI agents over MCP.

---

## What is Blackbook?

Blackbook is a **secrets manager**: a private, encrypted place to keep the sensitive strings and files your systems depend on — API keys, database passwords, tokens, certificates, small credential files — so they aren't scattered across `.env` files, chat messages, and sticky notes.

You run it as a **Docker container** on a machine you control, and you talk to it from a small command-line tool called `bbk` (or a local web page that runs the same commands for you).

```bash
bbk put api-key "sk_live_abc123"     # save a secret
bbk get api-key                       # read it back
bbk file put ./id_rsa --name ssh-key  # save a file
```

That's the whole idea. Everything below is about *how hard Blackbook works to keep those secrets safe* — mostly without you having to think about it.

---

## You don't have to be a security expert

<!-- --8<-- [start:why] -->

Most tools make you *opt in* to safety: turn on encryption, enable two-factor, configure TLS, set permissions. It's easy to forget a step, and one forgotten step is often the whole breach.

**Blackbook flips that around. The strongest option is simply the default.** There's usually no "secure mode" to switch on, because there's no insecure mode to begin with. Out of the box, with zero configuration:

| You get this, automatically | In plain terms |
|---|---|
| **Encrypted in transit (TLS 1.3, post-quantum)** | Nobody on the network can read what you send or receive, now or later: the server and the CLI accept only post-quantum key exchange, so traffic recorded today can't be decrypted by a future quantum computer. There is no unencrypted way to connect, and no classical fallback. |
| **Two credentials required for every request** | Every command must prove itself with *both* a certificate *and* a token. A stolen token alone — or a copied certificate alone — is useless. |
| **Encrypted at rest** | Secrets and files are encrypted before they're written to disk. A stolen copy of the database is just noise. |
| **Even the *names* are hidden** | The database doesn't just hide your secret *values* — it also encrypts the *names* of your secrets, files, users, and groups. An attacker with full database access can't even tell what you're storing. |
| **Read-only by default** | Saving a secret a second time is refused, so you can't silently clobber something important. Overwriting is a deliberate, separate action. |
| **Every action is logged, tamper-evidently** | Each entry is cryptographically chained to the one before it, so nobody can quietly delete or edit history. |
| **Your saved login is itself encrypted** | The credentials stored on *your* machine are sealed under a passphrase. A copy of that folder is inert without it, even one taken while a profile is unlocked. |
| **Abuse-resistant** | A single client flooding the server gets throttled, so one bad actor can't take the service down for everyone. |

You *can* turn the dial up even further when a particular secret deserves it — require a fresh two-factor code on every read, demand approval from your teammates, make it self-destruct after one read, or encrypt it so that **even the server operator can't read it**. Those are covered later. But you never have to reach for them just to be safe. Safe is the floor.

<!-- --8<-- [end:why] -->

---

## How it fits together

<!-- --8<-- [start:how-it-works] -->

At a high level there are only a few moving parts: **you** (using the CLI or the web console), the **Blackbook server** running in Docker, and its **PostgreSQL database** — everything encrypted and authenticated between them.

```mermaid
flowchart LR
    subgraph laptop["Your machine"]
        cli["bbk CLI"]
        browser["Web console<br/>(your browser)"]
    end

    subgraph host["Docker host — starts with one command"]
        direction TB
        server["Blackbook server<br/>HTTPS · mutual TLS"]
        db[("PostgreSQL<br/>encrypted at rest")]
        vault["Data volume<br/>master key · CA · certs"]
    end

    browser -->|runs commands locally| cli
    cli -->|"TLS 1.3 + client certificate + token"| server
    server --> db
    server --> vault
```

- **The CLI** is how you (or your scripts) actually use Blackbook.
- **The web console** is an optional local page that simply *runs the CLI for you* — same commands, nicer buttons.
- **The server** enforces every rule and does all the encryption. It's the only thing that ever holds the master key (in memory).
- **PostgreSQL** stores the encrypted data. The **data volume** holds the keys and certificates. Both live on the Docker host you control.

Storing and reading a secret always passes through the same gates, so you get the same protection every time:

```mermaid
sequenceDiagram
    actor You
    participant CLI as bbk CLI
    participant Server as Blackbook server
    You->>CLI: bbk put api-key "sk_live_..."
    CLI->>Server: store  (mutual TLS + token)
    Note over Server: 1 · Confirm who you are<br/>2 · Confirm you're allowed<br/>3 · Encrypt, then save
    Server-->>You: stored ✓
    You->>CLI: bbk get api-key
    CLI->>Server: read  (mutual TLS + token)
    Note over Server: Same identity + permission checks,<br/>then decrypt and return
    Server-->>You: sk_live_...
```

<!-- --8<-- [end:how-it-works] -->

---

## Quick start

<!-- --8<-- [start:quick-start] -->

All you need is **Docker** with Compose. The server runs in a container, and the `bbk` CLI runs from the same image, so there's nothing to compile.

**1. Get the code and create its secrets** (one time; on Windows, run this step in Git Bash or WSL):

```bash
git clone https://github.com/brian-summers/blackbook
cd blackbook

# The master keyfile: this one 32-byte file ultimately protects everything.
# It's mounted as a Docker secret and kept OFF the data volume, so a copy of
# the volume alone can't decrypt anything. Back it up somewhere safe and
# separate. If you lose it, the data is gone.
mkdir secrets
openssl rand -out secrets/master_keyfile 32

# TLS certificates for the server-to-database link.
./scripts/generate-postgres-certs.sh

# Database passwords: copy the template, then change every value in .env.
cp .env.example .env
```

**2. Start the server:**

```bash
docker compose up -d
```

**3. Install the `bbk` command.** It's a small script that runs the CLI from the image you just built. It finds the local server on its own and keeps your saved logins in a Docker volume.

```bash
# Linux, macOS, WSL, Git Bash (make sure ~/.local/bin is on your PATH)
mkdir -p ~/.local/bin && install -m 755 scripts/bbk ~/.local/bin/
```

```powershell
# Windows PowerShell: any folder on your PATH works; this creates one
New-Item -ItemType Directory -Force "$HOME\bin" | Out-Null
Copy-Item scripts\bbk.ps1, scripts\bbk.cmd "$HOME\bin"
[Environment]::SetEnvironmentVariable('Path', "$([Environment]::GetEnvironmentVariable('Path', 'User'));$HOME\bin", 'User')
```

Then open a new terminal. Prefer a native binary? `cargo install blackbook --locked` builds one from crates.io instead, or `cargo install --path .` from a checkout (on Windows either needs `perl`, for the bundled OpenSSL), and every step below is the same.

**4. Log in.** On first start the server writes an admin "bundle" (server address, token, certificate, key, and CA) to its volume. It's the only place the admin token ever appears; it's never logged. Copy it out, log in, and delete your copy:

```bash
docker cp blackbook-app:/opt/blackbook/data/admin-bundle.json .
bbk login admin-bundle.json
rm admin-bundle.json
```

Because this account runs the server, login then has you add it to an authenticator app (Google Authenticator, Authy, 1Password…). Until that's done the server refuses everything else it asks for.

You don't need to clean up the volume: the server deletes its own copy (overwrites it, then removes it) as soon as the admin first logs in, so the bundle doesn't stay on the volume or in its backups. After that, your copy is the only one, so log in wherever you need the admin before you delete it, or give other machines their own clients with `bbk client create`.

You're ready:

```bash
bbk put api-key sk_live_super_secret   # save a secret
bbk get api-key                         # read it back
bbk ls                                  # list what you have
```

> **A note on the `login` passphrase.** Blackbook encrypts your saved credentials on *your* disk, so `login` asks you to choose a passphrase to seal them, and leaves the profile unlocked for 15 minutes. After that, each command asks for the passphrase again: a command that asks doesn't remember it for the next one. So you're not prompted on every command, run `bbk unlock`, which remembers the derived key for a while (default 15 minutes, at most 24 hours), and never writes it to disk as it is; `bbk lock` clears it. For scripts, set `$BLACKBOOK_PASSPHRASE`.

<!-- --8<-- [end:quick-start] -->

---

## Run the CLI with Docker

<!-- --8<-- [start:docker-cli] -->

The server image also contains the complete `bbk` CLI, and the `bbk` wrapper script in `scripts/` runs it as if it were installed. With the wrapper on your PATH, every `bbk` command in these docs works as written, including pipes, `bbk mcp`, and `bbk web`, with no Rust toolchain and nothing to compile.

### Install the wrapper

From a checkout, as in the [Quick start](https://brian-summers.github.io/blackbook/getting-started/quick-start/):

```bash
mkdir -p ~/.local/bin && install -m 755 scripts/bbk ~/.local/bin/   # Linux, macOS, WSL, Git Bash
```

```powershell
Copy-Item scripts\bbk.ps1, scripts\bbk.cmd "$HOME\bin"   # Windows: any folder on your PATH
```

Without a checkout, for example on a laptop that only talks to a remote server, download it instead:

```bash
curl -fsSL https://raw.githubusercontent.com/brian-summers/blackbook/main/scripts/bbk -o ~/.local/bin/bbk && chmod +x ~/.local/bin/bbk
```

```powershell
foreach ($f in 'bbk.ps1', 'bbk.cmd') { Invoke-WebRequest "https://raw.githubusercontent.com/brian-summers/blackbook/main/scripts/$f" -OutFile "$HOME\bin\$f" }
```

With no local server, the first run pulls `briansummers/blackbook:latest` from Docker Hub. From v0.4.0 the image is built for `linux/amd64` and `linux/arm64`, so Apple silicon and ARM servers run it natively.

### What it does for you

| | |
|---|---|
| **Your logins** | Profiles live in the `bbk-home` Docker volume (`~/.bbk` inside the container), encrypted under your passphrase as always. `bbk unlock` carries over from one command to the next: its cached key is kept in the same volume (`~/.bbk/agent`) until it expires or `bbk lock` clears it. It's sealed under an ID that Docker's kernel draws at each boot, so a copy or a backup of the volume doesn't open your profiles, and nothing stays unlocked after a reboot. |
| **Your files** | The current directory is mounted at `/work`, so relative paths work. Files outside it aren't visible to the container. |
| **A server on this machine** | While the `blackbook-app` container runs, the CLI uses the same image (so CLI and server versions match), joins its network, and reaches it at the address bundles name by default, `https://127.0.0.1:8443`. |
| **Remote servers** | Reached directly, the same as from a native install. |
| **A terminal** | Attached only when you're at one, so pipes and MCP's stdin and stdout stay byte-exact. |
| **Passphrases** | `BLACKBOOK_PASSPHRASE` and the other `BLACKBOOK_*` variables are forwarded when set, so passphrases never appear on a command line. |
| **`bbk web`** | The console is published on `127.0.0.1:8088` only, so other machines can't reach it. Inside, it listens on all of the container's interfaces and joins the server's network (it has to reach the server), but it serves only requests that name `127.0.0.1:8088` or `localhost:8088` and carry its launch token, so other containers get nowhere. Open the `http://127.0.0.1:8088/#token=…` address it prints; Docker's `none` log driver keeps that token out of container logs. Its commands see `~/bbk-web` (or `BBK_WEB_DIR`) at `/work`, not the current directory. |
| **Hardening** | Read-only root filesystem, every Linux capability dropped, and `no-new-privileges`. |

Optional settings:

| Variable | Default | Purpose |
|---|---|---|
| `BBK_IMAGE` | the local server's image, else `briansummers/blackbook:latest` | Image to run. Pin a release with, e.g., `briansummers/blackbook:v0.1.0`. |
| `BBK_VOLUME` | `bbk-home` | Volume that holds your profiles. |
| `BBK_NETWORK` | the local server's network | Docker network to join. `none` cuts the container off entirely. |
| `BBK_SERVER` | `blackbook-app` | Container name of the local server. |
| `BBK_PUBLISH` | none | Extra ports to publish, space-separated, e.g. `127.0.0.1:5432:5432` for a tunnel. |
| `BBK_WEB_DIR` | `~/bbk-web` | The directory `bbk web` commands read and write files in, mounted at `/work` in place of the current directory. |

### AI agents (MCP)

An MCP client only needs the wrapper on PATH:

```bash
bbk -P agent unlock --ttl-minutes 60
claude mcp add blackbook -- bbk -P agent mcp                        # native Windows: -- cmd /c bbk -P agent mcp
claude mcp add blackbook -e BBK_NETWORK=none -- bbk mcp --offline   # crypto tools only, no network at all
```

### Good to know

- **Tunnels** listen inside the container, so listen on all interfaces there and publish the port: `BBK_PUBLISH=127.0.0.1:5432:5432 bbk tunnel forward bob --listen 0.0.0.0:5432 --to 10.0.0.5:5432`. On the accepting side, the container dials the `--to` address if it matches an `--allow` entry. `127.0.0.1` there is the container itself, not the host.
- **On Linux**, the container runs as uid 1000, so commands that write files (`-o`, `file get`) need the current directory to be writable by that uid.
- **In PowerShell**, piping a string to a program appends a CRLF line ending, so use `--text` or a file when the exact bytes matter. If PowerShell refuses to run `bbk.ps1`, allow local scripts once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
- **To keep a bundle off the disk**, pipe it in. There's no terminal for a prompt then, so set `BLACKBOOK_PASSPHRASE` first: `docker exec blackbook-app cat /opt/blackbook/data/admin-bundle.json | bbk login -`. That login deletes the server's copy, leaving no copy anywhere.

### Without the wrapper

For CI, or anywhere you'd rather spell it out, it's one `docker run`:

```bash
docker run --rm -i -v bbk-home:/home/blackbook/.bbk -v "$PWD:/work" -w /work \
  -e BLACKBOOK_PASSPHRASE briansummers/blackbook:latest get api-key
```

Add `-t` for passphrase prompts. To reach a server on the same machine, also join its network (`docker network ls` shows the name) and point loopback addresses at it: `--network blackbook_blackbook_network -e BLACKBOOK_LOOPBACK_SERVER=blackbook-app:8443`.

<!-- --8<-- [end:docker-cli] -->

---

## Core concepts, in plain language

<!-- --8<-- [start:concepts] -->

Four ideas cover almost everything you'll do.

### 1. Secrets and files

A **secret** is a short string (a key, a password, a token). A **file** is any file up to 64 MiB (a certificate, a keystore, a config blob). They behave the same way and support the same protections — you just use `put`/`get` for secrets and `file put`/`file get` for files.

```powershell
bbk put db-password "hunter2"
bbk file put ./service-account.json --name gcp-sa
```

### 2. Identities (profiles)

Each person or app that uses Blackbook is a **client** with its own identity. On your machine, a saved, encrypted login is called a **profile** (stored under `~/.bbk`). You can hold several at once and pick one per command with `-P`:

```powershell
bbk -P alice get api-key      # act as alice
bbk -P bob   get api-key      # act as bob, same shell
bbk profile ls                # '*' marks your default
```

An admin provisions a new client and hands them a bundle to log in with:

```powershell
bbk client create alice --out alice.json   # admin does this
bbk login alice.json                        # alice does this
```

The profile is named after the identity, so a client's name is also a file name on your machine: 1 to 64 characters from `A-Z a-z 0-9 . _ -`, starting with a letter or digit. The server refuses other names for new clients. For an older client whose name doesn't fit, choose the profile name yourself: `bbk -P alice login alice.json`. Profiles saved under such names by older versions still open (`profile ls` points them out), as long as the name is a plain file name: no path separators, `:`, leading `.`, trailing `.` or space, control characters or device names. A new profile whose name differs from an existing one only in case (`Alice`, `alice`) is refused, since Windows and macOS treat the two as one file.

Logging in again to an existing profile (after `client rotate`, say) asks for its passphrase and keeps its client master key, so data you sealed client-side still opens. It's refused if the bundle has a different CA, or is for a different identity (its certificate's name), than the profile's, since that would hand the profile's key to another server or client. A different URL with the same CA is just another way to reach the same server (`client rotate` writes the admin's URL into the bundle), so the profile keeps its own URL; `-s URL` moves it. If that's what you mean, log in under another name (`-P`), or pass `--replace` to start the profile over: the old file is renamed to `<name>.json.replaced-<time>`, and the new profile gets a new passphrase and client master key, so items sealed under the old key don't open from it.

### 3. Domains (your private space + shared spaces)

A **domain** is a named space that is *both* a folder and a group. Two ideas, one word:

- The **same name** (say, `api-key`) can live in different domains without colliding.
- Granting permission to a domain (written `@engineering`) grants it to **every member** of that domain.

Every client automatically gets a **private domain of its own**, named `~yourname`, that they administer — no admin has to set anything up. When you log in, that private space becomes your default, so `bbk put api-key ...` just works and lands in your own space.

```powershell
bbk whoami                    # shows e.g. "user domain: ~alice"
bbk put api-key sk_xxx        # lands in ~alice, no setup needed
bbk -D engineering get k      # reach into a shared domain when you need to
```

Other clients can't reach your private domain unless you let them. The server's global admins can reach every domain, yours included, so store anything they shouldn't read with [`--external`](https://brian-summers.github.io/blackbook/guides/protection/).

### 4. Permissions (ACLs)

By default you can reach your own private domain and nothing else. To share, an admin (or a domain admin) grants a **permission rule**: a subject, a name pattern, and which actions are allowed.

```powershell
# Everyone in @engineering may read and update anything named prod-*
bbk acl grant "@engineering" "prod-*" --read --update --domain engineering

# Give alice read access to one path, but only 5 times and only until year-end
bbk acl grant alice "rotated-keys/*" --read --max-uses 5 --expires-at 2026-12-31T00:00:00Z
```

Rules can be scoped to a single client or a whole group, limited to a time window (`--not-before` / `--expires-at`), and capped to a number of uses (`--max-uses`) that counts down and then stops authorizing — automatically. A use is counted before anything is handed over, so requests sent at the same moment can't share the last one. Where a rule without limits allows the same thing, that one is used, and nothing is counted.

Here's how those pieces relate:

```mermaid
flowchart LR
    alice["alice"]
    bob["bob"]
    priv["~alice<br/>alice's private space"]
    eng["engineering<br/>shared domain / group"]
    items["prod-* secrets and files"]

    alice --- priv
    alice --- eng
    bob --- eng
    eng -->|"permission: read + update prod-*"| items
```

<!-- --8<-- [end:concepts] -->

---

## Turning up the protection

<!-- --8<-- [start:protection] -->

Everything above is already secure. When a particular secret deserves *more*, add a flag when you store it — the server enforces the rest. These compose freely (you can stack several on one secret), and they apply equally to secrets and files.

Protections are set when an item is created, and stay with it. `--overwrite` replaces only the value, and refuses if you ask for a protection the item doesn't have: delete it and store it again to add one.

**Make it un-clobberable.** Read-only is the default; make a secret *permanently* un-replaceable:

```powershell
bbk put root-ca-key "..." --no-overwrite   # even --overwrite is refused later
```

**Burn after reading, or cap the reads.** The secret self-destructs after being read:

```powershell
bbk put one-time-token "EX_TOK" --delete-on-read   # gone after the first read
bbk put pager-key "PD_KEY" --max-reads 10          # dies on the 10th read
```

**Require two-factor on every read.** Enroll once, then flag the secret so each read needs a fresh 6-digit code from your authenticator app:

```powershell
bbk mfa enroll            # prints an otpauth:// URI for Google Authenticator / Authy / 1Password
bbk mfa verify 123456     # confirm enrollment: until you do, the new authenticator isn't used
bbk put root-pat "..." --mfa-required
bbk --mfa 654321 get root-pat
```

- **A code works once.** Once the server accepts a code, it refuses that code and any older one, so each read takes the next code from your app, and a code someone sees after you used it is no use to them.
- **Only a verified authenticator counts.** A client that hasn't run `mfa verify` can't read anything that requires MFA. Enroll as soon as a client is created: until then, its certificate and token alone are enough to enroll an authenticator of their own.
- **Replacing it takes the old one.** For a new phone, pass a current code from the old one: `bbk --mfa 123456 mfa enroll`, then `bbk mfa verify CODE` with a code from the new one within 15 minutes. The old one keeps working until then. Your certificate and token alone can't replace a verified authenticator, so neither can anyone, or any AI agent, that has only your profile, as long as it isn't an admin's (next point).
- **An admin credential is outside this protection.** A global admin can create clients, rotate other clients' credentials (receiving their new bundles) and grant itself reads. So someone holding an admin profile can get past MFA, and past K-of-N too, by acting as other clients. That's why admins must have MFA: they pass a current code with `--mfa` for `client create`, `client rotate`, `client revoke` and `client mfa-reset`. An admin with no authenticator still runs them with its certificate and token alone. Never give an admin profile to an AI agent, or to a script that doesn't need it.
- **Lost it?** An admin clears it with `bbk client mfa-reset NAME`, and you enroll afresh. The reset is audited. Admins can't reset their own: another admin must. If there's no other admin, whoever runs the server can: `docker compose exec blackbook bbk mfa-recover admin`.

**Administrators must have it.** Anyone who administers the server, or a domain other than their own private one, has to set up two-factor before they can do anything else; `bbk login` walks them through it. `BLACKBOOK_REQUIRE_MFA` on the server changes who that covers (see [Configuration](https://brian-summers.github.io/blackbook/reference/configuration/)), and a global admin can add to it or make exceptions:

```powershell
bbk mfa require "@engineering"   # everyone in engineering must have it
bbk mfa exempt deploy-bot        # a service account that can't; never a global admin
bbk mfa rules                    # who must have it
```

**Require your teammates to approve (K-of-N).** Store a secret so that *K* out of a named set of people must approve before anyone can read it — a "two-person rule" for your most sensitive material:

```powershell
# Needs 2 of {bob, carol} to approve before alice can read it.
bbk put prod-rootkey "ceremony output" --quorum 2 --signatories bob,carol

bbk -P alice get prod-rootkey     # opens an approval request, returns its ID
bbk -P bob   approve <REQUEST_ID>
bbk -P carol approve <REQUEST_ID>
bbk -P alice get prod-rootkey --request-id <REQUEST_ID>   # now it's released
```

A request is for one read of one item: it releases only the item it was opened for, once, and the secret's own policy decides whether it has enough approvals. Approvals count only from the secret's current signatories, and only while they're active clients. Nobody can approve their own read, so if alice is a signatory too she still needs K *other* people.

Approvers can also **pre-authorize** a reader for a whole category of secrets ahead of time (with an expiry and optional use cap), so routine reads don't need live approval — see [`grants add`](https://brian-summers.github.io/blackbook/reference/commands/). A signatory can't pre-authorize themselves.

**Encrypt it so even the server can't read it.** With `--external`, the value is encrypted *on your machine* before it's sent. The server stores only an opaque blob it has no way to open — yet you still can't read it without going through all the normal permission checks *and* holding the key. Two independent locks, neither enough alone:

```powershell
bbk put my-secret "value" --external      # server stores ciphertext it can't decrypt
bbk get my-secret                          # decrypted locally, on your machine
```

There's a lot of flexibility here (managed keys vs. your own passphrase; keeping file ciphertext on the server or resident on your own disk). If you just want "the server can never read this," `--external` is the one to remember. The full model is in [Client-side encryption](https://brian-summers.github.io/blackbook/security/architecture/#client-side-external-encryption-advanced).

**Share it, and the server still can't read it.** The key to an external item never leaves the machine that sealed it, so a read rule on its own doesn't let anyone else open it. When someone is granted read on it, the owner is asked for the key. The owner runs `bbk sync`, which encrypts the key to the reader alone and passes it through the server, which can't open it. The reader collects it on their next read and keeps it in their own encrypted key store:

```powershell
bbk -P admin acl grant -D team bob 'db-*' --read   # alice's external db-* items: their keys are requested
bbk -P bob share whoami                            # bob reads his fingerprint out to alice
bbk -P alice sync                                  # alice checks it and trusts bob, rotates the keys, then sends bob the new ones
bbk -P bob get -D team db-password                 # bob collects the key once, then reads normally
```

**alice's client sends a key only to someone she has trusted.** The server vouches for bob's share identity, but the server issues the certificates it vouches with, so a compromised one could pass off its own identity as bob's. So the first time alice's `bbk sync` has a key for bob, it shows bob's name and his identity's full fingerprint, and asks whether it matches what bob read out to her, by phone or in person. The default answer is no. She can also trust bob ahead of time with `bbk share trust bob FINGERPRINT`. Only a `bbk sync` she runs by hand at a terminal, without `--yes`, asks. Everything else (`--yes`, auto sync, the watcher, and the sending that follows a store, a grant or a revocation) sends keys only to people she has already trusted. Anyone else's request waits, and alice is told whose it is, their fingerprint, and the `bbk share trust` command to run once she has checked it with them. Her next sync after that sends it. If bob's identity ever changes, nothing more goes to him until alice checks the new fingerprint and trusts it.

Every change to who may read an item gets it a new key. A new reader is sent a key made after they were granted access. When someone loses access, the key they kept stops opening anything the server holds. `bbk sync` makes these rotations, and the server won't pass on a key until its rotation is done. When alice stores a new value, its new key goes to everyone who held the old one and whom she has trusted, without another `bbk sync`.

alice doesn't have to remember to sync. With `bbk sync --auto on`, her client syncs after the commands she runs, at most once a minute by default. `bbk sync --watch` keeps it syncing while she's away, for as long as she leaves it running. Both act without asking, so both are off until she turns them on, and neither trusts anyone new: a reader she hasn't trusted yet gets nothing from them. See [Syncing](https://brian-summers.github.io/blackbook/security/architecture/#syncing).

Items sealed with `--external-passphrase` are the exception: readers need the passphrase, which alice gives them herself. When who may read one changes, `share ls` reminds alice to change its passphrase (`bbk rekey`) until she does. Details are in [Sharing an external item's key](https://brian-summers.github.io/blackbook/security/architecture/#sharing-an-external-items-key).

<!-- --8<-- [end:protection] -->

---

## The web console

<!-- --8<-- [start:web-console] -->

Prefer buttons to typing? `bbk web` serves a small local page that **is** the CLI — it runs your `bbk` commands for you, so every command and flag stays in sync automatically. Dark by default, with colorized output, a command history, and `Tab` completion.

```powershell
bbk web                      # prints http://127.0.0.1:8088/#token=…  — open that exact address
```

It runs commands as *you*, so it takes them only from you:

- **A key per launch.** Each start mints a random 256-bit token and prints it once, in the address to open, after the `#` (browsers never send that part to a server). The page moves it into the tab's session storage, removes it from the address bar, and sends it in a header with every request. Any request without it, except fetching the page itself, is refused. It's never accepted in a query string or a cookie, and never logged. Restart the console and it has a new key: open the newly printed address.
- **Its own address only.** A request must name `127.0.0.1`, `localhost` or `[::1]` at the console's port, or the loopback address or name you gave `-b`; a browser `Origin`, when sent, must be the console's own. Other websites can't reach it, DNS rebinding included. Everything that runs a command or returns data is a `POST`.
- **No servers, no credential changes.** The console parses each command with the CLI's own parser and refuses `server`, `web`, `mcp`, `tunnel`, `sync --watch`, `sync --auto`, `get --wait` and `file get --wait`, `login`, `logout`, `unlock`, `passphrase`, `profile use`, `profile rm`, `reset`, `domain use NAME`, `health`, `rekey-dek`, `rotate-ca`, `mfa-recover`, and `--database-url`. Run those in a terminal. `--help` is answered by the console itself.
- **Files stay in a folder of their own.** Commands read and write files only in `~/bbk-web` (created if missing, owner-only), or the directory you pass with `--dir` — never the one you started `bbk web` in, which is often your home or a checkout next to `secrets/`. The console refuses to start on your home directory, on `~/.bbk` or anything inside or above it, and on a directory that holds `secrets`, `.env`, `.git`, `.ssh` or `.bbk`. Every local path a command reads or writes (`file put`, `file get`, `-o`, `--key-file`, `--import`, `--public-key`, a `crypto` input file, …) must be relative to that folder, with no `..`, drive letter, UNC prefix or `:`; it mustn't lead out through a link, nor into `~/.bbk` by any route. `file get NAME` without a PATH counts NAME as that path. `-P` must be a plain profile name.
- **Every address, or none.** The console binds every address `-b` names (both `127.0.0.1` and `::1` for `localhost`) or refuses to start, so another local user can't hold half of it, and the address it prints is the literal IP it bound.
- **Data is shown as text.** Names, values and messages are never inserted as HTML, and every response carries a strict Content-Security-Policy (no inline script or style, no framing, Trusted Types) with `nosniff`, `no-referrer` and `no-store`.
- **Passphrases** typed into the page stay in that tab, travel in request bodies, and reach commands as environment variables, never in a URL or on a command line. No shell is ever invoked.

- **Loopback only.** The console speaks plain HTTP, so it listens only where its traffic stays on your machine: `127.0.0.1` (the default), `::1`, `localhost`, or a name that resolves to nothing but loopback. It refuses a network address such as `-b 192.168.1.5:8088`, where the token, your passphrases and every command would cross the network unencrypted. It binds `0.0.0.0` only inside a container, as the Docker wrapper runs it, with the port published on the host's loopback alone. To use it from another machine, forward the port over SSH (`ssh -L 8088:127.0.0.1:8088 HOST`) and open the address it prints.

<!-- --8<-- [end:web-console] -->

---

## AI agents (MCP)

`bbk mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io) server so AI agents (Claude Code, Claude Desktop, …) can use Blackbook as tools. It's **secure by default** — the safe option is the default and you opt in to more:

- **Offline crypto tools** always work and never touch the network: hash and HMAC, encrypt/decrypt under a passphrase, derive keys, secure random, visual fingerprints, and Ed25519 signature / token verification.
- **Online tools** (read/list secrets, and encrypt / decrypt / sign / HMAC / issue tokens with managed keys) appear only when you point it at a profile, and go through the normal authenticated client — so the **server still enforces that profile's ACLs, MFA, and K-of-N**. Give the agent a least-privilege profile and its reach is bounded.
- **Writes are off** unless you pass `--allow-write`; `--offline` disables the network entirely.

```powershell
bbk mcp --offline                 # crypto-only utility, no server
bbk -P agent unlock; bbk -P agent mcp          # read-only, as the `agent` profile
claude mcp add blackbook -- bbk -P agent mcp   # register with Claude Code
```

Full tool list, security model, and Claude Desktop setup: **[MCP.md](MCP.md)**.

---

## Secure tunnels

<!-- --8<-- [start:tunnels] -->

Blackbook can also act as a **trusted introducer** between two of its clients, opening an end-to-end-encrypted tunnel that the server relays as opaque frames. It's like `ssh -L` port forwarding, but the two ends authenticate each other using the certificates Blackbook already issued them, and the server only ever sees encrypted frames.

```powershell
# On bob's machine (the side that can reach the target service). Name who may
# connect, and exactly what they may reach:
bbk -P bob tunnel accept --from alice --allow 10.0.0.5:5432

# On alice's machine — forward a local port to bob, who dials the target:
bbk -P alice tunnel forward bob --listen 127.0.0.1:5432 --to 10.0.0.5:5432
```

Anything hitting `127.0.0.1:5432` on alice's machine is encrypted end-to-end to bob, who connects onward to `10.0.0.5:5432`. Carries TCP or UDP, no VPN software or admin rights required.

The accepting side decides what a tunnel can reach; the forwarding side only asks. Any client can *offer* bob a tunnel, so `tunnel accept` is strict:

- **`--from PEER` is required.** bob takes only alice's offer, and drops the tunnel if the peer that proves its identity end to end is anyone else.
- **`--allow HOST:PORT` is required, and exact.** Repeat it for each destination. bob dials a destination only if it equals an entry: the same port, and the same host name (in any case) or the same IP address. There are no wildcards and no port ranges; write IPv6 as `[2001:db8::5]:5432`. Anything else alice asks for is refused and logged on bob's side, alice is told why, and the tunnel stays up for the destinations bob did allow.
- **Names are resolved once, and every address is checked.** For each connection, bob resolves an allowed host name once, refuses it if *any* address it resolves to is loopback, link-local, unspecified, multicast, broadcast or a cloud metadata service (`169.254.169.254` and its relatives), and connects to exactly the addresses it checked, so a DNS answer that changes between check and connect (DNS rebinding) gets nowhere. To expose a service on one of those addresses, allow its literal IP: `--allow 127.0.0.1:8080` works, `--allow localhost:8080` is refused when alice connects, because a name says nothing about where it will resolve.
- **Revoking or rotating a client closes its tunnels**, and the server's audit log records each tunnel offer, attach and close.
- **The server refuses older acceptors.** A `bbk` from before these rules would take any offer and dial anything, so the relay turns its `tunnel accept` away with `client_outdated`: update `bbk` on the accepting side and add `--from` and `--allow`. The check rests on a header the new CLI sends, so it stops honest old clients, not a modified one. Forwarding works from any version, because the forwarding side never dials for its peer.

The end-to-end check trusts the server for one thing: the certificate fingerprint it vouches for each peer. The server also runs the CA, so a compromised server could issue its own certificate under alice's name and sit in the middle of the tunnel. Nothing pins a peer's identity independently of the server yet, so count on a tunnel to keep traffic from the network and from other clients, not from the Blackbook server itself.

<!-- --8<-- [end:tunnels] -->

---

## Crypto toolkit: encrypt, sign, hash, and tokens

<!-- --8<-- [start:crypto] -->

The cryptography Blackbook uses to protect your secrets is also yours to use directly: encrypt and decrypt data, sign and verify it, hash it (with or without a key), and issue signed tokens that anyone holding the right key can verify.

Every operation takes one **key source**:

| Key source | Flag | Where the key lives |
|---|---|---|
| **Managed key** | `-k NAME` | On the server, in a domain. Its secret material **never leaves the server** — you send data in and get results back. Protected by the same ACLs, MFA, and audit log as your secrets, and rotatable without breaking anything already produced. |
| **Your profile's key** | `--cmk` | Your profile's client master key: local, sealed inside your encrypted profile, never sent anywhere. |
| **A key file** | `--key-file PATH` | A key you hold yourself (unmanaged). Make one with `bbk crypto keygen`, or bring your own: an Ed25519 PEM or 32 raw / hex / base64 bytes. |
| **A passphrase** | `-p` | Typed at a prompt (or `$BLACKBOOK_CRYPTO_PASSPHRASE`), stretched with Argon2id. Encrypt / decrypt only. |

Managed keys come in three types: `aes256-gcm` (encrypt / decrypt), `ed25519` (sign / verify / tokens, with a shareable public key), and `hmac` (keyed hashes / tokens).

```powershell
# Make managed keys in your domain
bbk key create payroll                       # AES-256-GCM
bbk key create releases -t ed25519           # signing key; prints its public key
bbk key create webhooks -t hmac -M           # -M: every use needs an MFA code

# Encrypt / decrypt. With -k, your data is encrypted locally under a one-time
# data key that the managed key wraps, so the data itself never reaches the server.
bbk crypto encrypt -k payroll salaries.csv -o salaries.csv.bbk
bbk crypto decrypt -k payroll salaries.csv.bbk -o salaries.csv
bbk crypto encrypt -p notes.txt              # passphrase instead; decrypt asks for it

# Sign and verify (exit status 0 = valid, 1 = invalid)
bbk crypto sign -k releases app.tar.gz > app.sig
bbk crypto verify -k releases app.tar.gz -s (Get-Content app.sig)
bbk key show releases                        # prints the public key (base64 + PEM) to share
bbk crypto verify --public-key PUBKEY app.tar.gz -s (Get-Content app.sig)   # offline, no server

# Hash, or HMAC with a key
bbk crypto hash big.iso                      # SHA3-256 (also -a sha3-512 / sha256 / sha512)
bbk crypto hash -k webhooks -m 123456 --text "payload"

# Signed tokens (standard JWTs: EdDSA for Ed25519 keys, HS256 for HMAC keys)
bbk crypto token issue -k releases --sub ci-runner --aud deploy --ttl 15m -c env=prod
bbk crypto token verify -k releases --aud deploy eyJhbGciOiJFZERTQSIs...
bbk key jwks releases                        # JWK Set for any JWT library to verify with

# Rotate: new output uses v2; anything made with v1 still decrypts and verifies
bbk key rotate payroll
```

Also in the toolkit: `crypto keygen` (local key files), `crypto datakey` (a fresh data key for your own envelope encryption), `crypto random`, `crypto derive-key` (Argon2id / scrypt / PBKDF2), `crypto password-hash` / `password-verify` (Argon2id, standard PHC format), `crypto fingerprint`, and `--aad` on encrypt / decrypt to bind ciphertext to a context. Everything works over the API too (`/api/v1/keys/...`) and as MCP tools for AI agents.

Permissions for managed keys use the normal ACL rules, matched against the key name: **create** makes a key, **read** lets you see it *and use it*, **update** rotates it, and **delete** destroys it. Deleting a key makes everything it encrypted unrecoverable, so `key rm` asks you to type the name back.

<!-- --8<-- [end:crypto] -->

---

## Shell completion

<!-- --8<-- [start:shell-completion] -->

Tab-complete commands, flags, and even your local values (profiles, domains, resident files). It's all computed locally — no network call, nothing sent to the server.

```powershell
# Current session:
bbk completions powershell | Out-String | Invoke-Expression
# Persist it — add that line to your $PROFILE.
```

```bash
source <(bbk completions bash)     # bash
source <(bbk completions zsh)      # zsh
bbk completions fish | source      # fish
```

<!-- --8<-- [end:shell-completion] -->

---

## Every command, at a glance

<!-- --8<-- [start:commands] -->

Three flags are **global** — valid on any subcommand, before or after it:

| Global | Short | What it does |
|---|---|---|
| `--profile NAME` | `-P` | Which saved identity to act as. Overrides `$BLACKBOOK_PROFILE` and the active profile. |
| `--domain NAME` | `-D` | Target a non-default domain. Precedence: `-D` → `$BLACKBOOK_DOMAIN` → your saved `domain use` → `default`. |
| `--mfa CODE` | `-m` | Send a two-factor code with the request. Each code is accepted once. |

| Command | What it does |
|---|---|
| `login BUNDLE [-s SERVER] [--new-ca FP] [--replace]` | Log in from a bundle file (`-` reads it from stdin) and save an **encrypted** profile named after your identity (`-P` names it yourself), active and unlocked for 15 minutes. `-s` overrides the server URL. A re-login to an existing profile needs its passphrase, the same CA and the same identity, and keeps the profile's URL unless `-s` is given; `--new-ca FP` moves it to the CA with that fingerprint, after the server's was replaced; `--replace` starts it over instead, with a new client master key. |
| `logout` / `whoami` | Forget the active profile / show your identity and private domain. |
| `unlock [-t MIN]` / `lock` | Cache your unlock key for `-t` minutes (default 15, at most 1440 = 24 hours) so you aren't re-prompted / clear it. Nothing else caches it: without `unlock`, each command asks again. It's kept in memory, or on Windows encrypted under your Windows logon, never on disk as it is. |
| `passphrase` | Change the passphrase that encrypts your saved profile. |
| `profile ls / use NAME / show / rm NAME` | List (active marked `*`) / switch default / inspect (with the server's CA fingerprint) / delete a profile. |
| `reset [-y]` | Delete everything bbk keeps on this machine, for **every** profile: saved profiles, cached unlock keys (ending the processes that hold any), resident files, key stores, default domains and sync settings (`~/.bbk`, and `$XDG_RUNTIME_DIR/bbk-agent`), so it's as it was before the first login. It opens nothing, so it needs no passphrase. Files are overwritten first; links are deleted, not followed; anything else in `~/.bbk` is left alone. It shows what will go and asks you to type `reset`; `-y` skips that, and is needed where there's no terminal. **It can't be undone:** resident files, and items sealed with a profile's client master key, won't open again. Nothing changes on the server, so if the machine may have been compromised, have an admin `client revoke` the clients it used. Stop `bbk web`, `bbk mcp` and `bbk sync --watch` first. |
| `put NAME VALUE [flags]` | Store a secret. Read-only by default (`-o` to overwrite, `-i` to make immutable). Protection flags below. |
| `get NAME [-r ID] [-w] [--external-passphrase P]` | Read a secret. `-r` supplies an approval request id; `-w` blocks until approved. |
| `ls` / `rm NAME` | List (shows KIND, STATUS, and a RULES summary) / delete secrets. |
| `rekey NAME [...]` | Change the client-side key on an external secret without changing its value. |
| `file put PATH [-n NAME] [flags]` | Upload a file (max 64 MiB). Same protection flags as `put`, plus client-side options. |
| `file get NAME [PATH] [...]` / `file ls` / `file rm NAME` / `file rotate NAME` | Download (to PATH, `-` for stdout; without PATH to a new `./NAME`, refused if NAME has a path separator, `:`, a leading `.`, a control character or is a device name) / list / delete / rotate a file's encryption key. |
| `file rekey NAME [...]` | Change the client-side key on an external or resident file. |
| `client create NAME [-r role] [-t days] [-o PATH]` | **Admin.** Provision a client; it auto-joins `default` and gets its own `~NAME` domain. |
| `client rotate NAME` / `client ls` / `client revoke NAME` | **Admin.** Reissue credentials / list / revoke a client. |
| `client mfa-reset NAME [-y]` | **Admin.** Clear another client's two-factor after it lost its authenticator, so it can enroll again. Audited; not for your own. An admin with a verified authenticator passes `--mfa CODE` to this and to `client create`, `rotate` and `revoke`. |
| `domain create NAME` | **Admin.** Create a domain (a namespace *and* a group). |
| `domain use [NAME] [--clear]` | Set/show/clear your default domain (self-service, no admin needed). |
| `domain ls` / `members NAME` | List domains / a domain's members. |
| `domain add-member D C [-r role]` / `rm-member D C` | **Admin or domain-admin.** Manage a domain's members. |
| `acl grant SUBJECT PATTERN [action flags] [bounds]` | **Admin or domain-admin.** Grant permission. `@name` = group. A read rule over external items asks their owners for the keys, and reports what it found. |
| `acl ls` / `acl revoke ID` | List / revoke permission rules. Revoking a rule, a membership or a client reports the external items whose keys must now be rotated. |
| `mfa enroll` / `mfa verify CODE` | Set up two-factor for yourself. Replacing a verified authenticator takes `--mfa` with a code from it. |
| `mfa require SUBJECT` / `mfa exempt CLIENT` / `mfa clear SUBJECT` / `mfa rules` | **Admin.** Require two-factor of a client or `@group`, exempt one client, remove a rule, or list them. |
| `approve REQUEST_ID` | Approve someone's K-of-N request. |
| `requests [ID] [-v]` | See requests you can act on — who can approve and who already has. |
| `grants add GRANTEE PATTERN [...]` / `grants ls` / `grants rm ID` | Pre-authorize a reader for a category of secrets / list / revoke. |
| `audit [-n N]` / `audit -v` / `audit --archive [...]` / `audit --accept-anchor` | **Admin.** View the log / verify it, exiting non-zero if it was tampered with (the hash chain, the archive anchor, and the head checkpoint: catches edited, deleted or reordered entries, and truncation, against a checkpoint taken within seconds of each entry) / archive old entries / accept a pre-MAC archive anchor whose archive file is lost (audited). |
| `cleanup` | **Admin.** Purge self-destructed (tombstoned) secrets and files in the current domain. |
| `web [-b ADDR] [--dir PATH]` | Launch the local web console (default `127.0.0.1:8088`, files in `~/bbk-web`). It prints the address to open, with its per-launch token. |
| `tunnel forward PEER -l ADDR -t HOST:PORT [-u]` | Offer PEER a tunnel and forward local connections (TCP, or UDP with `-u`) through it; PEER dials `-t`, if they allowed it. |
| `tunnel accept -f PEER -a HOST:PORT [-a ...]` | Accept PEER's tunnel and dial only the destinations allowed with `-a/--allow` (exact host and port; no wildcards). Both flags are required. |
| `tunnel ls` | List the tunnels you offered or were offered. |
| `sync [--to CLIENT] [-y] [--dry-run]` | Everything your client does to keep in step with the server: publish its share identity, rotate the keys that are due on external items you sealed, then send keys to the clients who may read them and asked, if you trusted them. Asks first unless `-y`, including whether to trust a client it hasn't sent to; with `-y` their requests wait. |
| `sync --watch [--every DUR]` / `sync --auto [on\|off] [--every DUR]` | Keep syncing until stopped / sync after your other commands, at most once per interval (default `1m`), or show the setting. Both act without asking, and send keys only to clients you trusted. |
| `share ls` / `share reject ID` | List the rotations, passphrase changes and requests waiting on you / decline a request. |
| `share whoami` / `share trust CLIENT FINGERPRINT` | Show your share-identity fingerprint / trust a client's identity (a new one, or one that changed) after checking its fingerprint with them, so keys can be sent to it. |
| `key create NAME [-t TYPE] [-M] [--import PATH]` | Create a managed key (`aes256-gcm`, `ed25519`, or `hmac`) in the current domain, or import your own. |
| `key ls` / `key show NAME` / `key jwks NAME` | List keys / show versions and public key / print an Ed25519 key's JWK Set. |
| `key rotate NAME` / `key rm NAME` | Add a new key version (old ones keep working) / destroy a key and every version. |
| `crypto encrypt` / `crypto decrypt [FILE] [KEY] [--aad A] [-o OUT]` | Encrypt / decrypt with `-k NAME`, `--cmk`, `--key-file PATH`, or `-p` (passphrase). |
| `crypto sign` / `crypto verify -s SIG [FILE] [KEY]` | Ed25519 signatures and HMAC checks; verify also takes `--public-key`. |
| `crypto hash [FILE] [-a ALG] [KEY]` | SHA3 / SHA-2 digest, or an HMAC when a key is given. |
| `crypto token issue [KEY] [--sub/--aud/--iss] [--ttl] [-c K=V]` / `crypto token verify TOKEN [KEY]` | Issue / verify signed JWTs (EdDSA or HS256). |
| `crypto keygen -t TYPE -o PATH` / `crypto datakey -k NAME` | Make a local key file / get a data key for your own envelope encryption. |
| `crypto random` / `derive-key` / `password-hash` / `password-verify HASH` / `fingerprint` | Secure random bytes / passphrase KDFs / Argon2id password hashes / visual fingerprints. |
| `server [-b ADDR]` / `health` | Run the server / ping the database. |
| `rekey-dek [--new-keyfile PATH \| --new-passphrase-file PATH]` | **Operator.** Wrap the master key anew, on the server itself, under the current keyfile or passphrase or a new one ([how](https://brian-summers.github.io/blackbook/deployment/#changing-the-keyfile-or-passphrase)). |
| `rotate-ca [--admin NAME] [-y]` | **Operator.** Replace the server's certificate authority, on the server itself, if a copy of its private key may have leaked. Every client then needs a new bundle ([how](https://brian-summers.github.io/blackbook/deployment/#replacing-the-ca)). |
| `mfa-recover NAME` | **Operator.** Clear a client's lost authenticator on the server itself, when no other admin can. |

Store-time protection flags (for `put` and `file put`): `-o/--overwrite`, `-i/--no-overwrite`, `-M/--mfa-required`, `-d/--delete-on-read`, `--max-reads N`, `-r/--rotate-on-read`, `-p/--preserve-on-cleanup`, `-q/--quorum K -s/--signatories a,b,c`, and the client-side options `-e/--external-key`, `--external-passphrase P`, `-E/--external-data` (files), `--external`. With `--overwrite`, ask only for protections the item already has.

<!-- --8<-- [end:commands] -->

---

## For the security-curious: under the hood

<!-- --8<-- [start:architecture] -->

Everything below is *optional reading*. Blackbook is safe without you understanding any of it — but it's open source precisely so you can verify the claims. This is a faithful summary of what the code actually does.

### The layered defense

- **In transit:** TLS 1.3 only, modern AEAD ciphers, with compression and renegotiation disabled. The `bbk` CLI (REST calls and the tunnel WebSocket alike) offers only the hybrid post-quantum key exchange `X25519MLKEM768` (ML-KEM-768 combined with X25519), so traffic recorded today can't be decrypted by a future quantum computer; it refuses a server that can't negotiate it rather than fall back. It trusts only the Blackbook CA pinned in its profile, never public roots, and refuses a profile that has none (run `bbk login` again with the full bundle). The server accepts `X25519MLKEM768` and nothing else, so any other TLS client, such as `curl` for a health check, must offer it too (OpenSSL 3.5 or later: `curl --curves X25519MLKEM768`); one that offers only classical X25519 or P-256 gets no connection. The CLI talks to a server only at an `https://` address: `bbk login` refuses any other, a profile holding one sends nothing, and the CLI never follows a redirect. The link from the server to PostgreSQL is TLS 1.3 only as well, but not yet post-quantum (see the known limitations). Every request must present *both* a CA-issued client certificate (its Common Name and SHA3-256 fingerprint pinned to the client's row) *and* a matching bearer token — and both must resolve to the *same* client. There is no cert-only or token-only path.
- **Credentials at rest (on your machine):** each profile is sealed with `Argon2id(passphrase, salt)` (64 MiB, t=3, p=1) → key → `AES-256-GCM` over the bundle. The passphrase is never stored; a stolen `~/.bbk` is inert without it, even if a profile was unlocked at the time. Only `bbk unlock` (for its `-t`, at most 24 hours) and `bbk login` (for 15 minutes) cache the derived key, which opens the profile without the passphrase until it expires or `bbk lock` clears it; a command that asks for the passphrase keeps the key in its own memory only. That key never goes to disk in a form that opens the profile by itself:
  - **Linux with a private `$XDG_RUNTIME_DIR`** (`0700`, a per-user tmpfs, as on most systems): in `$XDG_RUNTIME_DIR/bbk-agent`, in memory and emptied at logout.
  - **macOS, and Linux without one:** in the memory of a background process, one per unlocked profile. It answers only your user, over a socket in `~/.bbk/agent`, and exits when the unlock expires, at `bbk lock`, or when you log out.
  - **Windows:** in `~/.bbk/agent`, encrypted by DPAPI, so it opens only for your Windows account on that machine. Someone with the whole disk is left to guess your Windows password.
  - **The Docker wrapper:** in `~/.bbk/agent` in its volume, sealed under the kernel's boot ID, which is in no volume and changes at every boot. The boot ID is no secret on the running machine, and a Linux host's system journal records it. So this protects copies and backups of the volume, not a whole disk taken within the unlock's lifetime; `bbk lock` first if that matters.

  While a profile is unlocked, other programs you run can still get its key, as can root or an administrator. Cache directories are `0700` and files `0600` on Unix. Expired files are removed at every `bbk` start, and so is any key an older version left in `~/.bbk/agent`. Each profile also carries a rotation-stable **Client Master Key**, so client-side-encrypted data survives credential rotation.
- **Secrets at rest (on the server):** string secrets use a two-layer `AES-256-GCM` envelope (scrypt-derived, domain-separated keys); files use a random per-file key, AES-256-GCM, with the plaintext's SHA3-256 stored separately and verified on retrieval.
- **Metadata at rest:** the database encrypts not just values but every user-supplied *identifier* — secret names, client names, domain names, permission patterns, file metadata, and audit messages — at the column level. Stable lookups go through domain-separated HMAC index columns. An attacker with full SQL access sees only opaque IDs, ciphertext, and timestamps.
- **Metadata in logs:** the server logs each request as its method, the route *pattern* it matched (`PUT /api/v1/files/{name}`, never the path or the query string), its status, and the time it took; a request that matches no route is logged as `<unmatched>`. Its other log lines refer to items by opaque ID, never by name, and no log line carries a token, key material, or a request body. Postgres is configured never to log query parameters. Key material never travels in a URL: a resident file's server key half, an external file's envelope, and K-of-N signatories go in request headers, and the server refuses an upload that still puts them in the query string. Names do still appear in request paths, so a TLS-terminating proxy in front of the server would see them; the shipped deployment has none, because clients use mTLS end to end. Raising the level with `-L debug`/`trace` or `RUST_LOG` affects only Blackbook's own logs: the HTTP, TLS, and web-framework libraries never log above `info`, because at debug level they print URLs, headers, and frames. Logs written by a server older than 0.5.0 do contain names and resident-file key halves; see the [operator notes](https://brian-summers.github.io/blackbook/security/policy/#logs-from-older-servers).
- **The master key:** derived at every boot from a provider you supply — a keyfile (kept off the data volume as a Docker secret) or a passphrase. The plaintext data-encryption key is **never written to disk**; only a salt or a wrapped blob is persisted. The server's own TLS private keys (the CA's and the server certificate's) are sealed under a key derived from the master key, as `ca.key.sealed` and `server.key.sealed`; only the certificates are plaintext. The first-run admin bundle is deleted at the admin's first login. So a copy of the data volume alone is not decryptable: it holds no usable login and can't mint certificates your clients trust. The one exception is a copy taken between the first start and the admin's first login, which still holds the bundle.
- **The audit log:** every row carries a keyed SHA3-256 hash chained over the previous row, and `audit --verify` recomputes the chain, so editing, deleting, or reordering an entry is detectable. The ends of the chain are anchored as well. When old entries are archived and pruned, the record of where the live chain resumes carries a MAC, so a deleted prefix can't pass as an archived one. And the server keeps a MAC'd *head checkpoint* (the newest entry it has seen, and how many came before it) in its data directory, outside the database, moved up within seconds of each entry and again when the server stops. So deleting the newest entries, or emptying the table, is detected too. Prevention comes first, though: the audit tables belong to a database role nobody logs in as, and the role Blackbook connects as can only read them and append, so a leaked database password or a compromised server can't change or delete an entry. Old ones leave through a function that deletes only the oldest, and records it. (A database from 0.5.1 or older needs [one command](https://brian-summers.github.io/blackbook/deployment/#audit-log-integrity) for this; the server says so when it starts.) The database's superuser can still do anything. The server watches for that: for foreign triggers, rules and row-level security on the audit tables, and for entries it wrote that have vanished. What it finds fails `audit --verify` from then on, across restarts, until someone deals with it. **What it can't detect:** entries deleted within about 2 seconds of being written when the server is also killed right then, or tampering by someone who can write both the database as its superuser and the server's data volume, and swaps the checkpoint for an older copy before the server restarts. The MAC keys are derived from the master key and never stored in the database. Old entries can be exported to compressed, encrypted, independently verifiable archives (`audit --archive`).

### The key hierarchy

One `PrimaryKey` (pure CSPRNG secret material) is the root. From it, six named `SecondaryKey`s are derived, each bound to a distinct, immutable domain string (`secret/layer1/v1`, `secret/layer2/v1`, `file/dek-kek/v1`, `index/v1`, `hmac/v1`, `mfa/secret-kek/v1`), so two call sites can never accidentally share a key. One more, `tls/key-seal/v1`, is derived from the root on demand: it seals the CA and server private keys on the data volume (AES-256-GCM, with the file's name as associated data). It depends only on the master key, so `rekey-dek`, which re-wraps the master key under a new data-encryption key, leaves it unchanged. Wrapping uses 30 iterations of RFC 3394 AES-256 key wrap, each iteration re-deriving its KEK. The whole bundle is self-encrypted and carries an Ed25519 identity key. See [`src/blackbook_core.rs`](https://github.com/brian-summers/blackbook/blob/main/src/blackbook_core.rs).

### Client-side ("external") encryption (advanced)

Normally the server encrypts your data (and can therefore serve it back). With **external** storage, *your machine* encrypts it first, and the server holds only an opaque envelope it can't open. Two independent axes:

- **Key source.** `--external-key` (`-e`) wraps the data key under your profile's managed Client Master Key — no extra passphrase to remember. `--external-passphrase` wraps it under `Argon2id(passphrase, salt)` instead — portable to any machine that knows the passphrase, and requested on every read (never cached).
- **Data location** (files only). By default the ciphertext still lives in Blackbook (opaque to it). `--external-data` (`-E`) keeps the ciphertext **resident on your machine**, and the server holds only a manifest plus *its half of a split key* — true mutual custody, where neither side can decrypt alone.

`--external` is the shorthand for "managed key, and (for files) resident data." Reading still requires passing every permission gate *and* holding the client-side key — both factors, neither sufficient alone. (`--rotate-on-read` is refused for external items, since the server can't re-key what it can't read.)

#### Sharing an external item's key

An item sealed under a CMK can be read only with that CMK, which never leaves the sealer's profile. To let a client with a read rule open it, the sealer re-wraps the item's data key to that client. The server routes the result but can't open it.

- **Share identities.** Each profile has its own key pair for receiving keys: X25519 and ML-KEM-768 for encryption, and Ed25519 for signing what it sends. The private keys live in the profile's local key store (`~/.bbk/share/<profile>.json`), which is sealed under a subkey of the CMK. It also holds the keys received from others, the identities pinned for other clients, and the identities its user trusted to receive keys. The public half is published signed with the client's certificate key, and the server checks that signature before storing it. A client checks that signature too, but the server issues the certificates, so it shows only what the server vouches for. The fingerprint, checked with the identity's owner, shows the identity is theirs.
- **What the server records.** Each external item records the client that sealed it (`sealed_by`) and its key's id: SHA3-256 of a label and the data key, which names the key without revealing it.
- **Asking.** Granting a read rule over external items creates a request to each item's sealer, for each client the rule covers. A read also says which key the reader holds. If it's not the current one, the server answers `key_needed` before any gate runs or the read counts, so a reader without the key can't use up a `--delete-on-read` or `--max-reads` item. The reader's client then collects a waiting share, or asks the sealer for one.
- **Trusting a recipient.** The sealer's client sends a key only to an identity its user trusted, in one of two ways. The user can run `bbk share trust CLIENT FINGERPRINT` after checking the fingerprint with its owner out of band (the owner runs `bbk share whoami`). Or, in a `bbk sync` run by hand at a terminal without `--yes`, the client shows a recipient it hasn't trusted yet, with its name and full fingerprint, and asks whether it matches. The default is no. A pin made on receiving a key from a client doesn't count.
  - Nothing that runs without the user asks. That covers the sending after `put`, `rekey`, `file put` and `file rekey`, the sending after a grant or a revocation and the rotations it makes, `bbk sync --yes`, auto sync (including the pass after a login or an unlock), the watcher, and a `bbk sync` with no terminal. Each sends only to trusted identities.
  - A request from anyone else is left pending, not rejected. The client reports who it's for, their fingerprint, and the `bbk share trust` command to run once the fingerprint has been checked with them. The next sync after that sends it.
  - An identity that differs from the one trusted or pinned for that name is refused on every path, until the user checks the new fingerprint and trusts it.
- **Sending.** `bbk sync` lists the rotations due and the requests, and asks before acting, unless it runs on its own (see [Syncing](#syncing)). It rotates first (see below). Then, for each request whose recipient is trusted, it unwraps the data key with the CMK and encrypts it to the recipient.
  - The encryption is a hybrid KEM: X25519 and ML-KEM-768, combined with SHA3-256 over both shared secrets, both ciphertexts and the recipient's keys. The result stays secret if either holds.
  - The key itself is sealed with AES-256-GCM. Its associated data covers the domain, the item's kind and name, the key id, and both clients' names and identity fingerprints.
  - The whole share is signed with the sealer's Ed25519 key.
- **Receiving.** The recipient accepts a share only from the client that the server's `key_needed` answer named as the item's sealer. It checks the signature against that client's identity, which it pins the first time it receives a key from that client, like an SSH host key, without asking. Later, it refuses a different identity for that client. It then opens the share and checks that the key matches the key id. It stores the key under its own CMK and confirms receipt, and the server deletes the share.
- **New values.** Every `put`, `rekey` or upload makes a new data key. The server asks everyone who held the previous key for the new one. As part of the same command, the sealer's client sends it to each of them whom its user has trusted.
- **Rotation on every change of access.** Whenever who may read an item changes, its key is rotated: re-encrypted under a new data key, which goes to everyone who still reads it.
  - **A new reader** gets a key made after it was granted access. When a client that holds no key for the item asks for one, a rotation of the current key becomes due. That covers a client a rule was just granted to, and one that joined a domain or group a rule already covered.
  - **A client that loses access** keeps the key it had, which no longer opens anything the server holds. Revoking a rule, removing a membership or a role, and revoking a client all make a rotation due on every item whose current key the client held. A rule that expires or runs out of uses has the same effect: holders are checked again whenever the sealer lists its rotations, and before any key is delivered. A client counts as holding a key from the moment it collects the share, whether or not it confirms storing it.
  - **The server enforces it.** It won't deliver an item's key while a rotation of that key is due, so `bbk sync` rotates first. The rotation reads the item with a header naming the key it's rotating. That read passes every gate a read does, including MFA and K-of-N approval, but isn't counted against the item's read limits, so rotating a `--delete-on-read` item doesn't use it up. The new envelope then replaces the old one only if the item still has the old key, so a rotation can't overwrite a value someone stored meanwhile. A client that granted or revoked access on items it sealed itself rotates them as part of the same command.
  - **Passphrase-sealed items** can't be rotated by the client, since a new passphrase has to reach their readers by hand. The change makes a reminder due instead, listed by `bbk share ls` and `bbk sync`, until the owner stores the item again: `bbk rekey NAME --external-passphrase NEW` changes the passphrase.
  - **Immutable items** (`--no-overwrite`) can't be stored again, so their keys can't be rotated. A grant reports them, and their keys are shared as they are.
- **What the server enforces.** Only an item's sealer can deliver its key, and only while it can still read the item. A recipient must be a member of the domain with a read rule of its own for the item, direct or through a group: when it asks for the key, when the key is delivered, and when it's collected. A role doesn't stand in for either. An admin or a domain admin passes the ACL and is served the ciphertext, but gets a key only as a member with a read rule, like anyone else, so the sealer's client never sends one for a role alone. Collecting needs only the read rule, not the item's MFA or K-of-N gates: a key is useless without the ciphertext, and only a read that passes every gate serves that. Requests and uncollected shares expire after 30 days. Shares are sealed again under the server's metadata key at rest.

What a malicious or compromised server can and can't do:

- **It can't read the value or its key.** It never holds the data key, and every share is encrypted to its recipient.
- **It can't get a key sent to an identity of its own.** It can invent a recipient, or name a client the sealer has never sent keys to, or show its own identity under a real client's name. In each case, the sealer's client sends nothing until its user has checked that identity's fingerprint with its owner and trusted it. Unattended paths never ask, and refuse instead.
- **It can't pass off a value of its choosing as one from a sealer the reader has received a key from.** Shares are signed by the sealer, and the key id commits to the key.
- **On the receiving side, it can swap a sealer's identity only before first contact.** A reader pins the identity it first receives a key from for a name, and refuses a different one later. The user then checks the new fingerprint with its owner (`bbk share whoami`) and accepts it with `bbk share trust`. Before then, the server could show an identity of its own under that sealer's name. It could also name, as an item's sealer, a client the reader has never received a key from. Either way, the reader would read a value the server chose, though nothing the sealer stored would be revealed. The reader's client says whom each key came from: "received the key to 'x' from alice".
- **It can withhold or delay keys, and serve an older version of an item** together with that version's genuinely signed share. Neither breaks confidentiality, and the owner's own reads have the same exposure.

Revoking a rule or a membership stops the server from serving the ciphertext and from delivering new keys, and the rotation it calls for means the key the client kept opens nothing the server holds. Rotation re-encrypts the same value, though. Whatever the client read or copied while it had access stays known to it, so if that matters, store a new value, such as a changed password.

Passphrase-sealed items aren't shared: readers need the passphrase. Resident files can't be shared through the server either, since their ciphertext is only on the owner's disk.

#### Syncing

`bbk sync` does, in one pass, everything a client does to keep in step with the server:

1. It publishes the profile's share identity, so others can send it keys. Run by hand, it publishes the identity again, in case the server lost it.
2. It rotates the keys due on items the profile sealed.
3. It sends the keys other clients asked for, to those whose share identity the user trusted (see [Sharing an external item's key](#sharing-an-external-items-key)).

It also lists the passphrase changes that only their owner can make. Run by hand, it shows what it found and asks before acting. `--dry-run` only shows it, and `--to CLIENT` sends only that client's keys. Checks added later join the same pass.

Run by hand at a terminal, without `--yes`, it also asks about each recipient whose identity the user hasn't trusted yet. It shows the client's name and the identity's full fingerprint, and asks whether the fingerprint matches the one its owner read out. The default is no. A yes trusts that identity from then on, as `bbk share trust` does, and sends the key. With `--yes`, or with no terminal, it doesn't ask. Instead, it leaves those requests pending, prints whose they are, their fingerprints, and the `bbk share trust` command for each, and sends the rest. If it found work but could neither rotate nor send any of it, it exits with an error, so a script notices.

A pass can also run on its own, in two ways. Both act without asking, so each is off until it's turned on for a profile. Neither trusts a new identity: they send keys only to recipients the user has already trusted. Any other request waits, and the pass reports it with the `bbk share trust` command to run.

- **After your commands.** With `bbk sync --auto on`, a command that opens the profile is followed by a pass if the last one ran at least the interval ago. The interval is `--every`, by default `1m`, and `0` means after every command. Unlocking the profile or logging in to it starts a pass whatever the interval. The pass prints only what it did, and repeats what needs you only when that changes. It never changes how the command ends. The setting is kept in `~/.bbk/sync/<profile>.json`, which holds nothing secret.
- **While you're away.** `bbk sync --watch` runs a pass every `--every` until it's stopped. It opens the profile once, prompting if it has to, and keeps it open in memory for as long as it runs, so run it only where you'd leave the profile unlocked. On Linux it turns off core dumps first. While the profile is unlocked, it also picks up a new login to it. To start the watcher on its own, at boot or login, the service needs `$BLACKBOOK_PASSPHRASE`, and that puts the passphrase wherever the service manager keeps its environment.

Only one pass runs at a time for a profile. It holds `~/.bbk/sync/<profile>.lock`, so a watcher and your commands never make the same rotation twice. A rotation that needs an MFA code waits for `bbk --mfa CODE sync`, which takes a new code for each such rotation. After the first one refused for MFA, the pass tries no more rotations, since a code works once and each further read could use up K-of-N approvals. A rotation that needs K-of-N approval waits for an advance grant. One whose K-of-N policy its sealer can never meet is listed as blocked and isn't tried: the sealer's own approval doesn't count, so that's a policy with fewer than K other active signatories. The owner stores the item again with a policy they can meet.

### Managed keys and the crypto toolkit

A managed key is a named row in a domain with one or more **versions**. Each version's 32 bytes of material are sealed with AES-256-GCM under a KEK derived from the master key (`file/dek-kek/v1` with the info tag `managed-keys/v1`), with the key's id and version number as associated data, so material copied between rows or versions in the database fails to decrypt rather than working silently. The key's name is column-encrypted and HMAC-indexed like every other identifier; only Ed25519 public keys are stored in the clear. Material is generated server-side (or imported once) and is never returned by any endpoint.

Output from a managed key is tagged with the version that made it (`bbk:v3:…`), so `rotate` adds a version for new output while every older version keeps decrypting and verifying. Every operation passes the usual gates (mTLS + token, domain membership, the ACL on the key name, optional MFA) and writes an audit row. With `-k`, `crypto encrypt` uses envelope encryption: the server issues a one-time data key wrapped under the managed key, the CLI encrypts locally, and only the wrapped 32-byte data key is ever sent back for decryption.

| Prefix | What it is |
|---|---|
| `bbk:v<N>:` | Ciphertext, signature, or MAC from managed-key version N (`base64(nonce ‖ ct ‖ tag)` for ciphertext). |
| `bbkd1:` | Envelope: the managed-key-wrapped data key plus the locally sealed payload. |
| `bbkx1:` | Passphrase envelope: `Argon2id(passphrase, salt)` → AES-256-GCM (same format as the MCP `bbk_encrypt` tool). |
| `bbkc1:` | Profile envelope: an HKDF-SHA256 subkey of your client master key → AES-256-GCM. |
| `bbkk1:` | Raw-key envelope: standard AES-256-GCM, `nonce(12) ‖ ct ‖ tag`, openable by any AES-GCM library. |

Tokens are standard compact JWTs: `EdDSA` (Ed25519, RFC 8037) or `HS256`, with `kid` set to `<key>:v<N>`. `iat`, `exp`, and `jti` are always set by the issuer and can't be overridden by caller claims. Verification accepts only the algorithm that matches the key (never `none`), and checks `exp` / `nbf` with 60 seconds of clock-skew allowance plus the audience when one is given. A token without `exp` is refused. So that a right to sign isn't a way around the issuer's rules, a managed key's `sign` and `hmac` refuse the input of a token's signature. Ed25519 verification uses strict mode, which rejects malleable signatures and small-order keys. Password hashes are Argon2id PHC strings (64 MiB, t=3, p=1). See [`src/crypto_ops.rs`](https://github.com/brian-summers/blackbook/blob/main/src/crypto_ops.rs).

### Architecture and data model

The server authenticates each connection's client certificate (Common Name + fingerprint) and bearer token, resolves the target domain and checks membership, evaluates permission rules (admin? domain-admin? a direct or group rule that's in-window and under its use cap?), enforces per-resource policy flags and K-of-N approvals, and audits every operation, denial, approval, and admin action. It stores encrypted rows in PostgreSQL and encrypted file blobs on the data volume.

<details markdown>
<summary>Full data model (click to expand)</summary>

| Table | Holds |
|---|---|
| `blackbook_domains` | namespaces + groups (`name_enc`, `name_id`, `description_enc`) |
| `blackbook_domain_members` | (domain, client, role-in-domain) |
| `blackbook_clients` | identities: `name_enc` + `name_id` + `token_hash` + `cert_fingerprint` + `role` + `totp_secret_enc` (verified) + `totp_pending_enc` (awaiting `mfa verify`) + `totp_last_step` (no code reuse) + `expires_at` |
| `blackbook_acl` | permission rules: subject (client or group) + `pattern_enc` + action bits + `expires_at`/`not_before`/`max_uses`/`use_count` |
| `blackbook_secrets` | encrypted secrets + `name_id` + `flags` + `read_count` + `access_policy` + `exhausted_at` + optional external envelope, its `sealed_by` and `key_id` |
| `blackbook_pages` | file metadata + `wrapped_dek` + flags + external/resident key material, `sealed_by` and `key_id` |
| `blackbook_share_identities` | each client's published share identity (public keys) + the certificate signature binding it |
| `blackbook_share_requests` | a client asking for an external item's current key, routed to its sealer |
| `blackbook_key_shares` | a key encrypted to its recipient, waiting to be collected (`share_enc`, sealed again at rest) |
| `blackbook_share_holders` | who received which key of an item, so a new value's key reaches them |
| `blackbook_key_rotations` | an item whose key (or passphrase) must be rotated because who may read it changed: the key to retire, and the client ids that gained or lost access |
| `blackbook_contents` | references to encrypted blobs on the data volume |
| `blackbook_access_requests` | K-of-N requests: signatories + approvers + `consumed_at` |
| `blackbook_access_grants` | advance (pre-)approvals |
| `blackbook_audit` | append-only event log with a `prev_hash`/`row_hash` tamper-evidence chain |
| `blackbook_audit_anchors` | where the live audit chain resumes after a prune: the last archived id, the chain value there, the archive file, and a MAC over them |
| `blackbook_schema_migrations` | applied schema migrations |

Permission action bits: `create=1, read=2, update=4, delete=8`.

</details>

For the full cryptographic details, the persistence design, and the exact envelope formats, read the source — it's heavily commented. Deployment and operations (backups, hardening, scaling, Postgres TLS) live in the [deployment guide](https://brian-summers.github.io/blackbook/deployment/).

<!-- --8<-- [end:architecture] -->

---

## Configuration

<!-- --8<-- [start:configuration] -->

| Env var | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | yes (server) | PostgreSQL connection string. |
| `PGPASSWORD` | no | Database password, used when `DATABASE_URL` carries none. The bundled `docker-compose.yml` passes it this way so a password containing `/`, `+`, `@`, etc. needs no URL-encoding. |
| `BLACKBOOK_DATA_DIR` | no | Where the master key, CA, server certificate (their private keys sealed under the master key) and, until the admin's first login, the admin bundle live (default `/opt/blackbook/data`). |
| `BLACKBOOK_SERVER_SANS` | no | Extra hostnames for the auto-minted server certificate. |
| `BLACKBOOK_PUBLIC_URL` | no | Server address written into the first-run admin bundle (default `https://127.0.0.1:8443`). Set it to how clients reach the server, e.g. `https://vault.example.com:8443`, so `bbk login` needs no `-s`. |
| **`BLACKBOOK_MASTER_KEYFILE`** | one provider **required** | Path to a keyfile (kept off the data volume). A random data key is generated once and stored only *wrapped* under `SHA3-256(keyfile)`. |
| **`BLACKBOOK_MASTER_PASSPHRASE`** / `…_FILE` | one provider **required**, ≥16 chars | Alternative: a passphrase. The data key is `Argon2id(passphrase, salt)`; only the salt is persisted. Prefer the `_FILE` form. |
| `BLACKBOOK_NET_RATE_PER_SEC` / `BLACKBOOK_NET_BURST` | no | Per-client rate-limit tuning (`0` disables). Defaults: 100/s sustained, 200 burst. |
| `BLACKBOOK_REQUIRE_MFA` | no | Who must set up two-factor before doing anything else: `privileged` (the default: global admins, and admins of any domain but their own), `admins` (global admins), `everyone`, or `none`. `bbk mfa require` and `bbk mfa exempt` add rules to it. |
| `RUST_LOG` | no | Log filter, `info` when unset (use `info`/`warn`/`error` in production; `warn` turns off the request log). `bbk -L LEVEL` overrides it for that run. Libraries other than Blackbook itself never log above `info`. The logs hold no names, tokens, or key material; see "Metadata in logs" under [the layered defense](https://brian-summers.github.io/blackbook/security/architecture/#the-layered-defense). |

> **The master data key is never stored raw.** The server requires exactly one provider (keyfile *or* passphrase) and **refuses to start** without one. Losing the provider, or the data volume, makes the data unrecoverable, and the CA too, since its private key is sealed under the master key — back the provider up **separately** from the volume.

Database hardening (mutual TLS to PostgreSQL, a least-privilege application role, loaded config) is set up by the scripts in `scripts/` and documented in the [deployment guide](https://brian-summers.github.io/blackbook/deployment/). Copy `.env.example` to `.env` and change every password before first boot.

The CLI reads a few variables of its own:

| Env var | Purpose |
|---|---|
| `BLACKBOOK_PASSPHRASE` | The profile passphrase, for scripts, instead of a prompt or `bbk unlock`. |
| `BLACKBOOK_PROFILE` / `BLACKBOOK_DOMAIN` | Default profile / domain; the same as `-P` / `-D`. |
| `BLACKBOOK_NO_PROMPT` | Fail instead of prompting for a passphrase. |
| `BLACKBOOK_LOOPBACK_SERVER` | A `host[:port]` to connect to whenever a profile's server is a loopback address (`127.0.0.1`, `::1`, `localhost`). It's for running the CLI in a container next to a local server, where loopback means the container itself; `scripts/bbk` sets it for you. The server is still verified against the profile's pinned CA, so its certificate must cover that host. |

<!-- --8<-- [end:configuration] -->

---

## Known limitations / future work

<!-- --8<-- [start:limitations] -->

- **True client-side Shamir shares.** Today's K-of-N approval is server-mediated: the server enforces the policy while the data key stays whole. Splitting the key into per-signatory client-encrypted shares — so the *server itself* can't reconstruct it — is the next defense-in-depth step, and the one remaining item from the original roadmap.
- **Post-quantum protection covers confidentiality, not yet signatures.** Traffic between the CLI and the server uses a hybrid ML-KEM key exchange, and data at rest is AES-256, which quantum computers don't meaningfully weaken. Still classical:
    - Certificates and signatures (ECDSA P-256, Ed25519), including the signatures on key shares and share identities. A quantum computer could forge these once it exists, but that wouldn't decrypt traffic recorded earlier. Key shares themselves are encrypted with ML-KEM-768 as well as X25519.
    - The end-to-end layer inside tunnels (X25519). Both hops to the server are post-quantum TLS, so only the relaying server itself could record that layer for later decryption.
    - The server's link to PostgreSQL (TLS 1.3), because PostgreSQL 16 only negotiates P-256. PostgreSQL 18 on OpenSSL 3.5+ with `ssl_groups = 'X25519MLKEM768'` negotiates `X25519MLKEM768`, which Blackbook already offers first; moving to it is planned.
- **Key sharing doesn't cover everything external.**
    - Resident files can't be shared yet, because their ciphertext is only on the owner's disk. Sending it over an end-to-end tunnel while both clients are online is the planned next step.
    - Receiving a key is trust-on-first-use. A reader pins a sealer's identity when it first receives a key from it, without asking, so until then the server could substitute an identity of its own and have the reader read a value of its choosing. Sending isn't: a key goes only to an identity the sender's user trusted (`bbk share trust`, or a yes in `bbk sync` run by hand), so the protection rests on that user really checking the fingerprint with its owner. Unattended syncs and the sending that follows a store send nothing to a new recipient until then.
    - A received key is held only in one profile's local store. If that store is lost, or another profile is used, the key is asked for again.
    - Rotation waits for the sealer. The server makes it due and stops the old key from going any further, but only the sealer's client can re-encrypt the item: at its next `bbk sync`, by hand, after a command with auto sync on, or from a watcher, or at its next grant or revocation. Until then, a client that lost access still holds a key that opens the stored ciphertext, though the server no longer serves that ciphertext to it.
- **Audit verification cost is linear** in the number of *live* rows. Archival bounds that set, but a single `audit --verify` still recomputes the whole live chain; the head checkpoint records where the log ended, it doesn't let verification skip what came before.
- **The audit log's tamper evidence has limits.** The role the server connects to the database as can add entries but not change or delete them, on a database set up with the bundled scripts (one from 0.5.1 or older needs [one command](https://brian-summers.github.io/blackbook/deployment/#audit-log-integrity)). The database's superuser still can, and it shows, except for entries deleted within about 2 seconds of being written if the server is also killed before it next takes a checkpoint. The checkpoint lives on the server's data volume: someone who can also write that volume can swap it for an older copy, which the running server notices but a restarted one doesn't. Copying the checkpoint off the host is planned.

<!-- --8<-- [end:limitations] -->

---

## Project layout

<!-- --8<-- [start:layout] -->

```
src/
├── main.rs            ─ CLI, entrypoint, schema bootstrap
├── server.rs          ─ HTTPS + mTLS server, all endpoints
├── client.rs          ─ HTTP client, rustls config, session file
├── auth.rs            ─ request authentication, permission checks, audit, MFA
├── credstore.rs       ─ encrypted-at-rest credential profiles, the unlock cache
├── unlock_agent.rs    ─ the process that holds an unlocked key in memory (Unix)
├── persistence.rs     ─ master-key provider, DEK + rekey, sealed TLS keys, first-run bundle
├── tls.rs             ─ CA + certificate issuance
├── blackbook_core.rs  ─ key hierarchy, AES-GCM envelopes, KDFs
├── crypto_ops.rs      ─ crypto toolkit primitives + byte formats (shared)
├── keys_api.rs        ─ managed-key endpoints (encrypt/sign/HMAC/tokens)
├── crypto_cli.rs      ─ `bbk key` / `bbk crypto` commands
├── mcp.rs             ─ MCP server for AI agents
├── net_ratelimit.rs   ─ per-client rate limiter (anti-DoS)
├── audit_archive.rs   ─ encrypted, verifiable audit-log archives
├── audit_integrity.rs ─ audit anchors' MACs, the head checkpoint, the append-only trigger
├── share_crypto.rs    ─ key shares between clients: hybrid KEM, signatures, identities
├── share_api.rs       ─ key-share endpoints and the hooks in store, read and grant
├── share_cli.rs       ─ local key store, sending and receiving keys, `bbk share`
├── sync_cli.rs        ─ `bbk sync`: by hand, kept running, or after other commands
├── presentation.rs    ─ fingerprint rendering (display only)
├── webui.rs (+webui/) ─ local browser console that re-invokes the CLI
└── tunnel_*.rs        ─ end-to-end-encrypted client-to-client tunnels
```

<!-- --8<-- [end:layout] -->

---

## Contributing & security

Contributions are welcome and held to a high bar — see [CONTRIBUTING.md](CONTRIBUTING.md). If you believe you've found a vulnerability, **please do not open a public issue**; follow [SECURITY.md](SECURITY.md) for private disclosure.

## License

Blackbook is licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`); see [LICENSE](LICENSE). Because it's designed to run as a network service, the AGPL's network-use clause applies: if you offer a modified Blackbook to users over a network, you must offer them its source.
