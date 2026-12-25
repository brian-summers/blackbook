# Blackbook Docker Deployment Guide

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Quick Start](#quick-start)
4. [Configuration](#configuration)
5. [SSL/TLS Setup](#ssltls-setup)
6. [Security](#security)
7. [Operations](#operations)
8. [Troubleshooting](#troubleshooting)
9. [Production Deployment](#production-deployment)

---

## Overview

The Blackbook Docker setup provides a secure, production-ready deployment of the cryptographic application with:

- **Isolated Services**: PostgreSQL database and Blackbook application in separate containers
- **Network Security**: Internal-only database access, HTTPS for application access
- **Unprivileged Users**: Both database and application run as non-root users
- **Resource Limits**: CPU and memory constraints for stability
- **Health Checks**: Automatic availability monitoring
- **Audit Logging**: Comprehensive database and application logging
- **Data Persistence**: Docker volumes for database durability

**Key Files**:

- `Dockerfile` - Multi-stage build (build + runtime)
- `docker-compose.yml` - Service orchestration and networking
- `config/postgres.conf` - PostgreSQL config (SSL, SCRAM, logging), loaded via `-c config_file`
- `config/pg_hba.conf` - Postgres auth rules (TLS-only, SCRAM; rejects plaintext)
- `config/blackbook.env` - Example env vars (copy to `./.env`)
- `scripts/01-blackbook-roles.sh` - Creates the least-privilege `blackbook_app` role on first boot
- `scripts/02-blackbook-audit-owner.sh` - Gives the audit tables an owner of their own, so `blackbook_app` can only append to the audit log
- `scripts/postgres-entrypoint.sh` - Installs Postgres TLS certs with correct perms
- `scripts/generate-postgres-certs.sh` - Generates the Postgres CA + server cert (run once)
- `scripts/generate-certificates.{sh,ps1}` - *Optional* certs for a reverse proxy only; the
  Blackbook **API** server auto-mints its own CA + cert (no manual step needed)

---

## Architecture

### Network Topology

```
┌─────────────────────────────────────────────────────────┐
│                   Host Machine                          │
│  ┌──────────────────────────────────────────────────┐   │
│  │        Docker Network: blackbook_network        │   │
│  │          (172.25.0.0/16, isolated)              │   │
│  │                                                  │   │
│  │  ┌──────────────────┐   ┌─────────────────────┐ │   │
│  │  │   PostgreSQL     │   │   Blackbook App     │ │   │
│  │  │   Container      │◄──┤   Container         │ │   │
│  │  │                  │   │                     │ │   │
│  │  │  :5432 (internal)│   │  :8443 (local HTTPS)├─┼───┼─► localhost:8443
│  │  │  unprivileged    │   │  unprivileged       │ │   │
│  │  │  user:999        │   │  user:1000          │ │   │
│  │  └──────────────────┘   └─────────────────────┘ │   │
│  │                                                  │   │
│  │  Data Volumes:                                   │   │
│  │  - blackbook_db_data (PostgreSQL)                │   │
│  │  - blackbook_data (master key, CA, certs, DEK)   │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

### User Privileges

| Component | User | UID | Shell | Permissions |
|-----------|------|-----|-------|-------------|
| PostgreSQL | `postgres` | 999 | `/bin/false` | Read/Write DB only |
| Blackbook | `blackbook` | 1000 | `/usr/sbin/nologin` | Read/Write app only |
| Host | varies | varies | varies | Full access |

### Database Access Control

| User | Type | Scope | Privileges | Purpose |
|------|------|-------|------------|---------|
| `blackbook_admin` | Superuser | cluster | Super | Init / break-glass only — **not** used by the app |
| `blackbook_app` | Login role | own `blackbook_*` objects in the one DB | USAGE+CREATE on `public`; owns its tables. **No** createrole/createdb/replication/bypassrls | The application (connects over TLS) |
| `blackbook_backup` | Login role | `public` tables | SELECT only (optional, if `BACKUP_PASSWORD` set) | Read-only backups |
| `postgres` | System | system | Super | Database system |

---

## Quick Start

### Prerequisites

- Docker: >= 20.10
- Docker Compose: >= 2.0
- OpenSSL: for certificate generation
- Disk Space: >= 1GB for database + images
- Memory: >= 1GB available

### 1. Generate SSL/TLS Certificates

**Linux/macOS**:
```bash
# Make script executable
chmod +x scripts/generate-certificates.sh

# Generate certificates (self-signed for development)
./scripts/generate-certificates.sh

# Certificates created in: .certs/
```

**Windows (PowerShell)**:
```powershell
# Generate certificates
.\scripts\generate-certificates.ps1 -CertDir ".\.certs" -CertName "server"

# Certificates created in: .\.certs\
```

### 2. Configure Environment

```bash
# Copy configuration template
cp config/blackbook.env .env

# Edit .env with your settings
nano .env
```

**Important changes**:

- `DB_ADMIN_PASSWORD` - Change to strong password
- `DB_PASSWORD` - Change to strong password
- `BACKUP_PASSWORD` - Change to strong password
- `RUST_LOG` - Set to `info` for production

### 3. Build and Start Services

```bash
# Build Docker image
docker-compose build

# Start all services (creates and runs containers)
docker-compose up -d

# View service status
docker-compose ps

# View logs
docker-compose logs -f

# Stop services
docker-compose stop

# Start services again
docker-compose start

# Remove all containers
docker-compose down

# Remove all data (WARNING: deletes database)
docker-compose down -v
```

#### Or run a published image instead of building

Each release is published as `ghcr.io/brian-summers/blackbook:<version>`, for
`linux/amd64` and `linux/arm64`. To use it, put the release's digest (from its
release notes) in a `docker-compose.override.yml` next to `docker-compose.yml`:

```yaml
services:
  blackbook:
    image: ghcr.io/brian-summers/blackbook@sha256:<digest>
    pull_policy: always
```

Verify the image before the first start (see
[Verifying a release image](https://brian-summers.github.io/blackbook/security/policy/#verifying-a-release-image)),
then `docker compose up -d` pulls it rather than building:

```bash
gh attestation verify oci://ghcr.io/brian-summers/blackbook@sha256:<digest> --repo brian-summers/blackbook
```

### 4. Verify Services

```bash
# Check service health
docker-compose ps
# Both postgres and blackbook should show "healthy"

# Check logs
docker-compose logs postgres
docker-compose logs blackbook

# Test database connection
docker-compose exec postgres psql -U blackbook_admin -d blackbook -c "SELECT version();"

# Test application health (the /health endpoint is unauthenticated — no cert needed).
# The server accepts only post-quantum key exchange, so curl must be built on
# OpenSSL 3.5 or later; Windows' own curl.exe (Schannel) can't connect.
curl --curves X25519MLKEM768 --cacert ca.crt https://localhost:8443/health
```

---

## Configuration

### Environment Variables

**File**: `config/blackbook.env`

Expected variables:

- `DB_ADMIN_PASSWORD` - PostgreSQL admin password
- `DB_PASSWORD` - Application database password
- `BACKUP_PASSWORD` - Backup user password
- `RUST_LOG` - Logging level (debug, info, warn, error)
- `BLACKBOOK_HTTPS_PORT` - HTTPS listen port (default: 8443)

### PostgreSQL Configuration

**File**: `config/postgres.conf`

Key settings:

- **Security**: SCRAM-SHA-256 password hashing, TLS 1.3 only (key exchange P-256: PostgreSQL 16 can't do post-quantum), connection logging
- **Logging**: connections, schema changes, errors and statements slower than 250 ms, never their parameter values (see [Audit Logging](#audit-logging))
- **Performance**: Tuned for 1GB shared buffers
- **WAL**: Write-Ahead Logging enabled for recovery

To customize:

1. Edit `config/postgres.conf`
2. Restart PostgreSQL: `docker-compose restart postgres`

### Database Initialization

**File**: `scripts/01-blackbook-roles.sh` (runs once, on a fresh data volume)

This shell hook creates the least-privilege `blackbook_app` login role (and, if
`BACKUP_PASSWORD` is set, a read-only `blackbook_backup` role), grants the app
`USAGE`+`CREATE` on `public`, and revokes `CONNECT` from `PUBLIC`. A second hook,
`scripts/02-blackbook-audit-owner.sh`, creates the two audit tables with an owner
of their own ([why](#audit-log-integrity)). The Blackbook server then creates its
other `blackbook_*` tables at startup — **as `blackbook_app`, which owns them** —
via idempotent `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE …
ADD COLUMN IF NOT EXISTS` statements in `main.rs`.

To add custom bootstrap SQL: drop another `NN-name.sh`/`.sql` into `scripts/` and
mount it into `/docker-entrypoint-initdb.d/`. Verify the schema/ownership with:
`docker compose exec postgres psql -U blackbook_admin -d blackbook -c "\dt"`.

---

## SSL/TLS Setup

### How Blackbook manages its own certificates

Blackbook is a self-contained PKI. On first boot it generates a fresh CA and signs its own server certificate using rcgen; both are written into the `blackbook_data` volume. **No external certificate is required for the Blackbook server itself.** Clients authenticate using certs issued by that same CA.

The certificates (`ca.crt`, `server.crt`) are public and stored as plain PEM. The private keys are not: they're stored as `ca.key.sealed` and `server.key.sealed`, AES-256-GCM under a key derived from the master key, so the server loads them only after the master key provider has unlocked the master key, and it hands the server key to OpenSSL from memory. A volume from an older version, with plaintext `ca.key` and `server.key`, is converted at the first start: the server writes and checks the sealed copy before it overwrites the plaintext, so an interruption at any point leaves a volume that starts. `ca.key` and `server.key` then hold only a tombstone, a short note that isn't a key, so an older Blackbook started on the volume refuses to start instead of generating a new CA over the one your clients trust. Don't delete them.

At every start the server also checks that `ca.crt` is a single certificate for the CA's key, and that `server.crt` is the server key's certificate, signed by that CA, and refuses to start if not. It generates a CA only on an empty volume: with `ca.crt` present and no key, it refuses rather than replace the CA every client trusts.

The server certificate is valid for a year. The server issues itself a new one, from the same CA, when it starts with less than half of that left. Clients don't notice, since they trust the CA and not the certificate; but restart the server at least every six months, as updates will.

To retrieve the CA certificate for use by the CLI:
```bash
docker cp blackbook-app:/opt/blackbook/data/ca.crt .
```

### Replacing the CA

Whoever has the CA's private key can pose as the server to every client, and collect what they send. Replace the CA if a copy of the key may have leaked. The likely one is **a backup of the data volume from Blackbook 0.4.1 or older**, which kept the key in plaintext; upgrading sealed the key, but didn't change it, so those backups stay dangerous until you do this. A backup made since then counts too if the master key provider leaked with it.

Everyone who uses the server needs a new bundle, so pick a time:

1. **Replace it**, where the server runs. This prints the new bundle of the admin `admin` (or `--admin NAME`) and keeps no copy; the fingerprint and the next steps go to the terminal:
   ```bash
   docker compose exec -T blackbook /opt/blackbook/bin/bbk rotate-ca --yes > admin-bundle.json
   docker compose restart blackbook
   ```
2. **Log in as the admin** with the new bundle and the new CA's fingerprint:
   ```bash
   bbk login admin-bundle.json --new-ca FINGERPRINT
   ```
3. **Issue everyone else's**: `bbk client rotate NAME -o NAME.json` for each (with `--mfa CODE`). Send each person the bundle, and the fingerprint some other way, such as by phone. They log in the same way. Their profile keeps its URL and its client master key, so their client-side-encrypted items still open.

`--new-ca` is there so that a forged bundle can't do this: without the right fingerprint, `bbk` refuses to move a profile to another CA. Issuing every bundle again isn't only a formality, either. Someone who had the key may have seen the tokens clients sent.

Until the server restarts, it goes on with the old CA. If `rotate-ca` is interrupted, run it again: it either hasn't changed anything, or finishes what it began and starts over.

### Optional: reverse-proxy certificates

If you place an nginx or other TLS-terminating proxy in front of Blackbook you can generate self-signed development certs with the included scripts:

```bash
# Linux/macOS
./scripts/generate-certificates.sh   # writes to .certs/

# Windows PowerShell
.\scripts\generate-certificates.ps1 -CertDir ".\.certs" -CertName "server"
```

Creates:

- `.certs/server.crt` — Certificate (public key), valid for `blackbook.local`, `localhost`, and `127.0.0.1`
- `.certs/server.key` — Private key (keep secure, mode 0600)

Both scripts carry their own OpenSSL config, so they work with any OpenSSL build, including Windows builds (such as the one bundled with Strawberry Perl) whose default `openssl.cnf` is missing. To serve other names, edit `subjectAltName` in the script.

The Blackbook server and `bbk` both accept only the post-quantum `X25519MLKEM768` key exchange, so a proxy in front of the server must support it on both sides, towards clients and towards the server (nginx or HAProxy built on OpenSSL 3.5 or later offer it by default). The same goes for a load balancer or monitor that opens TLS to the server itself, for instance to check `/health`; one that passes TCP through untouched needs nothing.

A proxy that terminates TLS sees every request URL, and the URLs carry item, key, client and domain names (`/api/v1/files/{name}`, `?domain=`). Blackbook's own request log leaves them out; make the proxy's access log leave them out too, or turn it off. Key material never travels in a URL.

For production reverse-proxy certs obtain them from a trusted CA (DigiCert, Let's Encrypt, your organisation's CA). The Blackbook server itself will continue to use its own internal CA regardless of what the proxy presents to external clients.

---

## Security

### Network Security

**Current Setup**:

- ✅ PostgreSQL not exposed to host (no port mapping)
- ✅ PostgreSQL only accessible from Blackbook container
- ✅ Blackbook accessible on localhost:8443 only (127.0.0.1)
- ✅ Encrypted communication via HTTPS
- ✅ Isolated Docker network (172.25.0.0/16)

**Accessing from Remote Host**:
```bash
# SSH tunnel (recommended)
ssh -L 8443:localhost:8443 user@host

# Then access via: https://localhost:8443

# Or update docker-compose.yml ports:
# ports:
#   - "8443:8443"  # Caution: exposes to all interfaces
```

### User Privilege Separation

**PostgreSQL**:

- Runs as `postgres` user (UID 999)
- Cannot execute system commands
- Limited to database operations only
- Cannot modify Docker configuration

**Blackbook**:

- Runs as `blackbook` user (UID 1000)
- Cannot read private keys (owned by system)
- Cannot modify database schema
- Cannot execute arbitrary commands

### Password Security

**Development Defaults** (in `config/blackbook.env`):
```
DB_ADMIN_PASSWORD=secure_default_password_change_me_in_production
DB_PASSWORD=secure_default_password_change_me_in_production
```

**Generate Strong Passwords**:
```bash
# Linux/macOS
openssl rand -base64 32

# Windows PowerShell
[Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((New-Guid).ToString())) | Select-Object -First 1 -ExpandProperty 0
```

**Update Passwords**:

1. Generate new password
2. Update `.env` file
3. Restart containers: `docker-compose restart`
4. Verify: `docker-compose logs postgres`

### Capability Dropping

Blackbook container drops all Linux capabilities except `NET_BIND_SERVICE`:
```yaml
cap_drop:
  - ALL
cap_add:
  - NET_BIND_SERVICE  # Required for port 8443
```

This prevents:

- ✅ Container breakout
- ✅ System command execution
- ✅ Network sniffing
- ✅ File system access beyond Docker volumes

### Read-Only Filesystem

Blackbook container uses read-only root filesystem:
```yaml
read_only: true
tmpfs:
  - /tmp
  - /run
```

This prevents:

- ✅ Malicious file creation
- ✅ Configuration changes
- ✅ Persistence of attacks
- ✅ Unauthorized modifications

### Audit Logging

Blackbook's audit trail is its hash-chained audit table (`bbk audit`, `bbk audit --verify`). The container logs are operational, and carry no secret metadata:

- **Blackbook** logs each request as one line: the method, the route pattern it matched, the status and the duration, such as `PUT /api/v1/files/{name} 200 4.2ms`. A request that matches no route shows `<unmatched>`. It never logs the path, the query string, a header, the peer address or a body, so no item, key, client or domain name, token or key material reaches the log. Its other lines (startup, `delete_on_read` and `max_reads` events, errors) refer to items by opaque id.
- **PostgreSQL** logs connections, schema changes, errors and statements slower than 250 ms, never their parameter values (`log_parameter_max_length = 0` in `config/postgres.conf`).

```bash
# View PostgreSQL logs
docker-compose logs postgres | grep LOG

# View application logs
docker-compose logs blackbook
```

`RUST_LOG` sets Blackbook's level, `info` by default; `warn` drops the request lines. Raising it to `debug` or `trace` raises only Blackbook's own logs: the HTTP, TLS and web-framework libraries never log above `info`, because at debug level they print URLs, headers and frames.

> **Logs from a server older than 0.5.0 are sensitive.** Such a server logged each request line in full, so its logs hold item, key, client and domain names and, for every resident file uploaded to it, the server's half of the file's split key. Restrict and expire those logs (including copies in aggregators and backups), and rotate the resident files uploaded before the upgrade: see [Logs from older servers](https://brian-summers.github.io/blackbook/security/policy/#logs-from-older-servers).

Log storage:

- PostgreSQL: stderr (Docker logs; `logging_collector` is off)
- Blackbook: stderr (Docker logs)

For persistent logs:
```bash
# Collect logs to file
docker-compose logs > blackbook.log

# Or configure log driver in docker-compose.yml
```

### Audit Log Integrity

Blackbook's own audit log (`bbk audit`) lives in the `blackbook_audit` table. `bbk audit --verify` exits non-zero and names the first problem if the log was tampered with. It checks three things:

1. **The hash chain.** Each entry's keyed hash covers the entry before it, so an edited, deleted or reordered entry breaks the chain.
2. **The archive anchor.** After `bbk audit --archive --prune`, the live chain resumes from an anchor row in `blackbook_audit_anchors`. The anchor carries a MAC under a key derived from the master key, and the first live entry must come after it and continue its chain. A forged anchor, or one hiding a deleted prefix, fails.
3. **The head checkpoint.** The server keeps the newest entry it has seen (id, hash, the number of live entries, the anchor, the time) in `audit-head.json` in its data directory (`/opt/blackbook/data`), MAC'd, mode `0600`, written atomically. It follows each new entry within about 2 seconds (longer on a log so large that counting it takes a while), moves once more when the server stops and after each verify, and never goes backwards. Verification fails if that entry is gone or changed, if fewer entries precede it than recorded, or if the anchor went backwards. That catches deleting the newest entries and emptying the table.

**Who can delete entries.** On a database set up with both init scripts, nobody the server's credentials could let in. The audit tables belong to `blackbook_audit_owner`, a role that can't log in and that `blackbook_app` isn't a member of. `blackbook_app`, the role the server connects as, can read the tables and insert entries. It can't update, delete or truncate them, choose an entry's id, or touch the tables' triggers. `bbk audit --archive --prune` deletes through the function `blackbook_audit_prune`, which belongs to the owner role and removes only a run of the oldest entries, never the newest, and records an anchor for it. Someone with `blackbook_app`'s password could call that function too, and destroy old entries, but not hide it: without the master key they can't give the anchor its MAC, so `--verify` fails from then on. The database superuser can still do anything, so keep `DB_ADMIN_PASSWORD` away from the server; what follows is how that shows.

**A database from 0.5.1 or older** has tables that `blackbook_app` owns, and the server says so at each start. Give them their owner once. The server can stay up, and running it again does no harm:

```bash
docker compose up -d postgres    # once, to mount the new script
docker compose exec postgres bash /docker-entrypoint-initdb.d/02-blackbook-audit-owner.sh
```

The script takes the superuser's password from `DB_ADMIN_PASSWORD`, as the container was started with it. If you changed the password in the database since, pass it: `docker compose exec -e PGPASSWORD=… postgres bash …`. Without Docker, run the script as a superuser of the cluster, with `POSTGRES_USER`, `POSTGRES_DB` and `DB_USER` set. Until then the server works as before, and its role could delete entries; the checks below notice that.

**What the server watches for.** A trigger on both tables refuses `UPDATE`, `DELETE` and `TRUNCATE`, except from the prune. Whoever owns the tables, or a superuser, can drop it or add a trigger of their own that deletes chosen rows the moment they're written. So:

- At startup, every minute, and at each verify or archive, the server inspects the catalog: any trigger on the audit tables other than its own (or its own disabled or altered), any rule, any row-level security policy, or row-level security switched on, is reported.
- Within seconds of writing entries, it checks that they're still there (entries a prune archived excepted). Every entry it writes is confirmed stored (`INSERT … RETURNING`), so a trigger that drops inserts outright is caught as well.
- The head checkpoint catches deleted entries older than the checkpoint.

What it finds is logged as `AUDIT LOG TAMPERING DETECTED` and recorded in `audit-head.json`, under its MAC. From then on `--verify` fails and archiving refuses, across restarts, until someone deals with it as described below.

**What isn't detected:**

- If the server is killed rather than stopped (a crash, a power cut), entries from the last 2 seconds or so before it, deleted before it starts again.
- Someone who can write both the database as its superuser and the data volume can replace `audit-head.json` with an older copy. The running server notices a deleted or rolled-back checkpoint and reports it, but after a restart it starts from whatever file it finds.
- Gaps in the id sequence are reported (`--verify` prints them), not treated as tampering: PostgreSQL skips ids when an insert fails or rolls back, and up to 32 after a database crash, so a gap alone proves nothing. Compare them with the server's log.

**When the server logs `AUDIT LOG TAMPERING DETECTED`**, or `--verify` fails: keep `audit-head.json` and the database as they are, and investigate. The checkpoint is never overwritten while the database is behind it, and what the server found stays in it, so the evidence is there until you act. Once you've dealt with it, start a new checkpoint as after a database restore, next.

**After a deliberate database restore** (from a backup older than the checkpoint), verification will report the missing entries, correctly. Once you've accounted for them: stop the server, move `audit-head.json` aside (keep it), and start the server. It logs a warning and writes a new checkpoint from the database as it stands. Do the same if the checkpoint itself fails authentication. Back `audit-head.json` up with the rest of the data volume.

**Upgrading from a version whose anchors carried no MAC:** at a start with no `audit-head.json` (the first start of this version), the server authenticates each existing anchor from the archive file it names in `audit-archives/` and adds the MAC. An anchor whose archive file is missing or doesn't match stays unauthenticated. Then `--verify` fails, and no head checkpoint is written until it's resolved: the server logs `audit head checkpoint paused` every minute, and there's no `audit-head.json` to move aside. To resolve it, either:

- put the archive file back in `audit-archives/` and restart the server, which proves the anchor and starts checkpointing; or
- if the archive is lost, run `bbk audit --accept-anchor` as an admin. It MACs the latest anchor without proof, records that in the audit log, and checkpointing resumes at once. It refuses an anchor whose MAC is present but wrong, which is forgery rather than age, and one the live log doesn't continue from. Accepting means trusting that nothing before the anchor was deleted unrecorded.

**Run one server per data volume.** Servers that share a database each keep their own checkpoint; servers that share a data volume coordinate through `audit-head.json.lock`.

**Planned hardening, not implemented yet:** a copy of the head checkpoint off the host, for example sent to a log collector or kept by the CLI as the last head it verified, so that writing the data volume isn't enough to roll it back.

---

## Operations

### Monitoring

**Service Status**:
```bash
# Check if containers are running
docker-compose ps

# Check resource usage
docker stats

# Monitor in real-time
watch docker-compose ps
```

**Health Checks**:
```bash
# PostgreSQL health
docker-compose exec postgres pg_isready -U blackbook_admin

# Blackbook health
docker-compose exec blackbook /opt/blackbook/bin/bbk health

# Automatic health: checks run every 30 seconds
docker-compose logs | grep -i health
```

### Backup and Restore

**Backup Database**:
```bash
# Create backup
docker-compose exec postgres pg_dump -U blackbook_admin blackbook > backup_$(date +%Y%m%d_%H%M%S).sql

# Compressed backup
docker-compose exec postgres pg_dump -U blackbook_admin blackbook | gzip > backup_$(date +%Y%m%d_%H%M%S).sql.gz
```

**Restore Database**:
```bash
# Restore from backup
docker-compose exec -T postgres psql -U blackbook_admin blackbook < backup_20260316_120000.sql

# From compressed backup
gunzip < backup_20260316_120000.sql.gz | docker-compose exec -T postgres psql -U blackbook_admin blackbook
```

Restore into a database whose init scripts have run (a fresh volume runs them), since a dump doesn't hold roles. A dump from 0.5.1 or older gives the audit tables back to `blackbook_app`: run `02-blackbook-audit-owner.sh` again after it.

Restoring an older backup rolls the audit log back behind the server's head checkpoint, and `bbk audit --verify` will say so; see [Audit Log Integrity](#audit-log-integrity) for what to do.

**Backup Data Volume**:
```bash
# Create backup of volume
docker run --rm -v blackbook_db_data:/data -v $(pwd):/backup alpine tar czf /backup/db_backup.tar.gz /data

# Restore from backup
docker volume create blackbook_db_data_restored
docker run --rm -v blackbook_db_data_restored:/data -v $(pwd):/backup alpine tar xzf /backup/db_backup.tar.gz -C /data --strip-components=1
```

**Backup the Blackbook data volume** (`blackbook_data`, mounted at `/opt/blackbook/data`; Compose prefixes the project name, so check `docker volume ls`):
```bash
docker run --rm -v blackbook_data:/data -v $(pwd):/backup alpine tar czf /backup/blackbook_data.tar.gz -C /data .
```

It holds `dek.meta` (the data-encryption key, only wrapped or as a salt), `master.bbkey` (the master key, encrypted under that data key), `ca.crt` and `server.crt` (public), `ca.key.sealed` and `server.key.sealed` (their private keys, sealed under the master key), and `contents/` (encrypted file blobs). None of it opens without the master key provider, which is why the provider lives off the volume. Back the provider up too, but **separately**: a backup that holds both is as good as plaintext.

The first-run `admin-bundle.json` (a live admin login) is on the volume only until the admin first logs in; the server then deletes it. A backup taken before that login holds it, so log in before the first backup runs.

**What a restore needs**: all three, from the same deployment and the same point in time:

1. the data volume,
2. the database dump (secrets, clients, permissions, audit log),
3. the master key provider in use when the backup was taken: the same keyfile (`secrets/master_keyfile`) or passphrase.

Without the provider the server refuses to start. It can't unwrap the master key, so it can't open the CA's private key either, and there's no other copy: you'd have to start over with a new volume, a new CA, and new credentials for every client. `rekey-dek` doesn't change what a backup needs beyond that: it re-wraps the master key under a new data key, and the sealed private keys depend only on the master key.

### Changing the keyfile or passphrase

`bbk rekey-dek` wraps the master key under a new keyfile (`--new-keyfile PATH`) or passphrase (`--new-passphrase-file PATH`), or anew under the same one. Run it with the server's own environment, which names the current one. The server may stay up. With the keyfile from the bundled `docker-compose.yml`:

```bash
# A new keyfile beside the old one, readable by the container (uid 1000)
openssl rand 32 > secrets/master_keyfile.new && chmod 600 secrets/master_keyfile.new

docker compose run --rm --no-deps \
  -v "$PWD/secrets/master_keyfile.new:/run/new_keyfile:ro" \
  blackbook rekey-dek --new-keyfile /run/new_keyfile

# Then swap them, before the server next starts
mv secrets/master_keyfile secrets/master_keyfile.old
mv secrets/master_keyfile.new secrets/master_keyfile
docker compose up -d --force-recreate blackbook
```

- **If it's interrupted**, nothing is lost. Either nothing has changed and the old keyfile still works, or the change is made and the next start finishes it with the new one. If the server says `wrong keyfile`, try the other.
- **Keep the old keyfile** as long as you keep backups of the data volume from before the change: only it opens them.
- **What it doesn't do:** the master key itself stays the same, since everything on the server is sealed under it. Someone who has the old keyfile *and* a copy of the volume from before the change can still get the master key. Destroy such copies if the keyfile leaked.

Restore the volume and the database together. The database records whose first-run bundle is on the volume and whether the admin has picked it up; a restored volume that still holds the bundle has it deleted at startup when the database says it was picked up, or that its credentials were revoked, rotated or have expired.

### Scaling

**Multiple Blackbook Instances** (with load balancer):
```yaml
services:
  blackbook:
    deploy:
      replicas: 3  # Run 3 instances

  # Add load balancer (nginx)
  nginx:
    image: nginx:latest
    ports:
      - "8443:8443"
    depends_on:
      - blackbook
```

### Upgrading to 0.5.0

0.5.0 fixes [vulnerabilities in every earlier version](https://brian-summers.github.io/blackbook/security/policy/#fixed-in-050), so upgrade soon. It changes how keys are stored on the data volume, and some commands now ask for more.

**On the server**

1. **Back up the data volume and the database, together.** That backup still holds the CA's private key in plaintext, and perhaps the first-run admin bundle: keep it as safe as the master key provider. The same goes for every earlier backup of the volume. If one may have got out, [replace the CA](#replacing-the-ca) after upgrading.
2. **Stop every older server** before starting a new one. Don't run mixed versions, not even during a rolling update: an older server ignores the fixes.
3. **Start the new version** and check `docker compose logs blackbook`. The first start seals `ca.key` and `server.key` and updates the database.
4. **Check the audit log** with `bbk audit --verify`. It now exits with status 1 if the log doesn't verify; older versions of `bbk` exit 0 even then, so update any monitoring that runs it.
5. **Treat the old server's logs as sensitive**, and upload resident files again: see [Logs from older servers](https://brian-summers.github.io/blackbook/security/policy/#logs-from-older-servers). `docker compose restart postgres` applies the new `config/postgres.conf`, which stops Postgres logging query parameters.

*Rolling back* means stopping the new server, restoring that backup (volume and database together), and starting the old version. An older version started on an upgraded volume refuses to start; it doesn't generate a new CA.

**On every machine that runs `bbk`**

Update `bbk` along with the server. An older one can still read and store secrets, but the server refuses its tunnel acceptors and its resident, client-side-encrypted and K-of-N file uploads. After that:

| If you use | What changes |
|---|---|
| **An admin account** | Anyone who administers the server, or a domain other than their own, must set up two-factor before they can do anything else: `bbk mfa enroll`, then `bbk mfa verify CODE`. Scripts that act as an admin need this first, then a fresh `--mfa CODE` for `client create`, `rotate` and `revoke`; better, give them a client of their own without admin rights, or exempt it with `bbk mfa exempt NAME`. `BLACKBOOK_REQUIRE_MFA=none` turns the requirement off. |
| **Two-factor** | An authenticator you added but never confirmed doesn't count any more. Confirm it with `bbk mfa verify CODE`, using the app you already have. Each code works once. Replacing an authenticator takes a code from the current one, or `bbk client mfa-reset NAME` from another admin. |
| **K-of-N approvals** | Requests opened before the upgrade release nothing: run the read again and have it approved again. You can't approve your own read, or pre-approve yourself. |
| **External items** | You can now share their keys with people who have a read rule (`bbk sync`). An item stored by an older `bbk` can be shared once its owner stores it again, e.g. with `bbk rekey NAME`. If you already shared keys using a build from `main`, confirm each recipient once: run `bbk sync` by hand, or `bbk share trust NAME FINGERPRINT`. |
| **Tunnels** | `bbk tunnel accept` needs `--from PEER` and `--allow HOST:PORT`. |
| **The web console** | Open the exact address `bbk web` prints. Its commands read and write files in `~/bbk-web`. |
| **Your saved login** | Typing your passphrase unlocks one command. Run `bbk unlock` to stay unlocked, for up to 24 hours. |
| **`bbk file get NAME`** | Without a path, it won't overwrite an existing file. |

### Updating

Coming from 0.4.1 or older? Read [Upgrading to 0.5.0](#upgrading-to-050) first: it's one-way.

**Update Blackbook Version**:
```bash
# Pull latest code
git pull

# Rebuild image
docker-compose build --no-cache blackbook

# Restart service
docker-compose up -d blackbook

# Verify
docker-compose logs blackbook
```

**Update PostgreSQL Version**:
```bash
# WARNING: This requires database migration
# Backup first!
docker-compose exec postgres pg_dump -U blackbook_admin blackbook > backup.sql

# Update image in docker-compose.yml
# postgres:
#   image: postgres:16-alpine  # Updated version

# Stop and remove
docker-compose down

# Rebuild and start
docker-compose up -d

# Verify
docker-compose exec postgres psql -U blackbook_admin -c "SELECT version();"
```

---

## Troubleshooting

### Common Issues

**Services won't start**:
```bash
# Check Docker daemon
docker version

# Check logs
docker-compose logs

# Rebuild images
docker-compose build --no-cache

# Restart services
docker-compose down
docker-compose up -d
```

**Database connection failed**:
```bash
# Check PostgreSQL is running
docker-compose ps postgres

# Check logs
docker-compose logs postgres

# Test connection
docker-compose exec postgres psql -U blackbook_admin -d blackbook -c "SELECT 1"

# Check environment variables
docker-compose config | grep -A 10 "postgres:"
```

**Certificate not found**:
Blackbook generates its own CA and server cert automatically on first start into the
`blackbook_data` volume. If certs are missing, the volume may have been wiped. Verify
the data volume is intact:
```bash
# Check data volume contents
docker-compose exec blackbook ls -la /opt/blackbook/data/

# If empty, the volume was lost — restart will re-initialize (new CA, new admin token).
docker-compose restart blackbook
```

**`ca.key.sealed doesn't open under this master key`**:
The volume's private keys were sealed under a different master key than the one this
volume's `master.bbkey` now holds: files from two deployments, or from two backups, were
mixed. Restore the data volume (and the database) from one backup, with the master key
provider that was in use when it was taken. The server refuses to start rather than
generate a new CA, which would break every client.

**Permission denied errors**:
```bash
# Check file permissions
ls -la config/ scripts/

# Fix if needed
chmod 755 scripts/*.sh
chmod 644 config/* .dockerignore

# Check volume permissions
docker-compose exec postgres ls -la /var/lib/postgresql/
docker-compose exec blackbook ls -la /opt/blackbook/
```

**Port already in use**:
```bash
# Find process using port 8443
lsof -i :8443  # Linux/macOS
netstat -anob | findstr :8443  # Windows

# Or use different port
# Edit docker-compose.yml:
# ports:
#   - "127.0.0.1:9443:8443"
```

**High memory usage**:
```bash
# Check resource limits
docker-compose config | grep -A 10 "resources:"

# Update limits in docker-compose.yml
deploy:
  resources:
    limits:
      memory: 1G  # Increase limit

# Restart
docker-compose restart
```

### Debug Mode

**Enable verbose logging**:
```bash
# Update .env
RUST_LOG=debug

# Recreate the container so it picks up the new environment
docker-compose up -d blackbook

# View debug logs
docker-compose logs -f blackbook | grep -i debug
```

`debug` and `trace` raise only Blackbook's own logs, which still hold no names, tokens or key material. The HTTP, TLS and web-framework libraries stay at `info` whatever `RUST_LOG` says, because at debug level they print URLs, headers and frames. The same holds for the CLI's `bbk -L debug`.

**Access container shell** (for investigation):
```bash
# PostgreSQL shell
docker-compose exec postgres psql -U blackbook_admin -d blackbook

# Or bash/sh
docker-compose exec postgres sh

# Blackbook container (read-only, limited)
docker-compose exec blackbook sh  # Fails due to read-only FS
```

**Inspect container state**:
```bash
# View network
docker network inspect blackbook_blackbook_network

# View volumes
docker volume inspect blackbook_db_data

# View image details
docker image inspect blackbook-blackbook_app
```

---

## Production Deployment

### Pre-Deployment Checklist

- [ ] Generate strong database passwords (32+ chars)
- [ ] Obtain SSL/TLS certificate from trusted CA
- [ ] Configure firewall (allow only 8443 from authorized IPs)
- [ ] Set up persistent storage (separate drive/mount)
- [ ] Enable database backups (daily or hourly)
- [ ] Configure monitoring and alerting
- [ ] Test disaster recovery procedures
- [ ] Document operational procedures
- [ ] Set up centralized logging
- [ ] Configure security scanning

### Security Hardening

**1. Update PostgreSQL Configuration**:
```bash
# Edit config/postgres.conf
# Set: ssl = on
# Set: password_encryption = 'scram-sha-256'
# Add pg_tls_require = on
```

**2. Network Isolation**:
```bash
# Remove localhost bind in production
# Add reverse proxy (nginx/HAProxy) if needed
# Change docker-compose.yml:
# ports:
#   - "reverse-proxy:8443:8443"
```

**3. Secrets Management**:
```bash
# Use Docker Secrets (Swarm mode) instead of .env
docker secret create db_admin_password -
# Paste password, press Ctrl+D

# Or use HashiCorp Vault, AWS Secrets Manager, etc.
```

**4. Monitoring Stack**:
```yaml
# Add to docker-compose.yml
prometheus:
  image: prom/prometheus
  volumes:
    - ./prometheus.yml:/etc/prometheus/prometheus.yml

grafana:
  image: grafana/grafana
  depends_on:
    - prometheus
```

**5. Automated Backups**:
```bash
# Create backup script
#!/bin/bash
BACKUP_DIR="/backups"
DATE=$(date +%Y%m%d_%H%M%S)
docker-compose exec -T postgres pg_dump -U blackbook_admin blackbook | gzip > "$BACKUP_DIR/blackbook_$DATE.sql.gz"
# Keep backups for 30 days
find "$BACKUP_DIR" -name "blackbook_*.sql.gz" -mtime +30 -delete
```

### Scaling for Production

**Docker Compose** (Single host):

- Suitable for: Dev, test, small production
- Limitations: Single point of failure

**Docker Swarm** (Multi-host):
```bash
# Initialize swarm
docker swarm init

# Deploy stack
docker stack deploy -c docker-compose.yml blackbook

# Scale service
docker service update --replicas 3 blackbook_blackbook
```

**Kubernetes** (Enterprise):
```bash
# Convert docker-compose to Kubernetes manifests
kompose convert -f docker-compose.yml -o kubernetes/

# Deploy
kubectl apply -f kubernetes/

# Scale
kubectl scale deployment blackbook --replicas=3
```

### Monitoring and Alerting

**Prometheus Metrics**:
```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'blackbook'
    static_configs:
      - targets: ['localhost:9090']
```

**Alert Rules**:

- Service down (health check failed)
- Database full (>90% disk)
- High error rate (>1%)
- Connection pool exhausted
- Memory limit approaching
- Certificate expiring soon

---

## Reference

### Useful Commands

```bash
# Service Management
docker-compose up -d                    # Start all
docker-compose down                     # Stop all
docker-compose restart blackbook        # Restart one service
docker-compose ps                       # Status
docker-compose logs -f                  # Follow logs
docker-compose config                   # Show computed config

# Container Operations
docker-compose exec postgres psql ...    # Execute command
docker-compose exec postgres sh          # Interactive shell
docker stats                             # View resource usage
docker inspect <container>               # Detailed info

# Image Management
docker-compose build                    # Build images
docker-compose build --no-cache         # Rebuild from scratch
docker image ls                          # List images
docker image rm <image>                  # Remove image

# Volume Management
docker volume ls                         # List volumes
docker volume inspect <volume>           # Volume details
docker volume rm <volume>                # Remove volume
docker run -v <volume>:/data alpine ls   # Browse volume contents

# Network
docker network ls                        # List networks
docker network inspect <network>         # Network details
```

### File Locations

Inside containers:

- App binary: `/opt/blackbook/bin/bbk`
- Config: `/opt/blackbook/config/`
- Certificates: `/opt/blackbook/certs/`
- Database data (PostgreSQL): `/var/lib/postgresql/data`
- Database logs: `/var/log/postgresql/`

On host:

- Docker config: `./docker-compose.yml`
- Application code: `./src/`
- Configuration: `./config/`
- Scripts: `./scripts/`
- Certificates: `./.certs/`
- Database backups: `./backups/` (create manually)

### Resources

- [Docker Documentation](https://docs.docker.com/)
- [Docker Compose Reference](https://docs.docker.com/compose/compose-file/)
- [PostgreSQL Security](https://www.postgresql.org/docs/current/sql-security.html)
- [Rust Deployment Best Practices](https://doc.rust-lang.org/book/ch20-03-designing-the-multithreaded-web-server.html)

---

## Support

For issues or questions:

1. Check logs: `docker-compose logs`
2. Review troubleshooting section above
3. Check configuration: `docker-compose config`
4. Test connectivity: `docker-compose exec <service> <command>`
5. Review Docker documentation

---

**Last Updated**: March 16, 2026  
**Version**: 1.0  
**Status**: Production Ready ✅
