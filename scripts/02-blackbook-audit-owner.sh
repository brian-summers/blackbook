#!/bin/bash
# ---------------------------------------------------------------------------
# Gives the audit tables an owner of their own, so that the role the Blackbook
# server connects as can add audit entries and read them, and nothing else.
#
# Without this, that role creates the tables and so owns them, and whoever gets
# hold of it (a leaked DB_PASSWORD, a compromised server) can delete entries,
# or drop the trigger that refuses to. The server notices most of that; this
# prevents it.
#
#   - `blackbook_audit_owner` owns both tables. Nobody can log in as it, and the
#     application role isn't a member of it.
#   - The application role may SELECT, and INSERT every column but the id.
#   - Old entries leave through one function, which deletes only a run of the
#     oldest ones, never the newest, and records where the log now starts. The
#     server seals that record with a key the database never sees, so a run
#     deleted by anyone else fails `bbk audit --verify`.
#
# Runs by itself on a fresh data volume, after 01-blackbook-roles.sh, as the
# superuser. On a database that already exists, run it once, as below. It may
# run again at any time, and with the server up:
#
#   docker compose exec postgres bash /docker-entrypoint-initdb.d/02-blackbook-audit-owner.sh
#
# The table definitions and the trigger function are the server's own
# (src/main.rs, src/audit_integrity.rs). A unit test fails if they differ.
# ---------------------------------------------------------------------------
set -euo pipefail

APP_USER="${DB_USER:-blackbook_app}"
BACKUP_USER="${DB_BACKUP_USER:-blackbook_backup}"
# pg_hba.conf asks for a password on the local socket too. The container's
# environment has it; elsewhere, psql asks, or finds it as it usually does.
if [ -n "${POSTGRES_PASSWORD:-}" ]; then export PGPASSWORD="${PGPASSWORD:-$POSTGRES_PASSWORD}"; fi

echo "[blackbook-init] giving the audit tables in '${POSTGRES_DB}' an owner of their own"

psql -v ON_ERROR_STOP=1 --single-transaction --quiet \
     -v app_user="$APP_USER" -v backup_user="$BACKUP_USER" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
SET client_min_messages = warning;
SELECT 'CREATE ROLE blackbook_audit_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'blackbook_audit_owner') \gexec

CREATE TABLE IF NOT EXISTS public.blackbook_audit (
    id           BIGSERIAL PRIMARY KEY,
    ts           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    client_id    TEXT,
    action       VARCHAR(32) NOT NULL,
    status       VARCHAR(16) NOT NULL,
    resource_enc BYTEA,
    message_enc  BYTEA,
    prev_hash    CHAR(64),
    row_hash     CHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blackbook_audit_ts ON public.blackbook_audit(ts DESC);
CREATE INDEX IF NOT EXISTS idx_blackbook_audit_id ON public.blackbook_audit(id);

CREATE TABLE IF NOT EXISTS public.blackbook_audit_anchors (
    id                  BIGSERIAL PRIMARY KEY,
    archived_through_id BIGINT NOT NULL,
    final_row_hash      CHAR(64) NOT NULL,
    archive_file        TEXT NOT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE public.blackbook_audit_anchors ADD COLUMN IF NOT EXISTS mac CHAR(64);

-- The append-only trigger. The application role has no right to do what it
-- refuses; it also stops a slip by a superuser.
SET search_path = public;
CREATE OR REPLACE FUNCTION blackbook_audit_append_only()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $guard$
BEGIN
    IF current_setting('blackbook.audit_maintenance', true) = 'on' AND (
           (TG_TABLE_NAME = 'blackbook_audit' AND TG_OP = 'DELETE')
        OR (TG_TABLE_NAME = 'blackbook_audit_anchors' AND TG_OP = 'UPDATE')) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'blackbook: % on % refused: the audit log is append-only', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege',
              HINT = 'Old audit rows leave the database only through bbk audit --archive --prune.';
END
$guard$;
DROP TRIGGER IF EXISTS blackbook_audit_append_only ON blackbook_audit;
CREATE TRIGGER blackbook_audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON blackbook_audit
    FOR EACH STATEMENT EXECUTE FUNCTION blackbook_audit_append_only();
ALTER TABLE blackbook_audit ENABLE ALWAYS TRIGGER blackbook_audit_append_only;
DROP TRIGGER IF EXISTS blackbook_audit_anchors_append_only ON blackbook_audit_anchors;
CREATE TRIGGER blackbook_audit_anchors_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON blackbook_audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION blackbook_audit_append_only();
ALTER TABLE blackbook_audit_anchors ENABLE ALWAYS TRIGGER blackbook_audit_anchors_append_only;

-- Prune: delete the rows after `after_id` up to and including `through_id`,
-- which the server has archived, and record the anchor the log now starts
-- from. Both or neither. The checks keep it to the oldest rows, whole.
CREATE OR REPLACE FUNCTION blackbook_audit_prune(
    after_id bigint, through_id bigint, expected bigint,
    final_hash text, archive text, anchor_mac text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $prune$
DECLARE
    latest bigint;
    deleted bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(7919003); -- one prune at a time
    SELECT coalesce(max(a.archived_through_id), 0) INTO latest FROM public.blackbook_audit_anchors a;
    IF latest <> after_id THEN
        RAISE EXCEPTION 'another prune moved the archive anchor to id % meanwhile', latest;
    END IF;
    IF NOT EXISTS (SELECT FROM public.blackbook_audit r WHERE r.id > through_id) THEN
        RAISE EXCEPTION 'a prune never deletes the newest row';
    END IF;
    IF NOT EXISTS (SELECT FROM public.blackbook_audit r
                    WHERE r.id = through_id AND r.row_hash = final_hash) THEN
        RAISE EXCEPTION 'row id % is missing or has another hash', through_id;
    END IF;
    PERFORM set_config('blackbook.audit_maintenance', 'on', true);
    DELETE FROM public.blackbook_audit r WHERE r.id <= through_id;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    PERFORM set_config('blackbook.audit_maintenance', 'off', true);
    IF deleted <> expected THEN
        RAISE EXCEPTION 'expected to delete % archived row(s) but found %: the log changed during the prune',
            expected, deleted;
    END IF;
    INSERT INTO public.blackbook_audit_anchors (archived_through_id, final_row_hash, archive_file, mac)
    VALUES (through_id, final_hash, archive, anchor_mac);
    RETURN deleted;
END
$prune$;

-- Seal an anchor from before anchors carried a MAC. Once only: it can't change
-- one that has a MAC.
CREATE OR REPLACE FUNCTION blackbook_audit_set_anchor_mac(anchor_id bigint, anchor_mac text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $mac$
BEGIN
    PERFORM set_config('blackbook.audit_maintenance', 'on', true);
    UPDATE public.blackbook_audit_anchors a SET mac = anchor_mac WHERE a.id = anchor_id AND a.mac IS NULL;
    PERFORM set_config('blackbook.audit_maintenance', 'off', true);
END
$mac$;

-- Hand it all over. The tables' sequences and indexes follow them.
ALTER TABLE blackbook_audit OWNER TO blackbook_audit_owner;
ALTER TABLE blackbook_audit_anchors OWNER TO blackbook_audit_owner;
ALTER FUNCTION blackbook_audit_append_only() OWNER TO blackbook_audit_owner;
ALTER FUNCTION blackbook_audit_prune(bigint, bigint, bigint, text, text, text) OWNER TO blackbook_audit_owner;
ALTER FUNCTION blackbook_audit_set_anchor_mac(bigint, text) OWNER TO blackbook_audit_owner;

REVOKE ALL ON blackbook_audit, blackbook_audit_anchors FROM PUBLIC, :"app_user";
REVOKE ALL ON SEQUENCE blackbook_audit_id_seq, blackbook_audit_anchors_id_seq FROM PUBLIC, :"app_user";
REVOKE ALL ON FUNCTION blackbook_audit_prune(bigint, bigint, bigint, text, text, text),
    blackbook_audit_set_anchor_mac(bigint, text) FROM PUBLIC;
GRANT SELECT ON blackbook_audit, blackbook_audit_anchors TO :"app_user";
GRANT INSERT (ts, client_id, action, status, resource_enc, message_enc, prev_hash, row_hash)
    ON blackbook_audit TO :"app_user";
GRANT USAGE ON SEQUENCE blackbook_audit_id_seq TO :"app_user";
GRANT EXECUTE ON FUNCTION blackbook_audit_prune(bigint, bigint, bigint, text, text, text),
    blackbook_audit_set_anchor_mac(bigint, text) TO :"app_user";

-- The optional backup role reads the application role's tables by default
-- privileges, which no longer cover these.
SELECT format('GRANT SELECT ON blackbook_audit, blackbook_audit_anchors, blackbook_audit_id_seq, '
              'blackbook_audit_anchors_id_seq TO %I', rolname)
  FROM pg_roles WHERE rolname = :'backup_user' \gexec
EOSQL

echo "[blackbook-init] the audit tables belong to blackbook_audit_owner; '${APP_USER}' can only read and append"
