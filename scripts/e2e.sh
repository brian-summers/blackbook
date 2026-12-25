#!/usr/bin/env bash
# End-to-end test of a Blackbook image, deployed the way docker-compose.yml
# deploys it (Postgres over mutual TLS, a read-only app container, a keyfile
# master key) and driven by the image's own bbk CLI.
#
#   scripts/e2e.sh [IMAGE]        default: blackbook:check (`scripts/check.sh docker` builds it)
#
# Hermetic and safe next to a real stack: it copies the compose file, configs
# and scripts into a temporary directory, generates throwaway secrets there,
# and runs under its own compose project, container names, port and subnet.
# It never reads or writes ./secrets, ./.env or ~/.bbk, and it removes
# everything it created when it exits. Override BBK_E2E_PORT or BBK_E2E_SUBNET
# if either is taken on your machine.
#
# Every bbk call below goes through the CLI's TLS client, which offers only the
# post-quantum X25519MLKEM768 key exchange, so each one that succeeds also shows
# that the server negotiated it. The server accepts nothing else, which the
# curl checks show from the other side.
set -euo pipefail

IMAGE=${1:-blackbook:check}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT=${BBK_E2E_PROJECT:-bbke2e$$}
PORT=${BBK_E2E_PORT:-18443}
SUBNET=${BBK_E2E_SUBNET:-172.31.250.0/24}
BUSYBOX=busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
CURL=curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93
NET=${PROJECT}_blackbook_network
PASSPHRASE="e2e profile passphrase $$"
SECRET="e2e-value-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
WORK=$(mktemp -d)
failures=0

# Git Bash: keep container paths away from MSYS path conversion.
dock() { MSYS_NO_PATHCONV=1 docker "$@"; }
compose() { (cd "$WORK" && dock compose -p "$PROJECT" -f docker-compose.yml -f e2e.override.yml "$@"); }

ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/        /'; failures=$((failures + 1)); }
# expect NAME CMD...: CMD succeeds.
expect() { local name=$1 out; shift; if out=$("$@" 2>&1); then ok "$name"; else bad "$name" "$out"; fi; }
# refuse NAME WHY CMD...: CMD fails, and its output matches the regex WHY, so
# it failed for the reason under test (a 404 is not an access-control denial).
refuse() {
    local name=$1 why=$2 out; shift 2
    if out=$("$@" 2>&1); then bad "$name (it succeeded)" "$out"
    elif [[ $out =~ $why ]]; then ok "$name"
    else bad "$name (failed, but not with /$why/)" "$out"; fi
}
# same NAME WANT CMD...: CMD prints exactly WANT.
same() { local name=$1 want=$2 out; shift 2; if out=$("$@" 2>&1) && [ "$out" = "$want" ]; then ok "$name"; else bad "$name" "$out"; fi; }
# reads NAME WANT CMD...: CMD succeeds and prints exactly WANT on stdout. Notes
# on stderr don't count (a first read of a shared key reports receiving it).
reads() {
    local name=$1 want=$2 out err; shift 2; err=$(mktemp)
    if out=$("$@" 2>"$err") && [ "$out" = "$want" ]; then ok "$name"; else bad "$name" "$out$(cat "$err")"; fi
    rm -f "$err"
}
# says NAME WHAT CMD...: CMD succeeds, and its output matches the regex WHAT.
says() { local name=$1 what=$2 out; shift 2; if out=$("$@" 2>&1) && [[ $out =~ $what ]]; then ok "$name"; else bad "$name" "$out"; fi; }
# says_both NAME WHAT1 WHAT2 CMD...: CMD succeeds, and its output matches both regexes.
says_both() {
    local name=$1 a=$2 b=$3 out; shift 3
    if out=$("$@" 2>&1) && [[ $out =~ $a ]] && [[ $out =~ $b ]]; then ok "$name"; else bad "$name" "$out"; fi
}
# lacks NAME WHAT CMD...: CMD succeeds, and its output doesn't match the regex WHAT.
lacks() { local name=$1 what=$2 out; shift 2; if out=$("$@" 2>&1) && ! [[ $out =~ $what ]]; then ok "$name"; else bad "$name" "$out"; fi; }
# status NAME WANT PATH [CURL-ARGS...]: the HTTP status is one of WANT (a
# regex). curl runs in a container on the stack's network, standing in for any
# TLS client other than bbk. It offers X25519MLKEM768, as such a client must.
status() {
    local name=$1 want=$2 path=$3 code; shift 3
    code=$(dock run --rm --network "$NET" -v "$PROJECT-ca:/ca:ro" "$CURL" -s -o /dev/null \
        -w '%{http_code}' --curves X25519MLKEM768 --cacert /ca/ca.crt "$@" "https://blackbook:8443$path" || true)
    if [[ $code =~ ^($want)$ ]]; then ok "$name ($code)"; else bad "$name (got HTTP $code)"; fi
}
# classical GROUP: curl asks for /health offering only the classical key
# exchange GROUP.
classical() {
    dock run --rm --network "$NET" -v "$PROJECT-ca:/ca:ro" "$CURL" -sS -o /dev/null \
        --curves "$1" --cacert /ca/ca.crt https://blackbook:8443/health
}

# The image's CLI on the stack's network. Each identity has its own home
# volume, as if it were on its own machine.
cli_args() {
    printf '%s\n' --network "$NET" -e HOME=/home/blackbook -e BLACKBOOK_NO_PROMPT=1 \
        -e BLACKBOOK_PASSPHRASE="$PASSPHRASE" -e BLACKBOOK_PROFILE="$1" \
        -v "$PROJECT-home-$1:/home/blackbook/.bbk"
}
bbk() { local who=$1; shift; local a; mapfile -t a < <(cli_args "$who"); dock run --rm -i "${a[@]}" "$IMAGE" "$@"; }
bbk_sh() { local a; mapfile -t a < <(cli_args "$1"); dock run --rm "${a[@]}" --entrypoint sh "$IMAGE" -c "$2"; }
login() { printf '%s' "$2" | bbk "$1" login --server https://blackbook:8443 -; }

cleanup() {
    local rc=$?
    if [ "$failures" -gt 0 ] || [ "$rc" -ne 0 ]; then
        echo; echo "== logs"; compose logs --no-color --tail 60 2>&1 || true
        for c in bob alice web sync webui; do dock logs --tail 20 "$PROJECT-$c" 2>&1 | sed "s/^/$c: /" || true; done
    fi
    dock rm -f "$PROJECT-bob" "$PROJECT-alice" "$PROJECT-web" "$PROJECT-sync" "$PROJECT-webui" >/dev/null 2>&1 || true
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    dock volume ls -q --filter "name=$PROJECT-" | while read -r v; do dock volume rm "$v" >/dev/null; done
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== stack: $IMAGE as compose project $PROJECT (port $PORT, subnet $SUBNET)"
mkdir -p "$WORK/config" "$WORK/scripts" "$WORK/secrets"
cp "$ROOT/docker-compose.yml" "$WORK/"
cp "$ROOT/config/postgres.conf" "$ROOT/config/pg_hba.conf" "$WORK/config/"
cp "$ROOT/scripts/01-blackbook-roles.sh" "$ROOT/scripts/02-blackbook-audit-owner.sh" \
   "$ROOT/scripts/postgres-entrypoint.sh" \
   "$ROOT/scripts/generate-postgres-certs.sh" "$WORK/scripts/"
# The shipped pg_hba.conf admits only the compose subnet; move it to the test subnet.
sed "s#172\.25\.0\.0/16#$SUBNET#" "$ROOT/config/pg_hba.conf" > "$WORK/config/pg_hba.conf"
grep -qF "$SUBNET" "$WORK/config/pg_hba.conf" ||
    { echo "pg_hba.conf no longer admits 172.25.0.0/16; update scripts/e2e.sh" >&2; exit 1; }
bash "$WORK/scripts/generate-postgres-certs.sh" >/dev/null
openssl rand 32 > "$WORK/secrets/master_keyfile"
# The app runs as uid 1000 and reads the keyfile and its Postgres client key
# through bind mounts. Where the host user isn't uid 1000 (CI runners are
# 1001), make these throwaway copies readable to it.
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 1000 ]; then
    chmod 644 "$WORK/secrets/master_keyfile" "$WORK/secrets/postgres/client.key"
fi
printf 'DB_ADMIN_PASSWORD=%s\nDB_PASSWORD=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > "$WORK/.env"
# Off until the section that tests it: every admin step above it would need a code.
echo 'BLACKBOOK_REQUIRE_MFA=none' >> "$WORK/.env"
cat > "$WORK/e2e.override.yml" <<EOF
# Test-only differences from docker-compose.yml: the image under test, and
# names, a port and a subnet that can't collide with a real stack.
services:
  postgres:
    container_name: $PROJECT-postgres
  blackbook:
    image: $IMAGE
    container_name: $PROJECT-app
    ports: !override
      - "127.0.0.1:$PORT:8443"
networks:
  blackbook_network:
    ipam:
      config: !override
        - subnet: $SUBNET
EOF
compose up -d --wait --wait-timeout 180 --no-build >/dev/null
ADMIN_BUNDLE=""
for _ in $(seq 30); do
    ADMIN_BUNDLE=$(compose exec -T blackbook cat /opt/blackbook/data/admin-bundle.json 2>/dev/null) && break
    sleep 1
done
[ -n "$ADMIN_BUNDLE" ] || { echo "the server never wrote admin-bundle.json" >&2; exit 1; }
compose exec -T blackbook cat /opt/blackbook/data/ca.crt |
    dock run --rm -i -v "$PROJECT-ca:/ca" "$BUSYBOX" sh -c 'cat > /ca/ca.crt'
TOKEN=$(printf '%s' "$ADMIN_BUNDLE" | grep -oE 'bbk_[A-Za-z0-9_-]{43}' | head -n 1)
echo "  up: postgres and blackbook healthy"

echo "== server, seen from a TLS client other than bbk (curl)"
status "health check answers over the pinned CA, with post-quantum key exchange" 200 /health
for group in X25519 P-256 P-384; do
    refuse "a client offering only $group gets no connection" 'handshake failure|\(35\)' classical "$group"
done
status "API refuses a request with no credentials" '401|403' /api/v1/whoami
status "API refuses a valid token without its client certificate" '401|403' /api/v1/whoami \
    -H "Authorization: Bearer $TOKEN"

echo "== admin"
# A login that reaches the server but can't finish (here, no passphrase) must
# not cost the only copy of the admin's credentials.
no_passphrase() {
    printf '%s' "$ADMIN_BUNDLE" | dock run --rm -i --network "$NET" -e HOME=/home/blackbook -e BLACKBOOK_NO_PROMPT=1 "$IMAGE" login --server https://blackbook:8443 -
}
refuse "a login with no passphrase fails" '[Pp]assphrase' no_passphrase
expect "and leaves the first-run bundle on the server" compose exec -T blackbook test -s /opt/blackbook/data/admin-bundle.json
expect "admin logs in with the first-run bundle" login admin "$ADMIN_BUNDLE"
expect "which deletes it" compose exec -T blackbook test ! -e /opt/blackbook/data/admin-bundle.json
expect "whoami" bbk admin whoami
expect "store a secret" bbk admin put e2e-db-password "$SECRET"
same "read it back" "$SECRET" bbk admin get e2e-db-password
refuse "a second put of the same name is refused" '409|exists' bbk admin put e2e-db-password other
expect "file round trip, 1 MiB" bbk_sh admin '
    head -c 1048576 /dev/urandom > /tmp/blob &&
    /opt/blackbook/bin/bbk file put /tmp/blob >/dev/null &&
    /opt/blackbook/bin/bbk file get blob /tmp/back >/dev/null &&
    [ "$(sha256sum < /tmp/blob)" = "$(sha256sum < /tmp/back)" ]'

echo "== access control, in a shared domain"
ALICE=$(bbk admin client create alice 2>/dev/null) || true
BOB=$(bbk admin client create bob 2>/dev/null) || true
expect "admin creates clients alice and bob" test -n "$ALICE" -a -n "$BOB"
expect "alice logs in" login alice "$ALICE"
expect "admin creates domain e2e" bbk admin domain create e2e
expect "admin stores a secret in it" bbk admin put -D e2e app-db-password "$SECRET"
refuse "alice, not a member of e2e, can't read it" '\[not_member\]' bbk alice get -D e2e app-db-password
refuse "alice can't create clients (admin only)" '\[forbidden\]' bbk alice client create mallory
refuse "alice can't read the audit log (admin only)" '\[forbidden\]' bbk alice audit
expect "admin adds alice to e2e" bbk admin domain add-member e2e alice
refuse "a member without a grant still can't read it" '\[forbidden\]' \
    bbk alice get -D e2e app-db-password
expect "admin grants alice read on app-* in e2e" bbk admin acl grant -D e2e alice 'app-*' --read
same "alice reads the secret under the grant" "$SECRET" bbk alice get -D e2e app-db-password
refuse "the read grant doesn't let alice overwrite it" '\[forbidden\]' \
    bbk alice put -D e2e app-db-password changed --overwrite
same "the value is unchanged" "$SECRET" bbk admin get -D e2e app-db-password

echo "== tunnel: alice -> relay -> bob -> a web server only bob can reach"
expect "bob logs in" login bob "$BOB"
refuse "tunnel accept without --from is refused" 'not provided:[[:space:]]+--from' \
    bbk bob tunnel accept --allow e2e-web:8080 --wait-timeout 1
refuse "tunnel accept without --allow is refused" 'not provided:[[:space:]]+--allow' \
    bbk bob tunnel accept --from alice --wait-timeout 1
refuse "an --allow entry is one exact HOST:PORT, no wildcards" 'not a port' \
    bbk bob tunnel accept --from alice --allow 'e2e-web:*' --wait-timeout 1
# The web server answers on 8080 and 8081; bob allows only 8080.
dock run -d --name "$PROJECT-web" --network "$NET" --network-alias e2e-web "$BUSYBOX" sh -c \
    'mkdir /www && head -c 1048576 /dev/urandom > /www/blob && sha256sum /www/blob > /www/blob.sha256 && httpd -p 8081 -h /www && exec httpd -f -p 8080 -h /www' >/dev/null
mapfile -t A < <(cli_args bob)
dock run -d --name "$PROJECT-bob" "${A[@]}" "$IMAGE" tunnel accept --from alice --allow e2e-web:8080 --wait-timeout 60 >/dev/null
sleep 3
mapfile -t A < <(cli_args alice)
dock run -d --name "$PROJECT-alice" "${A[@]}" "$IMAGE" tunnel forward bob --listen 127.0.0.1:18500 --to e2e-web:8080 >/dev/null
want=""; got=""
for _ in $(seq 20); do
    want=$(dock run --rm --network "container:$PROJECT-alice" "$BUSYBOX" wget -qO- http://127.0.0.1:18500/blob.sha256 2>/dev/null | cut -d' ' -f1) && [ -n "$want" ] && break
    sleep 1
done
got=$(dock run --rm --network "container:$PROJECT-alice" "$BUSYBOX" sh -c 'wget -qO- http://127.0.0.1:18500/blob | sha256sum' 2>/dev/null | cut -d' ' -f1) || true
if [ -n "$want" ] && [ "$got" = "$want" ]; then ok "1 MiB through the tunnel, unchanged"; else bad "tunnel transfer (want ${want:-nothing}, got ${got:-nothing})"; fi
# A second tunnel, to e2e-web:8081. The port serves the same files, so if
# nothing comes back it is bob's allow-list that stopped it.
dock rm -f "$PROJECT-bob" "$PROJECT-alice" >/dev/null
mapfile -t A < <(cli_args bob)
dock run -d --name "$PROJECT-bob" "${A[@]}" "$IMAGE" tunnel accept --from alice --allow e2e-web:8080 --wait-timeout 60 >/dev/null
sleep 3
mapfile -t A < <(cli_args alice)
dock run -d --name "$PROJECT-alice" "${A[@]}" "$IMAGE" tunnel forward bob --listen 127.0.0.1:18500 --to e2e-web:8081 >/dev/null
leaked=""; bob_log=""; alice_log=""
for _ in $(seq 20); do
    leaked=$(dock run --rm --network "container:$PROJECT-alice" "$BUSYBOX" wget -qO- http://127.0.0.1:18500/blob.sha256 2>/dev/null) || true
    [ -n "$leaked" ] && break
    bob_log=$(dock logs "$PROJECT-bob" 2>&1) || true
    alice_log=$(dock logs "$PROJECT-alice" 2>&1) || true
    [[ $bob_log =~ refused\ to\ dial ]] && [[ $alice_log =~ acceptor\ refused ]] && break
    sleep 1
done
if [ -z "$leaked" ] && [[ $bob_log =~ refused\ to\ dial\ tcp\ \"e2e-web:8081\".*not\ on\ the\ --allow\ list ]]; then
    ok "a forward to a destination bob didn't allow doesn't connect"
else
    bad "a forward to e2e-web:8081, which bob didn't allow (got ${leaked:-nothing})" "$bob_log"
fi
if [[ $alice_log =~ refused\ e2e-web:8081:\ it\ is\ not\ on\ their\ --allow\ list ]]; then
    ok "alice is told why"
else
    bad "alice is told why" "$alice_log"
fi

echo "== sharing the key of an item encrypted client-side"
SHARED="shared-value-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
CHANGED="changed-value-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
NEWPHRASE="new e2e passphrase $$"
# What bob reads out to alice, out of band, for her to check before she trusts him.
BOB_FP=$(bbk bob share whoami 2>/dev/null | sed 's/^bob: //')
expect "bob shows his share identity's fingerprint" test -n "$BOB_FP"
expect "admin adds bob to e2e" bbk admin domain add-member e2e bob
expect "admin lets alice store shared-* in e2e" \
    bbk admin acl grant -D e2e alice 'shared-*' --create --read --update
expect "alice seals shared-token under her own client master key" \
    bbk alice put -D e2e shared-token "$SHARED" --external-key
expect "alice seals shared-once, deleted on its first read" \
    bbk alice put -D e2e shared-once "$SHARED" --external-key --delete-on-read
expect "alice seals shared-phrase with a passphrase" \
    bbk alice put -D e2e shared-phrase "$SHARED" --external-passphrase "$PASSPHRASE"
refuse "bob, a member without a read rule, can't read shared-token" '\[forbidden\]' \
    bbk bob get -D e2e shared-token
if out=$(bbk admin acl grant -D e2e bob 'shared-*' --read 2>&1) &&
    [[ $out =~ "2 key requests are waiting on alice" ]] && [[ $out =~ "one is sealed with a passphrase" ]]; then
    ok "granting bob read asks alice for two keys, and reports the passphrase item"
else bad "granting bob read asks alice for two keys, and reports the passphrase item" "$out"; fi
refuse "bob can't read shared-token before alice sends its key" 'Asked alice for it' \
    bbk bob get -D e2e shared-token
refuse "nor shared-once, and trying doesn't use up its one read" 'Asked alice for it' \
    bbk bob get -D e2e shared-once
refuse "the server can't read it either: admin passes the ACL, but has no key, and its role can't ask for one" \
    '\[no_read_rule\]' bbk admin get -D e2e shared-token
says "alice sees bob's requests" 'e2e/shared-token → bob' bbk alice share ls
says "and that shared-once, bob being a new reader, needs a new key first" \
    'secret e2e/shared-once  \(new reader: bob\)' bbk alice share ls
says "and that shared-phrase needs a new passphrase" \
    'secret e2e/shared-phrase  \(new reader: bob\)' bbk alice share ls
refuse "sync sends nothing from a script without --yes" 'pass --yes' bbk alice sync
check="alice rotates the keys, but --yes sends nothing to bob, whom she hasn't trusted, and says how to"
if out=$(bbk alice sync --yes --to bob 2>&1) &&
    [[ $out =~ "rotated the key of 'shared-once'" ]] &&
    [[ $out =~ "you haven't trusted bob's share identity yet" ]] &&
    [[ $out =~ "bbk share trust bob \"$BOB_FP\"" ]] && [[ $out =~ "out of band" ]] &&
    ! [[ $out =~ "shared the key to" ]]; then
    ok "$check"
else bad "$check" "$out"; fi
says_both "bob's requests stay pending" 'e2e/shared-token → bob' 'e2e/shared-once → bob' \
    bbk alice share ls
refuse "so bob still can't read shared-token" 'Asked alice for it' bbk bob get -D e2e shared-token
expect "alice checks bob's fingerprint with him, and trusts it" bbk alice share trust bob "$BOB_FP"
says_both "then her next sync sends bob the new keys" \
    "shared the key to 'shared-once' to bob" "shared the key to 'shared-token' to bob" \
    bbk alice sync --yes --to bob
reads "bob reads shared-token with the key alice sent" "$SHARED" bbk bob get -D e2e shared-token
reads "and again, from his own key store" "$SHARED" bbk bob get -D e2e shared-token
reads "bob reads shared-once: rotating it didn't use up its one read" "$SHARED" \
    bbk bob get -D e2e shared-once
refuse "and that read used it up" 'not_found' bbk bob get -D e2e shared-once
reads "bob reads shared-phrase with the passphrase alice told him" "$SHARED" \
    bbk bob get -D e2e shared-phrase --external-passphrase "$PASSPHRASE"
expect "alice changes shared-phrase's passphrase, as asked" bbk alice rekey -D e2e shared-phrase \
    --old-external-passphrase "$PASSPHRASE" --external-passphrase "$NEWPHRASE"
lacks "which clears the reminder" 'shared-phrase' bbk alice share ls
reads "bob reads shared-phrase with the new passphrase alice told him" "$SHARED" \
    bbk bob get -D e2e shared-phrase --external-passphrase "$NEWPHRASE"
says "a new value from alice sends its new key to bob, who held the old one" \
    "shared the key to 'shared-token' to bob" \
    bbk alice put -D e2e shared-token "$CHANGED" --external-key --overwrite
reads "bob reads the new value" "$CHANGED" bbk bob get -D e2e shared-token
expect "alice pins a fingerprint for bob that isn't his" bbk alice share trust bob "$(printf '0%.0s' $(seq 64))"
says "then her next value isn't sent to the identity she doesn't trust" 'has changed' \
    bbk alice put -D e2e shared-token "$SHARED" --external-key --overwrite
refuse "so bob can't read it" 'Asked alice for it' bbk bob get -D e2e shared-token
expect "alice trusts bob's real fingerprint, checked with him" bbk alice share trust bob "$BOB_FP"
says "and sends the key" "shared the key to 'shared-token' to bob" bbk alice sync --yes --to bob
reads "bob reads it" "$SHARED" bbk bob get -D e2e shared-token
says_both "removing bob from e2e makes alice rotate the key he held, and change a passphrase" \
    'one key must be rotated by alice' 'one item alice sealed with a passphrase needs a new one' \
    bbk admin domain rm-member e2e bob
refuse "bob, no longer a member, can't read it: holding the key isn't enough" '\[not_member\]' \
    bbk bob get -D e2e shared-token
says "alice sees why shared-token needs a new key" 'secret e2e/shared-token  \(bob lost access\)' \
    bbk alice share ls
says "alice rotates it" "rotated the key of 'shared-token'" bbk alice sync --yes --to bob
expect "admin adds bob back to e2e" bbk admin domain add-member e2e bob
refuse "the key bob kept no longer opens shared-token, so he asks for the new one" \
    'Asked alice for it' bbk bob get -D e2e shared-token
says_both "bob being a new reader again, alice rotates once more before sending" \
    "rotated the key of 'shared-token'" "shared the key to 'shared-token' to bob" \
    bbk alice sync --yes --to bob
reads "bob reads it" "$SHARED" bbk bob get -D e2e shared-token

echo "== syncing on its own"
expect "alice turns auto sync on, to follow every command" bbk alice sync --auto on --every 0
expect "alice seals shared-auto" bbk alice put -D e2e shared-auto "$SHARED" --external-key
refuse "bob asks alice for its key" 'Asked alice for it' bbk bob get -D e2e shared-auto
says_both "alice's next command rotates it and sends bob the new key, without asking" \
    "sync: rotated the key of 'shared-auto'" "sync: shared the key to 'shared-auto' to bob" \
    bbk alice ls -D e2e
reads "bob reads shared-auto" "$SHARED" bbk bob get -D e2e shared-auto
lacks "a command with nothing new to sync says nothing more" 'sync:' bbk alice ls -D e2e
FC=$(bbk admin client create fc-carol 2>/dev/null) || true
expect "admin creates fc-carol, to whom alice has never sent a key" test -n "$FC"
expect "fc-carol logs in" login fc-carol "$FC"
FC_FP=$(bbk fc-carol share whoami 2>/dev/null | sed 's/^fc-carol: //')
expect "fc-carol shows her share identity's fingerprint" test -n "$FC_FP"
expect "admin adds fc-carol to e2e" bbk admin domain add-member e2e fc-carol
expect "admin grants fc-carol read on shared-auto" bbk admin acl grant -D e2e fc-carol shared-auto --read
check="auto sync rotates shared-auto and sends bob the new key, but sends fc-carol nothing, and says how to trust her"
if out=$(bbk alice ls -D e2e 2>&1) &&
    [[ $out =~ "sync: rotated the key of 'shared-auto'" ]] &&
    [[ $out =~ "sync: shared the key to 'shared-auto' to bob" ]] &&
    [[ $out =~ "sync: not shared yet: 'shared-auto' to fc-carol: you haven't trusted fc-carol's share identity yet" ]] &&
    [[ $out =~ "bbk share trust fc-carol \"$FC_FP\"" ]] &&
    ! [[ $out =~ "shared the key to 'shared-auto' to fc-carol" ]]; then
    ok "$check"
else bad "$check" "$out"; fi
refuse "so fc-carol can't read shared-auto" 'Asked alice for it' bbk fc-carol get -D e2e shared-auto
says "and her request stays pending" 'e2e/shared-auto → fc-carol' bbk alice share ls
reads "bob reads shared-auto with its new key" "$SHARED" bbk bob get -D e2e shared-auto
expect "alice turns auto sync off" bbk alice sync --auto off
expect "alice seals shared-watch" bbk alice put -D e2e shared-watch "$SHARED" --external-key
refuse "bob asks alice for its key" 'Asked alice for it' bbk bob get -D e2e shared-watch
lacks "with auto sync off, alice's commands don't sync" 'sync:' bbk alice ls -D e2e
mapfile -t A < <(cli_args alice)
dock run -d --name "$PROJECT-sync" "${A[@]}" "$IMAGE" sync --watch --every 2s >/dev/null
got=""
for _ in $(seq 30); do
    got=$(bbk bob get -D e2e shared-watch 2>/dev/null) && [ "$got" = "$SHARED" ] && break
    sleep 1
done
if [ "$got" = "$SHARED" ]; then ok "a watcher alice leaves running sends bob the key, and he reads it"
else bad "a watcher alice leaves running sends bob the key, and he reads it" "$(dock logs "$PROJECT-sync" 2>&1)"; fi
says "the watcher says what it did" "rotated the key of 'shared-watch'" dock logs "$PROJECT-sync"
says "the watcher sends fc-carol nothing either, and says how to trust her" \
    "not shared yet: 'shared-auto' to fc-carol: .*bbk share trust fc-carol" dock logs "$PROJECT-sync"
dock rm -f "$PROJECT-sync" >/dev/null
refuse "fc-carol still can't read shared-auto" 'Asked alice for it' bbk fc-carol get -D e2e shared-auto
expect "alice checks fc-carol's fingerprint with her, and trusts it" \
    bbk alice share trust fc-carol "$FC_FP"
says "then alice's next sync sends fc-carol the key that waited" \
    "shared the key to 'shared-auto' to fc-carol" bbk alice sync --yes --to fc-carol
reads "fc-carol reads shared-auto" "$SHARED" bbk fc-carol get -D e2e shared-auto

echo "== K-of-N approval: the two-person rule"
# request_of WHO ARGS...: the id of the approval request a refused get opens.
# The get is meant to fail, and pipefail must not end the script over it.
request_of() { { bbk "$@" 2>&1 || true; } | grep -oE 'request [0-9a-f]+' | head -n 1 | cut -d' ' -f2 || true; }
CAROL=$(bbk admin client create carol 2>/dev/null) || true
expect "admin creates client carol" test -n "$CAROL"
expect "carol logs in" login carol "$CAROL"
expect "admin stores app-quorum in e2e: 2 of {bob, carol} must approve" \
    bbk admin put -D e2e app-quorum "$SECRET" --quorum 2 --signatories bob,carol
refuse "a quorum of 2 from bob,bob is refused: that's one signatory" 'distinct signatories' \
    bbk admin put -D e2e app-dup "$SECRET" --quorum 2 --signatories bob,bob
refuse "alice, with read on app-*, still needs approval" 'approval_required' \
    bbk alice get -D e2e app-quorum
REQ=$(request_of alice get -D e2e app-quorum)
expect "the refusal names alice's request" test -n "$REQ"
# The decoy attack: a request alice opens on an item whose policy she wrote
# herself, approved under that policy, must not release the real item.
expect "alice stores a decoy app-quorum in her own domain, bob alone to approve" \
    bbk alice put app-quorum decoy --quorum 1 --signatories bob
DECOY=$(request_of alice get app-quorum)
expect "bob approves the decoy's request" bbk bob approve "$DECOY"
refuse "the decoy's approved request doesn't release the real app-quorum" 'approval_pending' \
    bbk alice get -D e2e app-quorum --request-id "$DECOY"
reads "it releases only the decoy it was opened for" "decoy" \
    bbk alice get app-quorum --request-id "$DECOY"
expect "alice stores self-check, with herself as its only signatory" \
    bbk alice put self-check "$SECRET" --quorum 1 --signatories alice
SELF=$(request_of alice get self-check)
refuse "alice can't approve her own request" "can't approve your own request" \
    bbk alice approve "$SELF"
refuse "nor pre-approve her own reads" 'pre-approve their own reads' \
    bbk alice grants add alice 'self-*' --ttl-hours 1
expect "bob approves alice's request for the real app-quorum" bbk bob approve "$REQ"
refuse "one approval of the two required isn't enough" 'approval_pending' \
    bbk alice get -D e2e app-quorum --request-id "$REQ"
expect "carol approves it too" bbk carol approve "$REQ"
reads "with both, alice reads app-quorum" "$SECRET" \
    bbk alice get -D e2e app-quorum --request-id "$REQ"
refuse "and the request is used up" 'approval_pending' \
    bbk alice get -D e2e app-quorum --request-id "$REQ"

# No valid TOTP code can be made here, so these show only what holds without
# one: a pending authenticator opens nothing, and enrollment can't be redone
# or reset by just anyone.
echo "== MFA: enrollment, the gates, and an admin's reset"
MFA_BUNDLE=$(bbk admin client create mfa-carol 2>/dev/null) || true
expect "admin creates client mfa-carol" test -n "$MFA_BUNDLE"
expect "mfa-carol logs in" login mfa-carol "$MFA_BUNDLE"
expect "mfa-carol stores a secret that requires MFA" \
    bbk mfa-carol put -D '~mfa-carol' mfa-guarded "$SECRET" --mfa-required
expect "and a file" bbk_sh mfa-carol \
    "printf x > /tmp/f && /opt/blackbook/bin/bbk file put -D '~mfa-carol' /tmp/f -n mfa-file --mfa-required"
expect "and a managed key" bbk mfa-carol key create -D '~mfa-carol' mfa-key -M
refuse "reading the secret without a code is refused" '\[mfa_required\]' \
    bbk mfa-carol get -D '~mfa-carol' mfa-guarded
refuse "with no authenticator, no code passes" '\[mfa_not_enrolled\]' \
    bbk mfa-carol --mfa 123456 get -D '~mfa-carol' mfa-guarded
says "mfa-carol starts enrolling an authenticator" 'otpauth://' bbk mfa-carol mfa enroll
refuse "the pending one passes no check: not for the secret" '\[mfa_not_enrolled\]' \
    bbk mfa-carol --mfa 123456 get -D '~mfa-carol' mfa-guarded
refuse "nor the file" '\[mfa_not_enrolled\]' \
    bbk mfa-carol --mfa 123456 file get -D '~mfa-carol' mfa-file /tmp/mfa-out
refuse "nor the managed key" '\[mfa_not_enrolled\]' \
    bbk mfa-carol --mfa 123456 crypto encrypt -D '~mfa-carol' -k mfa-key --text hello
refuse "a second enroll while one is pending is refused" '\[mfa_pending\]' bbk mfa-carol mfa enroll
refuse "a malformed code doesn't verify it" '\[mfa_failed\]' bbk mfa-carol mfa verify abcdef
refuse "mfa-carol can't reset anyone's MFA (admin only)" '\[forbidden\]' \
    bbk mfa-carol client mfa-reset mfa-carol --yes
refuse "admin can't reset their own MFA" '\[self_reset\]' bbk admin client mfa-reset admin --yes
expect "admin resets mfa-carol's MFA" bbk admin client mfa-reset mfa-carol --yes
says "after which mfa-carol can enroll afresh" 'otpauth://' bbk mfa-carol mfa enroll
says "the audit log has the reset" 'mfa\.reset' bbk admin audit

echo "== first-run credentials and private keys on the data volume"
# The admin logged in long ago (its first request deleted the bundle), and the
# CA and server private keys rest sealed under the master key, not as PEM.
expect "the admin's first login deleted the first-run bundle, token, key and cert" \
    compose exec -T blackbook sh -c 'cd /opt/blackbook/data &&
        for f in admin-bundle.json admin-token admin-key.pem admin-cert.pem; do
            [ ! -e "$f" ] || { echo "$f is still there"; exit 1; }; done'
expect "the CA and server private keys are sealed; the plaintext paths hold only a tombstone" \
    compose exec -T blackbook sh -c 'cd /opt/blackbook/data &&
        [ "$(head -c 30 ca.key)" = BLACKBOOK-SEALED-KEY-TOMBSTONE ] &&
        [ "$(head -c 30 server.key)" = BLACKBOOK-SEALED-KEY-TOMBSTONE ] &&
        ! grep -q "PRIVATE KEY" ca.key server.key &&
        [ -s ca.key.sealed ] && [ -s server.key.sealed ] &&
        [ "$(head -c 8 ca.key.sealed)" = BBKSEAL1 ] && [ "$(head -c 8 server.key.sealed)" = BBKSEAL1 ] &&
        ! grep -q "PRIVATE KEY" ca.key.sealed server.key.sealed'
expect "ca.crt stays public plaintext" \
    compose exec -T blackbook grep -q "BEGIN CERTIFICATE" /opt/blackbook/data/ca.crt

echo "== audit tamper evidence"
# The legitimate paths first. Tampering that has to be noticed comes at the
# very end, since verification fails from then on.
# db SQL: run it as the database's superuser. dbapp SQL: as the server's role.
# shellcheck disable=SC2016 # expanded in the container, which has the password
db() { compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -qAtc "$1"' sh "$1"; }
dbapp() { db "SET ROLE blackbook_app; $1"; }
same "the audit tables have an owner of their own" "blackbook_audit_owner" \
    db "SELECT DISTINCT tableowner FROM pg_tables WHERE tablename LIKE 'blackbook_audit%'"
expect "the script that did that runs again on a database in use, as it does after an upgrade" \
    compose exec -T postgres bash /docker-entrypoint-initdb.d/02-blackbook-audit-owner.sh
refuse "the server's role can't delete audit entries" 'permission denied' dbapp "DELETE FROM blackbook_audit"
refuse "or change them" 'permission denied' dbapp "UPDATE blackbook_audit SET action = 'x'"
refuse "or truncate the log" 'permission denied' dbapp "TRUNCATE blackbook_audit"
refuse "or switch off the append-only trigger" 'must be owner' \
    dbapp "ALTER TABLE blackbook_audit DISABLE TRIGGER ALL"
refuse "or prune the newest entry" 'never deletes the newest' dbapp "SELECT blackbook_audit_prune(
    (SELECT coalesce(max(archived_through_id), 0) FROM blackbook_audit_anchors),
    (SELECT max(id) FROM blackbook_audit), 1, 'x', 'x', 'x')"
says "audit --verify checks the head checkpoint the server wrote at startup" \
    'audit chain OK .*checkpointed head \(row id [0-9]+\) is intact' bbk admin audit --verify
out=$(bbk admin audit --archive --keep-last 3 --prune 2>&1) || true
if [[ $out =~ pruned\ [1-9] ]]; then ok "a prune deletes the archived rows (the append-only trigger lets it through)"
else bad "a prune deletes the archived rows (the append-only trigger lets it through)" "$out"; fi
archive=$(printf '%s\n' "$out" | grep -o 'audit-[0-9]*-[0-9]*-[0-9TZ]*\.bbka' | head -n1 || true)
says "the archive it wrote verifies" "archive '.*' OK" bbk admin audit --verify-archive "${archive:-none}"
says "the live chain verifies from the prune's MAC'd anchor" \
    'audit chain OK .*after the archive anchor at id [0-9]+' bbk admin audit --verify
says "a second prune continues from the first anchor" 'pruned [1-9]' \
    bbk admin audit --archive --keep-last 2 --prune
says "and the chain still verifies" 'audit chain OK .*after the archive anchor' bbk admin audit --verify
says "accept-anchor leaves an authenticated anchor alone" 'already authenticated' \
    bbk admin audit --accept-anchor
refuse "alice can't accept an anchor (admin only)" '\[forbidden\]' bbk alice audit --accept-anchor

echo "== logs carry no names, tokens or key material"
LOGTAG="logs-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
expect "admin creates domain $LOGTAG-dom" bbk admin domain create "$LOGTAG-dom"
expect "admin adds alice to it" bbk admin domain add-member "$LOGTAG-dom" alice
expect "admin stores a secret in it" bbk admin put -D "$LOGTAG-dom" "$LOGTAG-secret" "$SECRET"
expect "resident, external-key and K-of-N uploads send their key material in headers" bbk_sh admin "
    printf 'resident body' > /tmp/$LOGTAG-res && printf 'external body' > /tmp/$LOGTAG-ext &&
    /opt/blackbook/bin/bbk file put -D $LOGTAG-dom /tmp/$LOGTAG-res --external-data >/dev/null &&
    /opt/blackbook/bin/bbk file put -D $LOGTAG-dom /tmp/$LOGTAG-ext --external-key >/dev/null &&
    /opt/blackbook/bin/bbk file put -D $LOGTAG-dom /tmp/$LOGTAG-ext --name $LOGTAG-kofn -q 1 -s alice >/dev/null &&
    /opt/blackbook/bin/bbk file get -D $LOGTAG-dom $LOGTAG-res /tmp/back >/dev/null &&
    [ \"\$(cat /tmp/back)\" = 'resident body' ]"
lacks "bbk -L trace prints no item or domain name, and no token" "$LOGTAG|[Bb]earer|bbk_[A-Za-z0-9_-]{43}" \
    bbk admin -L trace get -D "$LOGTAG-dom" "$LOGTAG-secret"
# An older bbk put a resident file's key half in the query string. The server
# must refuse it, not store it.
# The admin's certificate and key come from the first-run bundle read at the
# start: the server deleted its own copies at the admin's first login.
bundle_field() { printf '%s\n' "$ADMIN_BUNDLE" | sed -n "s/^ *\"$1\": *\"\(.*\)\",\{0,1\}\$/\1/p"; }
printf '%b' "$(bundle_field cert_pem)" |
    dock run --rm -i -v "$PROJECT-ca:/ca" "$BUSYBOX" sh -c 'cat > /ca/admin.crt'
printf '%b' "$(bundle_field key_pem)" |
    dock run --rm -i -v "$PROJECT-ca:/ca" "$BUSYBOX" sh -c 'cat > /ca/admin.key'
LEGACY_KC=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE
legacy=$(dock run --rm --network "$NET" -v "$PROJECT-ca:/ca:ro" "$CURL" -s --curves X25519MLKEM768 \
    --cacert /ca/ca.crt --cert /ca/admin.crt --key /ca/admin.key -H "Authorization: Bearer $TOKEN" \
    -X PUT --data-binary x \
    "https://blackbook:8443/api/v1/files/$LOGTAG-legacy?resident=true&key_component=$LEGACY_KC%3D" 2>&1) || true
if [[ $legacy =~ client_outdated ]] && [[ $legacy =~ "update bbk" ]]; then
    ok "the server refuses a key half in the URL, and says to update bbk"
else bad "the server refuses a key half in the URL, and says to update bbk" "$legacy"; fi
refuse "and stores nothing" 'not.found' bbk admin file get "$LOGTAG-legacy" /tmp/legacy
applog=$(compose logs --no-color blackbook 2>&1)
leaks=$(grep -E "$LOGTAG|e2e-db-password|app-db-password|shared-token|shared-once|$LEGACY_KC|key_component|[?]domain=" <<<"$applog" | head -n 5 || true)
if [ -z "$leaks" ]; then ok "the server log names no item, domain or file, and holds no key half"
else bad "the server log names no item, domain or file, and holds no key half" "$leaks"; fi
if [[ $applog == *"PUT /api/v1/files/{name} 201 "* ]] && [[ $applog == *"PUT /api/v1/files/{name} 400 "* ]]; then
    ok "it logs requests by route pattern and status"
else bad "it logs requests by route pattern and status" "$(tail -n 20 <<<"$applog")"; fi

echo "== client-local trust: names, re-login, the unlock cache, download paths"
# relogin WHO BUNDLE [LOGIN-ARGS...]: `login` to WHO's existing profile.
relogin() { local who=$1 bundle=$2; shift 2; printf '%s' "$bundle" | bbk "$who" login "$@" -; }
for n in '../cn-evil' 'cn\evil' 'cn:evil' 'cn@evil' '~cn-evil' '.cn-evil' 'cn evil' 'con'; do
    refuse "a new client can't be named '$n'" 'validation_error' bbk admin client create "$n"
done
refuse "a profile name that's a path is refused" "can't be a profile name" bbk_sh alice \
    '/opt/blackbook/bin/bbk -P ../cn-x whoami'
refuse "bob's bundle (same CA, another identity) can't log in over alice's profile" \
    'another identity' relogin alice "$BOB" --server https://blackbook:8443
refuse "a re-login moved by -s to a server that doesn't answer fails there" 'error sending request' \
    relogin alice "$ALICE" --server https://127.0.0.1:9
refuse "--replace still needs the new server to answer" 'error sending request' \
    relogin alice "$ALICE" --server https://127.0.0.1:9 --replace
expect "and alice's profile is untouched" bbk alice whoami
says_both "a bundle naming another URL for the same CA keeps alice's own URL and key" \
    'keeps its own URL' 'Carried the existing client master key' \
    relogin alice "${ALICE//blackbook:8443/127.0.0.1:9}"
refuse "unlock refuses more than 24 hours" '1 to 1440' bbk alice unlock --ttl-minutes 1441
expect "lock clears the key login cached" bbk alice lock
expect "a command that asks for the passphrase caches no key" bbk_sh alice \
    '/opt/blackbook/bin/bbk whoami >/dev/null && test ! -e "$HOME/.bbk/agent/alice"'
same "unlock caches it in a 0700 directory, in a 0600 file" "700 600" bbk_sh alice \
    '/opt/blackbook/bin/bbk unlock -t 5 >/dev/null && echo $(stat -c %a "$HOME/.bbk/agent" "$HOME/.bbk/agent/alice")'
expect "the key in it is sealed, and opens the profile in the next container" bbk_sh alice \
    'grep -q "\"sealed\"" "$HOME/.bbk/agent/alice" && ! grep -q "\"kek\"" "$HOME/.bbk/agent/alice" &&
     env -u BLACKBOOK_PASSPHRASE BLACKBOOK_NO_PROMPT=1 /opt/blackbook/bin/bbk whoami'
expect "a key an older bbk stored in the open is swept at the next start" bbk_sh alice \
    'printf "{\"kek\":\"AAAA\",\"expires_at\":1}" > "$HOME/.bbk/agent/alice" &&
     /opt/blackbook/bin/bbk profile ls >/dev/null && test ! -e "$HOME/.bbk/agent/alice"'
expect "admin stores a file named like a dotfile" bbk_sh admin \
    'printf x > /tmp/f && /opt/blackbook/bin/bbk file put /tmp/f --name .dl-dotfile >/dev/null'
refuse "file get with no PATH won't write a dotfile into the current directory" 'file get NAME PATH' \
    bbk_sh admin 'cd /tmp && /opt/blackbook/bin/bbk file get .dl-dotfile'
expect "given a PATH, it writes it there" bbk_sh admin \
    'cd /tmp && /opt/blackbook/bin/bbk file get .dl-dotfile ./.dl-dotfile && test -f /tmp/.dl-dotfile'
expect "with no PATH, a plain name lands in the current directory" bbk_sh admin \
    'cd /tmp && /opt/blackbook/bin/bbk file get blob && test -s /tmp/blob'
refuse "but never over a file that's already there" 'already exists' bbk_sh admin \
    'cd /tmp && printf old > blob && /opt/blackbook/bin/bbk file get blob'

echo "== web console: launch token, Host and Origin, allow-list, local paths"
# The console listens on all interfaces, as under the Docker wrapper; curl
# shares its network namespace, so 127.0.0.1:8088 is the console. (This test
# container keeps Docker's default log driver, which is how it reads the token.)
mapfile -t A < <(cli_args alice)
refuse "the console won't take your home directory as its file directory" 'home directory' \
    bbk alice web --bind 127.0.0.1:0 --dir /home/blackbook
refuse "nor one that holds secrets/" 'holds `secrets`' \
    bbk_sh alice 'mkdir -p /tmp/web-co/secrets && exec /opt/blackbook/bin/bbk web --bind 127.0.0.1:0 --dir /tmp/web-co'
refuse "the console, plain HTTP, won't listen on a network address" 'plain HTTP.*loopback' \
    bbk alice web --bind 192.0.2.10:0
dock run -d --name "$PROJECT-webui" "${A[@]}" "$IMAGE" web --bind 0.0.0.0:8088 --dir /tmp/bbk-web >/dev/null
WEBTOK=""
for _ in $(seq 30); do
    WEBTOK=$(dock logs "$PROJECT-webui" 2>&1 | grep -oE '#token=[0-9a-f]{64}' | head -n 1 | cut -d= -f2) || true
    [ -n "$WEBTOK" ] && break
    sleep 1
done
expect "the console prints an address with a 256-bit launch token" test "${#WEBTOK}" -eq 64
says "the address it prints is loopback, even bound to 0.0.0.0" 'http://127.0.0.1:8088/#token=' \
    dock logs "$PROJECT-webui"
web() { dock run --rm --network "container:$PROJECT-webui" "$CURL" -s --max-time 60 "$@"; }
# webcode NAME WANT CURL-ARGS...: the HTTP status is one of WANT (a regex).
webcode() {
    local name=$1 want=$2 code; shift 2
    code=$(web -o /dev/null -w '%{http_code}' "$@" || true)
    if [[ $code =~ ^($want)$ ]]; then ok "$name ($code)"; else bad "$name (got HTTP $code)"; fi
}
WURL=http://127.0.0.1:8088
WJSON='Content-Type: application/json'
WAUTH="X-Blackbook-Console-Token: $WEBTOK"
# webrun LINE: POST a command line to /run with the token; prints the JSON reply.
webrun() { web -X POST -H "$WJSON" -H "$WAUTH" --data-binary "{\"line\":\"$1\"}" "$WURL/run"; }
webcode "the page itself is served without the token" 200 "$WURL/"
says "with a strict Content-Security-Policy" "[Cc]ontent-[Ss]ecurity-[Pp]olicy: default-src 'none'; script-src 'self'" \
    web -D - -o /dev/null "$WURL/"
webcode "/run without the token is refused" 401 -X POST -H "$WJSON" --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "/run with a wrong token is refused" 401 -X POST -H "$WJSON" \
    -H "X-Blackbook-Console-Token: $(printf '0%.0s' $(seq 64))" --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "the token in a query string doesn't count" 401 -X POST -H "$WJSON" \
    --data-binary '{"line":"whoami"}' "$WURL/run?token=$WEBTOK"
webcode "the token in a cookie doesn't count" 401 -X POST -H "$WJSON" -H "Cookie: token=$WEBTOK" \
    --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "the dashboard API needs the token too" 401 -X POST -H "$WJSON" --data-binary '{}' "$WURL/api/ui/secrets"
webcode "and isn't served over GET" '404|405' -H "$WAUTH" "$WURL/api/ui/secrets"
webcode "a rebound Host is refused, even with the token" 403 -X POST -H "$WJSON" -H "$WAUTH" \
    -H "Host: rebind.example:8088" --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "so is the container's own name on the Docker network" 403 -X POST -H "$WJSON" -H "$WAUTH" \
    -H "Host: $PROJECT-webui:8088" --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "a foreign Origin is refused, even with the token" 403 -X POST -H "$WJSON" -H "$WAUTH" \
    -H "Origin: http://evil.example" --data-binary '{"line":"whoami"}' "$WURL/run"
webcode "localhost at the bound port is fine" 200 -X POST -H "$WJSON" -H "$WAUTH" \
    -H "Host: localhost:8088" -H "Origin: http://localhost:8088" --data-binary '{"line":"whoami"}' "$WURL/run"
says "with the token it runs alice's commands" 'alice' webrun 'whoami'
says "it refuses a second console hidden behind -P (the old blocklist bypass)" \
    'refused by the web console' webrun '-P x web -b 0.0.0.0:9999'
webcode "and no second console started" 000 "http://127.0.0.1:9999/"
says "it refuses the API server" 'refused by the web console' webrun '--profile=x server -b 0.0.0.0:8443'
says "it refuses tunnels" 'refused by the web console' webrun 'tunnel accept --from bob --allow 127.0.0.1:8088'
says "it refuses sync --auto" 'refused by the web console' webrun 'sync --auto on'
says "it refuses login" 'refused by the web console' webrun 'login -'
says "it refuses reset, which would delete the profile it runs on" 'refused by the web console' \
    webrun 'reset --yes'
says "it refuses reading a file outside its directory" 'refused by the web console' \
    webrun 'file put /etc/passwd'
says "or writing one" 'refused by the web console' webrun 'crypto keygen -o ../web-k.json'
says "a file name without PATH is the output path, so it's checked too" 'refused by the web console' \
    webrun 'file get ../../web-x'
says "a profile name can't climb out of ~/.bbk/profiles" 'refused by the web console' \
    webrun '-P ../../x ls'
says "--help is answered without running anything" 'Usage' webrun '--help'
dock rm -f "$PROJECT-webui" >/dev/null

echo "== MFA required of administrators"
# totp SECRET STEP: the 6-digit code of a base32 secret for a 30-second time step.
totp() {
    local a=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 bits="" hex="" msg="" i b n c h o
    for ((i = 0; i < ${#1}; i++)); do
        c=${a%%"${1:i:1}"*}; n=${#c}
        for ((b = 16; b; b /= 2)); do bits+=$(((n & b) != 0)); done
    done
    for ((i = 0; i + 8 <= ${#bits}; i += 8)); do hex+=$(printf '%02x' "$((2#${bits:i:8}))"); done
    for ((i = 56; i >= 0; i -= 8)); do msg+=$(printf '\\x%02x' $((($2 >> i) & 255))); done
    # shellcheck disable=SC2059 # msg is the escapes to print
    h=$(printf "$msg" | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$hex" | grep -oE '[0-9a-f]{40}$')
    o=$((16#${h:39:1} * 2))
    printf '%06d' $(((16#${h:o:8} & 0x7fffffff) % 1000000))
}
# The RFC 6238 test vector, so a wrong generator can't pass for a server bug.
same "the test's own TOTP codes are right" 287082 totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ 1
# fresh: sets CODE to one not used yet. Each code works once, so this may wait.
LASTSTEP=0
fresh() {
    while [ $(($(date +%s) / 30 + 1)) -le "$LASTSTEP" ]; do sleep 1; done
    LASTSTEP=$(($(date +%s) / 30 + 1)); CODE=$(totp "$SEED" "$LASTSTEP")
}
require_mfa() {
    sed -i "s/^BLACKBOOK_REQUIRE_MFA=.*/BLACKBOOK_REQUIRE_MFA=$1/" "$WORK/.env"
    compose up -d --wait --wait-timeout 120 --no-build
}
enroll_admin() { SEED=$(bbk admin mfa enroll 2>&1 | grep -oE 'secret=[A-Z2-7]+' | head -n 1 | cut -d= -f2); }
expect "the server restarts with its default, which requires it of administrators" require_mfa privileged
refuse "an admin without MFA can't list secrets" 'mfa_setup_required' bbk admin ls
refuse "nor read one" 'mfa_setup_required' bbk admin get e2e-db-password
refuse "nor create a client" 'mfa_setup_required' bbk admin client create req-x
says "but can ask who it is" 'admin' bbk admin whoami
expect "a client that administers only its own domain is unaffected" bbk alice ls
enroll_admin
refuse "adding an authenticator isn't enough until it's verified" 'mfa_setup_required' bbk admin ls
fresh; expect "admin verifies it" bbk admin mfa verify "$CODE"
same "and can work again" "$SECRET" bbk admin get e2e-db-password
refuse "creating a client still takes a code" 'mfa_required' bbk admin client create req-x
expect "making alice an admin of e2e" bbk admin domain add-member e2e alice -r admin
refuse "puts her under the requirement too" 'mfa_setup_required' bbk alice ls
fresh; expect "admin exempts her" bbk admin --mfa "$CODE" mfa exempt alice
expect "and she can work again" bbk alice ls
says "the rule is listed" 'exempt +alice' bbk admin mfa rules
fresh; refuse "no rule exempts a global admin" 'not_exemptible' bbk admin --mfa "$CODE" mfa exempt admin
refuse "alice can't change the rules" '\[forbidden\]' bbk alice mfa exempt bob
says "the server's operator can clear a lost authenticator" 'Cleared the authenticator' \
    compose exec -T blackbook /opt/blackbook/bin/bbk mfa-recover admin
refuse "which puts the admin back to setting one up" 'mfa_setup_required' bbk admin ls
enroll_admin
fresh; expect "and it can" bbk admin mfa verify "$CODE"
expect "BLACKBOOK_REQUIRE_MFA=none turns the requirement off" require_mfa none

echo "== audit and persistence"
says "audit log hash chain verifies" 'audit chain OK' bbk admin audit --verify
compose restart blackbook >/dev/null 2>&1
compose up -d --wait --wait-timeout 120 --no-build >/dev/null 2>&1
same "the secret survives a server restart (master key unwrapped from the keyfile)" "$SECRET" bbk admin get e2e-db-password
says "the audit log still verifies after a restart (the head checkpoint persisted)" \
    'audit chain OK .*checkpointed head' bbk admin audit --verify

echo "== reset: everything bbk keeps on a machine (bob's, last)"
refuse "reset won't run without a terminal to confirm on, unless --yes" 'Pass --yes' bbk bob reset
says "so it deleted nothing" 'bob' bbk bob whoami
# In one container, as /tmp doesn't outlive it: an unlocked profile, a
# resident file, a file of bob's own in ~/.bbk, and a link from there to a
# file elsewhere. Then the reset, and what's left.
if OUT=$(bbk_sh bob 'b=/opt/blackbook/bin/bbk; set -e
    printf resident > /tmp/r; $b file put /tmp/r --name reset-resident --external >/dev/null
    $b unlock -t 5 >/dev/null
    printf mine > "$HOME/.bbk/notes.txt"
    printf elsewhere > /tmp/elsewhere; ln -s /tmp/elsewhere "$HOME/.bbk/profiles/link.json"
    $b reset --yes
    echo "left: $(ls -A "$HOME/.bbk") / $(cat /tmp/elsewhere)"' 2>&1); then
    ok "bob resets his machine with --yes"
else bad "bob resets his machine with --yes" "$OUT"; fi
has() { if [[ $OUT =~ $2 ]]; then ok "$1"; else bad "$1" "$OUT"; fi; }
has "it says first what it will delete" '1 profile: bob'
has "including the cached unlock key and the resident file" '1 cached unlock key.*[0-9]+ resident files?,'
has "and what it leaves, since bbk didn't make it" "Left alone, since bbk didn't make them: [^ ]*notes.txt"
has "it deletes the link, and not the file it points to" 'Deleted 1 link.*left: notes.txt / elsewhere'
refuse "afterwards bob isn't logged in" 'not logged in' bbk bob whoami
says "and a second reset has nothing to do" 'Nothing to reset' bbk bob reset

echo "== limits and protections hold"
expect "admin stores capped in e2e" bbk admin put -D e2e capped "$SECRET"
expect "admin lets alice read it 3 times" bbk admin acl grant -D e2e alice capped --read --max-uses 3
expect "admin removes alice's domain-admin role, which would need no rule" \
    bbk admin domain add-member e2e alice -r user
got=0; pids=()
for _ in 1 2 3 4 5 6 7 8 9 10; do bbk alice get -D e2e capped >/dev/null 2>&1 & pids+=($!); done
for p in "${pids[@]}"; do if wait "$p"; then got=$((got + 1)); fi; done
if [ "$got" -eq 3 ]; then ok "of 10 reads at once, 3 get it"; else bad "of 10 reads at once, 3 get it" "$got did"; fi
refuse "a rule with no uses at all is refused" 'max_uses must be at least 1' \
    bbk admin acl grant -D e2e alice capped --read --max-uses 0
refuse "overwriting an item doesn't pretend to protect it" 'protections_differ' \
    bbk admin put -D e2e capped changed --overwrite --mfa-required
same "and leaves it as it was" "$SECRET" bbk admin get -D e2e capped
expect "admin creates a signing key" bbk admin key create -D e2e e2e-signer --type ed25519
JWSIN="$(printf '{"alg":"EdDSA"}' | base64 | tr -d '=\n').$(printf '{"sub":"admin"}' | base64 | tr -d '=\n')"
refuse "it won't sign a token's bytes as raw data" 'token_input' \
    bbk admin crypto sign -D e2e -k e2e-signer --text "$JWSIN"
expect "it signs anything else" bbk admin crypto sign -D e2e -k e2e-signer --text "release 1.2.3"
JWT=$(bbk admin crypto token issue -D e2e -k e2e-signer --sub e2e --ttl 5m 2>/dev/null | grep -oE 'ey[A-Za-z0-9_.-]+' | head -n 1 || true)
says "and the token operation's tokens verify" '"?e2e"?' bbk admin crypto token verify -D e2e -k e2e-signer "${JWT:-none}"

echo "== changing the master keyfile"
openssl rand 32 > "$WORK/secrets/new_keyfile"
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 1000 ]; then chmod 644 "$WORK/secrets/new_keyfile"; fi
says "rekey-dek wraps the master key under a new one, with the server up" 'under the new keyfile' \
    compose run --rm --no-deps -T -v "$WORK/secrets/new_keyfile:/run/new_keyfile:ro" \
    blackbook rekey-dek --new-keyfile /run/new_keyfile
same "the running server goes on" "$SECRET" bbk admin get e2e-db-password
# In place: the container has this very file mounted.
cat "$WORK/secrets/new_keyfile" > "$WORK/secrets/master_keyfile"
expect "it restarts with the new keyfile" compose restart blackbook
expect "and is healthy on it" compose up -d --wait --wait-timeout 120 --no-build blackbook
same "with every secret as it was" "$SECRET" bbk admin get e2e-db-password

echo "== replacing the server's CA"
rotate_ca() { compose exec -T blackbook /opt/blackbook/bin/bbk rotate-ca "$@"; }
expect "alice seals an item under her own client master key" bbk alice put ca-ext "$SECRET" --external-key
refuse "rotate-ca asks first, so without a terminal it needs --yes" 'nothing was changed' rotate_ca
refuse "it won't leave the server without an admin" 'no active admin' rotate_ca --yes --admin alice
expect "neither changed anything" bbk alice whoami
NEWADMIN=$(rotate_ca --yes 2>"$WORK/rotate-ca.txt") || true
CAFP=$(grep -oE '^ +[0-9a-f]{64}$' "$WORK/rotate-ca.txt" | tr -d ' ' || true)
if [ -n "$NEWADMIN" ] && [ "${#CAFP}" -eq 64 ]; then ok "with it, it prints the admin's new bundle and the CA's fingerprint"
else bad "with it, it prints the admin's new bundle and the CA's fingerprint" "$(cat "$WORK/rotate-ca.txt")"; fi
expect "the server restarts with the new CA" compose restart blackbook
expect "and is healthy" compose up -d --wait --wait-timeout 120 --no-build blackbook
refuse "alice, pinned to the old CA, doesn't accept the server" 'invalid peer certificate' bbk alice whoami
refuse "the new bundle alone doesn't move a profile to the new CA" 'has a different CA' \
    relogin admin "$NEWADMIN" --server https://blackbook:8443
refuse "nor does it with another fingerprint" "doesn't have that fingerprint" \
    relogin admin "$NEWADMIN" --server https://blackbook:8443 --new-ca "$(printf '0%.0s' $(seq 64))"
says_both "with the right one the admin is back, with the same client master key" \
    "pinned to the server's new CA" 'Carried the existing client master key' \
    relogin admin "$NEWADMIN" --server https://blackbook:8443 --new-ca "$CAFP"
fresh; NEWALICE=$(bbk admin --mfa "$CODE" client rotate alice 2>/dev/null) || true
says "and issues alice's bundle, which moves her too" "pinned to the server's new CA" \
    relogin alice "$NEWALICE" --server https://blackbook:8443 --new-ca "$CAFP"
reads "her item still opens" "$SECRET" bbk alice get ca-ext
says "the replacement is in the audit log" 'ca\.rotate' bbk admin audit

echo "== audit entries deleted by the database's superuser"
expect "the superuser deletes the newest entries behind the trigger's back" db "BEGIN;
    ALTER TABLE blackbook_audit DISABLE TRIGGER ALL;
    DELETE FROM blackbook_audit WHERE id > (SELECT max(id) - 2 FROM blackbook_audit);
    ALTER TABLE blackbook_audit ENABLE ALWAYS TRIGGER blackbook_audit_append_only; COMMIT"
refuse "audit --verify notices" 'audit chain BROKEN' bbk admin audit --verify
expect "the server restarts" compose restart blackbook
expect "and is healthy again" compose up -d --wait blackbook
refuse "audit --verify still fails" 'audit chain BROKEN' bbk admin audit --verify

echo
if [ "$failures" -eq 0 ]; then echo "e2e: all checks passed"; else echo "e2e: $failures check(s) failed"; exit 1; fi
