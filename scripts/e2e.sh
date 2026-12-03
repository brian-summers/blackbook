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
# that the server negotiated it.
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
# regex). curl runs in a container on the stack's network and offers only
# classical key exchange, standing in for any non-bbk TLS client.
status() {
    local name=$1 want=$2 path=$3 code; shift 3
    code=$(dock run --rm --network "$NET" -v "$PROJECT-ca:/ca:ro" "$CURL" -s -o /dev/null \
        -w '%{http_code}' --curves X25519:P-256 --cacert /ca/ca.crt "$@" "https://blackbook:8443$path" || true)
    if [[ $code =~ ^($want)$ ]]; then ok "$name ($code)"; else bad "$name (got HTTP $code)"; fi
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
cp "$ROOT/scripts/01-blackbook-roles.sh" "$ROOT/scripts/postgres-entrypoint.sh" \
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

echo "== server, seen from a classical TLS client (curl)"
status "health check answers over the pinned CA" 200 /health
status "API refuses a request with no credentials" '401|403' /api/v1/whoami
status "API refuses a valid token without its client certificate" '401|403' /api/v1/whoami \
    -H "Authorization: Bearer $TOKEN"

echo "== admin"
expect "admin logs in with the first-run bundle" login admin "$ADMIN_BUNDLE"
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
dock run -d --name "$PROJECT-web" --network "$NET" --network-alias e2e-web "$BUSYBOX" sh -c \
    'mkdir /www && head -c 1048576 /dev/urandom > /www/blob && sha256sum /www/blob > /www/blob.sha256 && exec httpd -f -p 8080 -h /www' >/dev/null
mapfile -t A < <(cli_args bob)
dock run -d --name "$PROJECT-bob" "${A[@]}" "$IMAGE" tunnel accept --from alice --wait-timeout 60 >/dev/null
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

echo "== sharing the key of an item encrypted client-side"
SHARED="shared-value-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
CHANGED="changed-value-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
NEWPHRASE="new e2e passphrase $$"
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
refuse "the server can't read it either: admin passes the ACL, but has no key" 'Asked alice for it' \
    bbk admin get -D e2e shared-token
says "alice sees bob's requests" 'e2e/shared-token → bob' bbk alice share ls
says "and that shared-once, bob being a new reader, needs a new key first" \
    'secret e2e/shared-once  \(new reader: bob\)' bbk alice share ls
says "and that shared-phrase needs a new passphrase" \
    'secret e2e/shared-phrase  \(new reader: bob\)' bbk alice share ls
refuse "sync sends nothing from a script without --yes" 'pass --yes' bbk alice sync
says_both "alice rotates the keys, then sends bob the new ones" \
    "rotated the key of 'shared-once'" "shared the key to 'shared-once' to bob" \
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
BOB_FP=$(bbk bob share whoami 2>/dev/null | sed 's/^bob: //')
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
dock rm -f "$PROJECT-sync" >/dev/null

echo "== web console: launch token, Host and Origin, allow-list, local paths"
# The console listens on all interfaces, as under the Docker wrapper; curl
# shares its network namespace, so 127.0.0.1:8088 is the console. (This test
# container keeps Docker's default log driver, which is how it reads the token.)
mapfile -t A < <(cli_args alice)
refuse "the console won't take your home directory as its file directory" 'home directory' \
    bbk alice web --bind 127.0.0.1:0 --dir /home/blackbook
refuse "nor one that holds secrets/" 'holds `secrets`' \
    bbk_sh alice 'mkdir -p /tmp/web-co/secrets && exec /opt/blackbook/bin/bbk web --bind 127.0.0.1:0 --dir /tmp/web-co'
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
says "it refuses tunnels" 'refused by the web console' webrun 'tunnel accept'
says "it refuses sync --auto" 'refused by the web console' webrun 'sync --auto on'
says "it refuses login" 'refused by the web console' webrun 'login -'
says "it refuses reading a file outside its directory" 'refused by the web console' \
    webrun 'file put /etc/passwd'
says "or writing one" 'refused by the web console' webrun 'crypto keygen -o ../web-k.json'
says "a file name without PATH is the output path, so it's checked too" 'refused by the web console' \
    webrun 'file get ../../web-x'
says "a profile name can't climb out of ~/.bbk/profiles" 'refused by the web console' \
    webrun '-P ../../x ls'
says "--help is answered without running anything" 'Usage' webrun '--help'
dock rm -f "$PROJECT-webui" >/dev/null

echo "== audit and persistence"
expect "audit log hash chain verifies" bbk admin audit --verify
compose restart blackbook >/dev/null 2>&1
compose up -d --wait --wait-timeout 120 --no-build >/dev/null 2>&1
same "the secret survives a server restart (master key unwrapped from the keyfile)" "$SECRET" bbk admin get e2e-db-password

echo
if [ "$failures" -eq 0 ]; then echo "e2e: all checks passed"; else echo "e2e: $failures check(s) failed"; exit 1; fi
