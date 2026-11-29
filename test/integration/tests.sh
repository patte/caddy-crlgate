#!/usr/bin/env bash
# Runs inside the runner container, one phase per invocation; state is kept
# in /work between phases.
set -euo pipefail

API=http://vaultls/api
WORK=/work
JAR=$WORK/cookies
CADDY_ROOT=/caddy-data/caddy/pki/authorities/local/root.crt
EMAIL=admin@crlgate.test
PASSWORD=crlgate-integration-test
# the same client_auth, one watching the CRL, one reading it on every handshake
MTLS=(watch.test app.test)

pass() { printf '  ✓ %s\n' "$*"; }
fail() {
	printf '  ✗ %s\n' "$*" >&2
	exit 1
}

wait_for() {
	local what=$1
	shift
	for _ in $(seq 120); do
		"$@" >/dev/null 2>&1 && return
		sleep 1
	done
	fail "timed out waiting for $what"
}

api() {
	local method=$1 path=$2
	shift 2
	curl -fsS -b "$JAR" -c "$JAR" -X "$method" -H 'Content-Type: application/json' "$@" "$API$path"
}

login() {
	api POST /auth/login -d "$(jq -n --arg e "$EMAIL" --arg p "$PASSWORD" '{email: $e, password: $p}')" >/dev/null
}

# Issues a client certificate and writes its certificate and key to $WORK/<name>.pem.
create_cert() {
	local name=$1 ca_id=$2 id password
	id=$(api POST /certificates -d "$(jq -n --arg cn "$name" --argjson ca "$ca_id" \
		'{cert_name: {cn: $cn}, user_id: 1, cert_type: 0, ca_id: $ca, system_generated_password: true}')" | jq -er .id)
	api GET "/certificates/$id/download" -o "$WORK/$name.p12"
	password=$(api GET "/certificates/$id/password" | jq -er .)
	openssl pkcs12 -in "$WORK/$name.p12" -passin "pass:$password" -nodes -out "$WORK/$name.pem" 2>/dev/null
	echo "$id" >"$WORK/$name.id"
}

revoke() { api POST "/certificates/$(cat "$WORK/$1.id")/revoke" >/dev/null; }
delete() { api DELETE "/certificates/$(cat "$WORK/$1.id")" >/dev/null; }

# Requests https://<site>/ through Caddy, with client certificate <name> or none (-).
# Sets $status (curl exit code) and $code (HTTP status, 000 if none).
request() {
	local site=$1 name=$2
	local args=(-sS -o "$WORK/body" -w '%{http_code}' --cacert "$CADDY_ROOT" --connect-to "$site:443:caddy:443")
	[ "$name" = - ] || args+=(--cert "$WORK/$name.pem")
	status=0
	code=$(curl "${args[@]}" "https://$site/" 2>"$WORK/stderr") || status=$?
}

# Usage: accepted <what> <name> <site...>
accepted() {
	local what=$1 name=$2 site
	shift 2
	for site in "$@"; do
		request "$site" "$name"
		[ "$status" = 0 ] && [ "$code" = 200 ] ||
			fail "$what on $site: want HTTP 200, got curl exit $status, HTTP $code: $(cat "$WORK/stderr")"
	done
	pass "$what: HTTP 200 \"$(cat "$WORK/body")\""
}

# The handshake must fail with a TLS alert from Caddy, before any HTTP.
# Usage: rejected <what> <name> <site...>
rejected() {
	local what=$1 name=$2 site
	shift 2
	for site in "$@"; do
		request "$site" "$name"
		if [ "$code" != 000 ] || ! grep -q alert "$WORK/stderr"; then
			fail "$what on $site: want TLS alert, got curl exit $status, HTTP $code: $(cat "$WORK/stderr")"
		fi
	done
	pass "$what: TLS rejected ($(grep -o '[a-z0-9]* alert [a-z ]*' "$WORK/stderr" | head -1))"
}

wait_for_caddy() {
	wait_for "Caddy's root certificate" test -s "$CADDY_ROOT"
	wait_for "Caddy" curl -fsS --cacert "$CADDY_ROOT" --connect-to public.test:443:caddy:443 https://public.test/
}

setup() {
	wait_for "VaulTLS" curl -fsS "$API/server/setup"
	curl -fsS -X POST -H 'Content-Type: application/json' "$API/server/setup" \
		-d "$(jq -n --arg e "$EMAIL" --arg p "$PASSWORD" '{name: "admin", email: $e, password: $p, ca_name: "client CA"}')"
	login
	api POST /certificates/ca -d '{"ca_name": {"cn": "foreign CA"}, "ca_type": 0}' >/dev/null
	[ "$(api GET /certificates/ca | jq -c '[.[] | {id, name: .name.cn}]')" = \
		'[{"id":1,"name":"client CA"},{"id":2,"name":"foreign CA"}]' ] ||
		fail "unexpected CAs: $(api GET /certificates/ca)"
	pass "VaulTLS set up with the client CA (id 1) Caddy trusts and a foreign CA (id 2)"
}

lifecycle() {
	wait_for_caddy
	login
	accepted "public site, no client certificate" - public.test
	rejected "no client certificate" - "${MTLS[@]}"

	create_cert alice 1
	create_cert bob 1
	create_cert mallory 2
	pass "issued alice and bob by the client CA, mallory by the foreign CA"
	accepted "alice, issued after Caddy started" alice "${MTLS[@]}"
	accepted "bob" bob "${MTLS[@]}"
	rejected "mallory" mallory "${MTLS[@]}"

	revoke alice
	rejected "alice, right after revoking her" alice "${MTLS[@]}"
	accepted "bob, unaffected" bob "${MTLS[@]}"

	delete alice
	rejected "alice, after deleting her" alice "${MTLS[@]}"

	# rewrites the CRL from the database, which no longer has alice's certificate
	revoke bob
	rejected "bob, right after revoking him" bob "${MTLS[@]}"
	rejected "alice, on the rewritten CRL" alice "${MTLS[@]}"

	create_cert carol 1
	accepted "carol, issued after the revocations" carol "${MTLS[@]}"
}

offline() {
	wait_for_caddy
	if curl -fsS -m 2 "$API/server/version" >/dev/null 2>&1; then
		fail "VaulTLS is still reachable"
	fi
	rejected "alice" alice "${MTLS[@]}"
	rejected "bob" bob "${MTLS[@]}"
	accepted "carol" carol "${MTLS[@]}"
}

"$1"
