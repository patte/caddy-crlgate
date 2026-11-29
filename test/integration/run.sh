#!/usr/bin/env bash
# Runs VaulTLS and Caddy with crlgate, and drives the certificate lifecycle
# through VaulTLS's API (see tests.sh). KEEP=1 leaves the containers running.
set -euo pipefail
cd "$(dirname "$0")"

VAULTLS_API_SECRET=$(openssl rand -base64 32)
export VAULTLS_API_SECRET COMPOSE_PROGRESS=quiet

compose() { docker compose "$@"; }
step() { printf '\n== %s\n' "$*"; }

cleanup() {
	local status=$?
	if [ "$status" -ne 0 ]; then
		step "failed, Caddy logs:"
		compose logs --no-color caddy | tail -n 40
	fi
	[ -n "${KEEP:-}" ] || compose --profile runner down -v --remove-orphans >/dev/null 2>&1
	exit "$status"
}
trap cleanup EXIT

step "build"
compose --profile runner down -v --remove-orphans >/dev/null 2>&1
compose --profile runner build --quiet

step "VaulTLS: set up, Caddy not running yet"
compose up -d --quiet-pull vaultls
compose run --rm runner setup

step "Caddy started: certificate lifecycle"
compose up -d caddy
compose run --rm runner lifecycle

step "VaulTLS stopped, Caddy restarted"
compose stop vaultls
compose restart caddy
compose run --rm runner offline

step "Caddy logs"
logs=$(compose logs --no-color caddy)
grep -q 'rejected revoked certificate.*CN=alice' <<<"$logs" ||
	{ echo "no rejection of alice logged" >&2; exit 1; }
echo "  ✓ rejections of revoked certificates are logged"
! grep -E "can't watch|could go unnoticed" <<<"$logs" ||
	{ echo "watch.test fell back to reading on every handshake" >&2; exit 1; }
echo "  ✓ watch.test watched the CRL throughout"

printf '\nPASS\n'
