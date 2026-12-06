#!/usr/bin/env bash
# Starts Pebble and its challenge test server in Docker, where `yarn test` finds them: the ACME directory on
# https://localhost:14000/dir, the management interface of Pebble on 15000, and the one of the challenge test
# server on 8055. Both share the network of the host (Linux), so Pebble asks its DNS on 127.0.0.1:8053 and
# reads HTTP-01 answers on 127.0.0.1:5002, where any hostname resolves. Everything listens on loopback only:
# the management interfaces have no authentication.
set -euo pipefail
version="${PEBBLE_VERSION:-2.10.3}"
here="$(cd "$(dirname "$0")" && pwd)"
docker="${DOCKER:-docker}"
$docker rm -f acme-test-pebble acme-test-challtestsrv >/dev/null 2>&1 || true
$docker run -d --name acme-test-challtestsrv --network host "ghcr.io/letsencrypt/pebble-challtestsrv:$version" \
	-management 127.0.0.1:8055 -dnsserver 127.0.0.1:8053 -http01 127.0.0.1:5002 \
	-https01 '' -tlsalpn01 '' -doh '' -defaultIPv6 '' >/dev/null
# Validations without the random wait of Pebble, no nonce rejected at random (the badNonce retry is tested
# against a scripted CA), and authorizations always reused, as Let's Encrypt does for a valid one.
$docker run -d --name acme-test-pebble --network host \
	-e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 -e PEBBLE_AUTHZREUSE=100 \
	-v "$here/pebble/pebble-config.json:/test/config/acme.json:ro" \
	"ghcr.io/letsencrypt/pebble:$version" -config /test/config/acme.json -strict -dnsserver 127.0.0.1:8053 >/dev/null
for _ in $(seq 50); do
	if curl -sf --cacert "$here/pebble/pebble.minica.pem" https://localhost:14000/dir >/dev/null; then exit 0; fi
	sleep 0.2
done
echo 'Pebble did not start' >&2
$docker logs acme-test-pebble >&2
exit 1
