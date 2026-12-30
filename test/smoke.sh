#!/bin/bash
# Smoke test of an image against FreeRADIUS: test/smoke.sh <image>
set -euo pipefail
image=$1
tmp=$(mktemp -d)
trap 'docker rm -f crt-caddy crt-radius >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
chmod 755 "$tmp"
cat >"$tmp/users" <<'U'
alice Cleartext-Password := "pa ss:1"
	Filter-Id = "web"

admin Cleartext-Password := "adminpass"
U
cat >"$tmp/clients.conf" <<'C'
client test {
	ipaddr = 127.0.0.1
	secret = s3cret
	require_message_authenticator = yes
}
C
env=(-e RADIUS_SERVER=127.0.0.1:1812 -e RADIUS_SECRET=s3cret)

docker run --rm "$image" caddy list-modules | grep -x http.authentication.providers.radius

# Without a Filter-Id value Caddy must refuse to start.
if timeout 20 docker run --rm "${env[@]}" "$image" >"$tmp/log" 2>&1; then exit 1; fi
grep -q 'require_filter_id is empty' "$tmp/log" || { cat "$tmp/log"; exit 1; }

docker run -d --name crt-radius -p 127.0.0.1:18091:80 \
  -v "$tmp/users:/etc/raddb/mods-config/files/authorize:ro" \
  -v "$tmp/clients.conf:/etc/raddb/clients.conf:ro" \
  freeradius/freeradius-server:latest >/dev/null
docker run -d --name crt-caddy --network container:crt-radius \
  "${env[@]}" -e RADIUS_FILTER_ID=web "$image" >/dev/null

code() { curl -s -m 15 -o /dev/null -w '%{http_code}' ${1:+-u "$1"} http://127.0.0.1:18091/ || true; }
for _ in $(seq 30); do [ "$(code 'alice:pa ss:1')" = 200 ] && break; sleep 0.5; done

fail=0
check() { local c; c=$(code "$2"); echo "$c (want $3) $1"; [ "$c" = "$3" ] || fail=1; }
check "valid user" 'alice:pa ss:1' 200
check "no credentials" '' 401
check "wrong password" alice:bad 401
check "unknown user" nobody:x 401
check "right password, no Filter-Id" admin:adminpass 401
[ $fail = 0 ] || docker logs crt-caddy
exit $fail
