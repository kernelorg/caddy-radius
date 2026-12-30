#!/bin/bash
# Smoke test of an image against FreeRADIUS: test/smoke.sh <image>
set -euo pipefail
image=$1
tmp=$(mktemp -d)
trap 'docker rm -f crt-caddy crt-tls crt-radius >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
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

# RadSec listener with a mandatory client certificate.
crt() { # name, extension
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
    -keyout "$tmp/$1.key" -out "$tmp/$1.csr" 2>/dev/null
  openssl x509 -req -in "$tmp/$1.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial \
    -days 2 -extfile <(echo "$2") -out "$tmp/$1.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=ca \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
crt server subjectAltName=IP:127.0.0.1
crt client extendedKeyUsage=clientAuth
chmod 644 "$tmp"/*
cat >"$tmp/radsec" <<'R'
listen {
	ipaddr = 127.0.0.1
	port = 2083
	type = auth
	proto = tcp
	virtual_server = default
	clients = radsec
	tls {
		private_key_file = /t/server.key
		certificate_file = /t/server.pem
		ca_file = /t/ca.pem
		require_client_cert = yes
	}
}
clients radsec {
	client caddy {
		ipaddr = 127.0.0.1
		proto = tls
		secret = radsec
	}
}
R
cat >"$tmp/Caddyfile.tls" <<'F'
:81 {
	radius_auth {
		server 127.0.0.1:2083
		protocol radsec
		tls_ca /t/ca.pem
		tls_cert /t/client.pem /t/client.key
		require_filter_id web
		cache off
	}
	respond ok
}
:82 {
	radius_auth {
		server 127.0.0.1:2083
		protocol radsec
		tls_cert /t/client.pem /t/client.key
		cache off
	}
	respond ok
}
F
env=(-e RADIUS_SERVER=127.0.0.1:1812 -e RADIUS_SECRET=s3cret)

docker run --rm "$image" caddy list-modules | grep -x http.authentication.providers.radius

# Without a Filter-Id value Caddy must refuse to start.
if timeout 20 docker run --rm "${env[@]}" "$image" >"$tmp/log" 2>&1; then exit 1; fi
grep -q 'require_filter_id is empty' "$tmp/log" || { cat "$tmp/log"; exit 1; }

docker run -d --name crt-radius -p 127.0.0.1:18091:80 \
  -p 127.0.0.1:18092:81 -p 127.0.0.1:18093:82 -v "$tmp:/t:ro" \
  -v "$tmp/radsec:/etc/raddb/sites-enabled/radsec:ro" \
  -v "$tmp/users:/etc/raddb/mods-config/files/authorize:ro" \
  -v "$tmp/clients.conf:/etc/raddb/clients.conf:ro" \
  freeradius/freeradius-server:latest >/dev/null
docker run -d --name crt-caddy --network container:crt-radius \
  "${env[@]}" -e RADIUS_FILTER_ID=web "$image" >/dev/null
docker run -d --name crt-tls --network container:crt-radius -v "$tmp:/t:ro" \
  "$image" caddy run --config /t/Caddyfile.tls --adapter caddyfile >/dev/null

port=18091
code() { curl -s -m 15 -o /dev/null -w '%{http_code}' ${1:+-u "$1"} "http://127.0.0.1:$port/" || true; }
for _ in $(seq 30); do [ "$(code 'alice:pa ss:1')" = 200 ] && break; sleep 0.5; done

fail=0
check() { local c; c=$(code "$2"); echo "$c (want $3) $1"; [ "$c" = "$3" ] || fail=1; }
check "valid user" 'alice:pa ss:1' 200
check "no credentials" '' 401
check "wrong password" alice:bad 401
check "unknown user" nobody:x 401
check "right password, no Filter-Id" admin:adminpass 401
port=18092
check "radsec: valid user" 'alice:pa ss:1' 200
check "radsec: same connection" 'alice:pa ss:1' 200
check "radsec: wrong password" alice:bad 401
check "radsec: right password, no Filter-Id" admin:adminpass 401
port=18093
check "radsec: server certificate not trusted" 'alice:pa ss:1' 401
docker logs crt-tls 2>&1 | grep -q 'certificate signed by unknown authority' || { echo "no TLS error in log"; fail=1; }
if [ $fail != 0 ]; then docker logs crt-caddy; docker logs crt-tls; docker logs crt-radius 2>&1 | tail -20; fi
exit $fail
