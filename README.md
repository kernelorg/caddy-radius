# caddy-radius

**English** | [Русский](README.ru.md) | [Українська](README.uk.md) | [Polski](README.pl.md)

[Caddy](https://caddyserver.com/) web server with a `radius_auth` directive: HTTP Basic
logins are checked against a RADIUS server, for example MikroTik User Manager.
For MikroTik RouterOS 7 containers and any other Docker host. Architectures:
arm64, x86 (amd64).

```
ghcr.io/kernelorg/caddy-radius:latest
```

Image versions follow [Caddy](https://github.com/caddyserver/caddy/releases); new
versions are built automatically.

- Local users (bcrypt) are checked in Caddy and never sent to RADIUS.
- `require_filter_id` admits only users whose Access-Accept carries that `Filter-Id`.
- Requests carry `Message-Authenticator`; if the reply has one, it is verified.
- After too many failures a client address is refused for a while.

HTTP Basic and RADIUS PAP do not protect passwords in transit: use HTTPS
and [RadSec](#radsec), or a trusted network.

## Install from the app store (RouterOS 7.22+)

```
/app/settings set app-store-urls="https://raw.githubusercontent.com/kernelorg/mikrotik-apps/main/apps.yaml"
```

Install `caddy-radius`, then set the RADIUS server and the secret before starting it:

```
/app/set caddy-radius environment="caddy:RADIUS_SERVER=192.168.88.1:1812,caddy:RADIUS_SECRET=<secret>,caddy:RADIUS_FILTER_ID=web"
```

The app is a separate host on the LAN bridge: it gets its own address from the LAN
DHCP server (`/app/print detail`, `ip-address`) and serves files from its `site` volume
on port 80. Make the DHCP lease static, because User Manager identifies Caddy by that
address. Edit the Caddyfile in the app configuration (`caddyfile`) for anything else.

To choose the address, reserve it by the veth `mac-address` (not `container-mac-address`),
after removing any other lease for that address, and restart the app:

```
/ip/dhcp-server/lease/add address=<caddy-address> server=<dhcp-server> \
    mac-address=[/interface/veth/get veth-app-caddy-radius mac-address]
/app/set caddy-radius disabled=yes
/app/set caddy-radius disabled=no
```

Do not set a static address on the veth of the app: RouterOS keeps the one from DHCP.
If the container answers inside the LAN but not from the router or other VLANs, check
`add-arp` of the DHCP server: with `add-arp=yes` the router stores the wrong MAC for it.

An app installed earlier runs behind NAT; move it to the LAN with `/app/set caddy-radius network=lan`.

## User Manager

```
/user-manager/set enabled=yes
/user-manager/attribute/add name=Filter-Id type-id=11 value-type=string
/user-manager/router/add name=caddy address=<caddy-address> shared-secret=<secret>
/user-manager/user/group/add name=web outer-auths=pap attributes=Filter-Id:web
/user-manager/user/add name=<login> password=<password> group=web
```

`<caddy-address>` is the address Caddy's requests come from: the container
address, or its subnet. If the attribute `Filter-Id` already exists, skip that line.
The firewall must accept UDP 1812 from the container in the `input` chain.

Such an account is still an ordinary User Manager account: other RADIUS clients of
the same router accept it too, unless they check attributes themselves.

## Manual install

```
/interface/veth/add name=veth-caddy address=172.17.0.5/24 gateway=172.17.0.1
/interface/bridge/add name=containers
/ip/address/add address=172.17.0.1/24 interface=containers
/interface/bridge/port/add bridge=containers interface=veth-caddy
/ip/firewall/nat/add chain=dstnat action=dst-nat protocol=tcp dst-port=8088 \
    dst-address=192.168.88.1 to-addresses=172.17.0.5 to-ports=80

/container/mounts/add list=CADDY src=disk1/caddy/site dst=/srv
/container/mounts/add list=CADDY src=disk1/caddy/data dst=/data
/container/envs/add list=CADDY key=RADIUS_SERVER value=172.17.0.1:1812
/container/envs/add list=CADDY key=RADIUS_SECRET value=<secret>
/container/envs/add list=CADDY key=RADIUS_FILTER_ID value=web
/container/config/set registry-url=https://ghcr.io tmpdir=disk1/tmp
/container/add remote-image=kernelorg/caddy-radius:latest interface=veth-caddy \
    root-dir=disk1/images/caddy mountlists=CADDY envlists=CADDY name=caddy-radius \
    logging=yes start-on-boot=yes
/container/start caddy-radius
```

Without registry access, download `caddy-radius-<version>-<arch>.tar` from
[Releases](https://github.com/kernelorg/caddy-radius/releases) and use `file=` instead of `remote-image=`.

## Caddyfile

The image has a default [Caddyfile](Caddyfile) that uses the variables above. To use
your own, mount a directory with it at `/etc/caddy`:

```
:80 {
	radius_auth {
		server            192.168.88.1:1812
		secret            {env.RADIUS_SECRET}
		require_filter_id web
		user              device $2a$14$...
	}
	root * /srv
	file_server
}
```

| Option | Default | Description |
|---|---|---|
| `server <host:port>...` | required | RADIUS servers, tried in order until one answers |
| `secret <secret>` | required | shared secret |
| `require_filter_id <value>` | — | `Filter-Id` the user must have; without the option any accepted user gets in |
| `user <name> <bcrypt>` | — | local user, the hash is printed by `caddy hash-password`; may be repeated |
| `protocol udp\|radsec` | `udp` | transport, see [RadSec](#radsec) |
| `tls_ca <file>` | — | radsec: CA of the server certificate (PEM); without it, the system roots |
| `tls_cert <cert> <key>` | — | radsec: client certificate and key (PEM), if the server requires them |
| `tls_server_name <name>` | — | radsec: name expected in the server certificate instead of the `server` host |
| `nas_identifier <id>` | `caddy` | `NAS-Identifier` attribute |
| `cache <duration>\|off` | `1m` | how long a successful login is remembered; a disabled account keeps working for that long |
| `max_failures <count> <window>` | `10 1m` | failed logins from one address before it is refused |
| `realm <realm>` | `restricted` | realm shown by the browser |

`server`, `secret` and `require_filter_id` accept placeholders: `{env.NAME}` or
`{file./path}` (the file must not end with a newline).

If RADIUS does not answer, RADIUS users are refused and local users still get in.

## RadSec

RADIUS over TLS (RFC 6614), TCP port 2083. The login and password travel to the RADIUS
server encrypted. `secret` is not needed: with RadSec it is always `radsec`.

```
radius_auth {
	server            192.168.88.1:2083
	protocol          radsec
	tls_ca            /data/radius-ca.pem
	require_filter_id web
}
```

On the User Manager side, instead of the `router` line above:

```
/user-manager/set radsec-certificate=<certificate>
/user-manager/router/add name=caddy address=<caddy-address> protocol=radsec shared-secret=radsec
```

The server certificate must contain the address from `server`, or set `tls_server_name`.
The firewall must accept TCP 2083 from the container.

## Other builds

```
xcaddy build --with github.com/kernelorg/caddy-radius
```

## License

`radius_auth` and the container files: [MIT](LICENSE). Caddy is distributed under the
[Apache License 2.0](https://github.com/caddyserver/caddy/blob/master/LICENSE).
