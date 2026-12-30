# caddy-radius

[English](README.md) | [Русский](README.ru.md) | [Українська](README.uk.md) | **Polski**

Serwer WWW [Caddy](https://caddyserver.com/) z dyrektywą `radius_auth`: login i hasło
HTTP Basic sprawdza serwer RADIUS, na przykład MikroTik User Manager. Dla kontenerów
MikroTik RouterOS 7 i każdego innego hosta z Dockerem. Architektury: arm64, x86 (amd64).

```
ghcr.io/kernelorg/caddy-radius:latest
```

Wersja obrazu odpowiada wersji [Caddy](https://github.com/caddyserver/caddy/releases),
nowe wersje są budowane automatycznie.

- Użytkowników lokalnych (bcrypt) sprawdza sam Caddy, nie są wysyłani do RADIUS.
- `require_filter_id` wpuszcza tylko tych, którzy mają w Access-Accept ten `Filter-Id`.
- Żądania zawierają `Message-Authenticator`; jeśli jest w odpowiedzi, jest sprawdzany.
- Po wielu błędach adres klienta jest na pewien czas blokowany.

HTTP Basic i RADIUS PAP nie chronią hasła podczas przesyłania: używaj HTTPS
i [RadSec](#radsec) albo zaufanej sieci.

## Instalacja ze sklepu aplikacji (RouterOS 7.22+)

```
/app/settings set app-store-urls="https://raw.githubusercontent.com/kernelorg/mikrotik-apps/main/apps.yaml"
```

Zainstaluj `caddy-radius` i przed uruchomieniem ustaw serwer RADIUS oraz sekret:

```
/app/set caddy-radius environment="caddy:RADIUS_SERVER=192.168.88.1:1812,caddy:RADIUS_SECRET=<secret>,caddy:RADIUS_FILTER_ID=web"
```

Aplikacja działa jako osobny host w moście LAN: dostaje własny adres z serwera DHCP
sieci LAN (`/app/print detail`, pole `ip-address`) i udostępnia pliki z wolumenu `site`
na porcie 80. Ustaw dzierżawę DHCP jako statyczną, bo User Manager rozpoznaje Caddy po
tym adresie. Do wszystkiego innego edytuj Caddyfile w konfiguracji aplikacji (`caddyfile`).

Aby wybrać adres, zarezerwuj go dla `mac-address` interfejsu veth (nie dla
`container-mac-address`), usuwając inne dzierżawy tego adresu, i uruchom aplikację ponownie:

```
/ip/dhcp-server/lease/add address=<caddy-address> server=<dhcp-server> \
    mac-address=[/interface/veth/get veth-app-caddy-radius mac-address]
/app/set caddy-radius disabled=yes
/app/set caddy-radius disabled=no
```

Nie ustawiaj statycznego adresu na veth aplikacji: RouterOS zachowuje adres z DHCP.
Jeśli kontener odpowiada w sieci LAN, ale nie z routera ani z innych VLAN-ów, sprawdź
`add-arp` serwera DHCP: przy `add-arp=yes` router zapamiętuje dla niego błędny MAC.

Aplikacja zainstalowana wcześniej działa za NAT; do LAN przenosi ją `/app/set caddy-radius network=lan`.

## User Manager

```
/user-manager/set enabled=yes
/user-manager/attribute/add name=Filter-Id type-id=11 value-type=string
/user-manager/router/add name=caddy address=<caddy-address> shared-secret=<secret>
/user-manager/user/group/add name=web outer-auths=pap attributes=Filter-Id:web
/user-manager/user/add name=<login> password=<password> group=web
```

`<caddy-address>` to adres, z którego przychodzą żądania Caddy: adres kontenera lub
jego podsieć. Jeśli atrybut `Filter-Id` już istnieje, pomiń ten wiersz. Firewall musi
przyjmować UDP 1812 od kontenera w łańcuchu `input`.

To zwykłe konto User Managera: inni klienci RADIUS tego samego routera też je
przyjmą, jeśli sami nie sprawdzają atrybutów.

## Instalacja ręczna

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

Bez dostępu do rejestru pobierz `caddy-radius-<wersja>-<arch>.tar` z
[Releases](https://github.com/kernelorg/caddy-radius/releases) i użyj `file=` zamiast `remote-image=`.

## Caddyfile

Obraz zawiera domyślny [Caddyfile](Caddyfile), który korzysta z powyższych zmiennych.
Aby użyć własnego, podłącz katalog z nim jako `/etc/caddy`:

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

| Opcja | Domyślnie | Opis |
|---|---|---|
| `server <host:port>...` | wymagana | serwery RADIUS, odpytywane po kolei do pierwszej odpowiedzi |
| `secret <secret>` | wymagana | wspólny sekret |
| `require_filter_id <value>` | — | jaki `Filter-Id` musi mieć użytkownik; bez tej opcji wejdzie każdy, kogo przyjmie RADIUS |
| `user <name> <bcrypt>` | — | użytkownik lokalny, skrót wypisuje `caddy hash-password`; można powtarzać |
| `protocol udp\|radsec` | `udp` | transport, zob. [RadSec](#radsec) |
| `tls_ca <file>` | — | radsec: CA certyfikatu serwera (PEM); bez tej opcji używane są systemowe |
| `tls_cert <cert> <key>` | — | radsec: certyfikat i klucz klienta (PEM), jeśli wymaga ich serwer |
| `tls_server_name <name>` | — | radsec: nazwa oczekiwana w certyfikacie serwera zamiast adresu z `server` |
| `nas_identifier <id>` | `caddy` | atrybut `NAS-Identifier` |
| `cache <duration>\|off` | `1m` | jak długo pamiętać udane logowanie; tak samo długo działa wyłączone konto |
| `max_failures <count> <window>` | `10 1m` | liczba błędów z jednego adresu do blokady i okno czasu |
| `realm <realm>` | `restricted` | realm pokazywany przez przeglądarkę |

W `server`, `secret` i `require_filter_id` działają podstawienia `{env.NAZWA}` oraz
`{file./ścieżka}` (plik nie może kończyć się znakiem nowego wiersza).

Jeśli RADIUS nie odpowiada, jego użytkownicy dostają odmowę, a lokalni wchodzą.

## RadSec

RADIUS przez TLS (RFC 6614), port TCP 2083. Login i hasło trafiają do serwera RADIUS
zaszyfrowane. `secret` nie jest potrzebny: w RadSec to zawsze `radsec`.

```
radius_auth {
	server            192.168.88.1:2083
	protocol          radsec
	tls_ca            /data/radius-ca.pem
	require_filter_id web
}
```

W User Managerze zamiast wiersza `router` powyżej:

```
/user-manager/set radsec-certificate=<certificate>
/user-manager/router/add name=caddy address=<caddy-address> protocol=radsec shared-secret=radsec
```

Certyfikat serwera musi zawierać adres z `server`, w przeciwnym razie ustaw
`tls_server_name`. Firewall musi przyjmować TCP 2083 od kontenera.

## Inne kompilacje

```
xcaddy build --with github.com/kernelorg/caddy-radius
```

## Licencja

`radius_auth` i pliki kontenera: [MIT](LICENSE). Caddy jest rozpowszechniany na
[Apache License 2.0](https://github.com/caddyserver/caddy/blob/master/LICENSE).
