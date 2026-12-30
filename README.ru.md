# caddy-radius

[English](README.md) | **Русский** | [Українська](README.uk.md) | [Polski](README.pl.md)

Веб-сервер [Caddy](https://caddyserver.com/) с директивой `radius_auth`: логин и пароль
HTTP Basic проверяет сервер RADIUS, например MikroTik User Manager. Для контейнеров
MikroTik RouterOS 7 и любого другого хоста с Docker. Архитектуры: arm64, x86 (amd64).

```
ghcr.io/kernelorg/caddy-radius:latest
```

Версия образа совпадает с версией [Caddy](https://github.com/caddyserver/caddy/releases),
новые версии собираются автоматически.

- Локальных пользователей (bcrypt) проверяет сам Caddy, в RADIUS они не отправляются.
- `require_filter_id` пускает только тех, у кого в Access-Accept есть этот `Filter-Id`.
- Запросы подписаны `Message-Authenticator`; если он есть в ответе, он проверяется.
- После многих ошибок адрес клиента на время блокируется.

HTTP Basic и RADIUS PAP не защищают пароль при передаче: используйте HTTPS и
[RadSec](#radsec) либо доверенную сеть.

## Установка из магазина приложений (RouterOS 7.22+)

```
/app/settings set app-store-urls="https://raw.githubusercontent.com/kernelorg/mikrotik-apps/main/apps.yaml"
```

Установите `caddy-radius` и до запуска задайте сервер RADIUS и секрет:

```
/app/set caddy-radius environment="caddy:RADIUS_SERVER=192.168.88.1:1812,caddy:RADIUS_SECRET=<secret>,caddy:RADIUS_FILTER_ID=web"
```

Приложение работает отдельным хостом в мосте LAN: получает свой адрес от DHCP-сервера
LAN (`/app/print detail`, поле `ip-address`) и отдаёт файлы из тома `site` на порту 80.
Закрепите за ним аренду DHCP: User Manager узнаёт Caddy по этому адресу. Для всего
остального правьте Caddyfile в конфигурации приложения (`caddyfile`).

Чтобы выбрать адрес, закрепите его за `mac-address` интерфейса veth (не за
`container-mac-address`), удалив другие аренды этого адреса, и перезапустите приложение:

```
/ip/dhcp-server/lease/add address=<caddy-address> server=<dhcp-server> \
    mac-address=[/interface/veth/get veth-app-caddy-radius mac-address]
/app/set caddy-radius disabled=yes
/app/set caddy-radius disabled=no
```

Не задавайте статический адрес на veth приложения: RouterOS оставляет адрес от DHCP.
Если контейнер отвечает внутри LAN, но не с роутера и не из других VLAN, проверьте
`add-arp` у DHCP-сервера: при `add-arp=yes` роутер запоминает для него неверный MAC.

Приложение, установленное раньше, стоит за NAT; в LAN его переводит `/app/set caddy-radius network=lan`.

## User Manager

```
/user-manager/set enabled=yes
/user-manager/attribute/add name=Filter-Id type-id=11 value-type=string
/user-manager/router/add name=caddy address=<caddy-address> shared-secret=<secret>
/user-manager/user/group/add name=web outer-auths=pap attributes=Filter-Id:web
/user-manager/user/add name=<login> password=<password> group=web
```

`<caddy-address>` — адрес, с которого приходят запросы Caddy: адрес контейнера или
его подсеть. Если атрибут `Filter-Id` уже есть, эту строку пропустите. Firewall должен
принимать UDP 1812 от контейнера в цепочке `input`.

Это обычная учётная запись User Manager: другие клиенты RADIUS того же роутера тоже
её примут, если сами не проверяют атрибуты.

## Ручная установка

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

Без доступа к registry скачайте `caddy-radius-<версия>-<arch>.tar` из
[Releases](https://github.com/kernelorg/caddy-radius/releases) и укажите `file=` вместо `remote-image=`.

## Caddyfile

В образе есть [Caddyfile](Caddyfile) по умолчанию, он использует переменные выше.
Чтобы взять свой, подключите каталог с ним в `/etc/caddy`:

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

| Параметр | По умолчанию | Описание |
|---|---|---|
| `server <host:port>...` | обязателен | серверы RADIUS, опрашиваются по порядку до первого ответа |
| `secret <secret>` | обязателен | общий секрет |
| `require_filter_id <value>` | — | какой `Filter-Id` должен быть у пользователя; без параметра войдёт любой, кого принял RADIUS |
| `user <name> <bcrypt>` | — | локальный пользователь, хэш выдаёт `caddy hash-password`; можно повторять |
| `protocol udp\|radsec` | `udp` | транспорт, см. [RadSec](#radsec) |
| `tls_ca <file>` | — | radsec: CA сертификата сервера (PEM); без параметра берутся системные |
| `tls_cert <cert> <key>` | — | radsec: сертификат и ключ клиента (PEM), если их требует сервер |
| `tls_server_name <name>` | — | radsec: имя, которое должно быть в сертификате сервера, вместо адреса из `server` |
| `nas_identifier <id>` | `caddy` | атрибут `NAS-Identifier` |
| `cache <duration>\|off` | `1m` | сколько помнить удачный вход; столько же продолжит работать отключённая учётная запись |
| `max_failures <count> <window>` | `10 1m` | число ошибок с одного адреса до блокировки и окно |
| `realm <realm>` | `restricted` | realm, который показывает браузер |

В `server`, `secret` и `require_filter_id` работают подстановки `{env.ИМЯ}` и
`{file./путь}` (файл не должен заканчиваться переводом строки).

Если RADIUS не отвечает, его пользователи получают отказ, а локальные входят.

## RadSec

RADIUS поверх TLS (RFC 6614), порт TCP 2083. Логин и пароль идут к серверу RADIUS
зашифрованными. `secret` не нужен: в RadSec он всегда `radsec`.

```
radius_auth {
	server            192.168.88.1:2083
	protocol          radsec
	tls_ca            /data/radius-ca.pem
	require_filter_id web
}
```

В User Manager вместо строки `router` выше:

```
/user-manager/set radsec-certificate=<certificate>
/user-manager/router/add name=caddy address=<caddy-address> protocol=radsec shared-secret=radsec
```

В сертификате сервера должен быть адрес из `server`, иначе задайте `tls_server_name`.
Firewall должен принимать TCP 2083 от контейнера.

## Другие сборки

```
xcaddy build --with github.com/kernelorg/caddy-radius
```

## Лицензия

`radius_auth` и файлы контейнера: [MIT](LICENSE). Caddy распространяется под
[Apache License 2.0](https://github.com/caddyserver/caddy/blob/master/LICENSE).
