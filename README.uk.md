# caddy-radius

[English](README.md) | [Русский](README.ru.md) | **Українська** | [Polski](README.pl.md)

Вебсервер [Caddy](https://caddyserver.com/) з директивою `radius_auth`: логін і пароль
HTTP Basic перевіряє сервер RADIUS, наприклад MikroTik User Manager. Для контейнерів
MikroTik RouterOS 7 і будь-якого іншого хоста з Docker. Архітектури: arm64, x86 (amd64).

```
ghcr.io/kernelorg/caddy-radius:latest
```

Версія образу збігається з версією [Caddy](https://github.com/caddyserver/caddy/releases),
нові версії збираються автоматично.

- Локальних користувачів (bcrypt) перевіряє сам Caddy, до RADIUS вони не надсилаються.
- `require_filter_id` пускає лише тих, у кого в Access-Accept є цей `Filter-Id`.
- Запити підписані `Message-Authenticator`; якщо він є у відповіді, він перевіряється.
- Після багатьох помилок адреса клієнта на певний час блокується.

HTTP Basic і RADIUS PAP не захищають пароль під час передавання: використовуйте HTTPS
і [RadSec](#radsec) або довірену мережу.

## Встановлення з магазину застосунків (RouterOS 7.22+)

```
/app/settings set app-store-urls="https://raw.githubusercontent.com/kernelorg/mikrotik-apps/main/apps.yaml"
```

Встановіть `caddy-radius` і до запуску задайте сервер RADIUS та секрет:

```
/app/set caddy-radius environment="caddy:RADIUS_SERVER=192.168.88.1:1812,caddy:RADIUS_SECRET=<secret>,caddy:RADIUS_FILTER_ID=web"
```

Застосунок працює окремим хостом у мосту LAN: отримує власну адресу від DHCP-сервера
LAN (`/app/print detail`, поле `ip-address`) і віддає файли з тому `site` на порту 80.
Закріпіть за ним оренду DHCP: User Manager впізнає Caddy за цією адресою. Для всього
іншого змінюйте Caddyfile у конфігурації застосунку (`caddyfile`).

Щоб обрати адресу, закріпіть її за `mac-address` інтерфейсу veth (не за
`container-mac-address`), видаливши інші оренди цієї адреси, і перезапустіть застосунок:

```
/ip/dhcp-server/lease/add address=<caddy-address> server=<dhcp-server> \
    mac-address=[/interface/veth/get veth-app-caddy-radius mac-address]
/app/set caddy-radius disabled=yes
/app/set caddy-radius disabled=no
```

Не задавайте статичну адресу на veth застосунку: RouterOS залишає адресу від DHCP.
Якщо контейнер відповідає всередині LAN, але не з роутера й не з інших VLAN, перевірте
`add-arp` у DHCP-сервера: з `add-arp=yes` роутер запам'ятовує для нього хибний MAC.

Застосунок, встановлений раніше, стоїть за NAT; у LAN його переводить `/app/set caddy-radius network=lan`.

## User Manager

```
/user-manager/set enabled=yes
/user-manager/attribute/add name=Filter-Id type-id=11 value-type=string
/user-manager/router/add name=caddy address=<caddy-address> shared-secret=<secret>
/user-manager/user/group/add name=web outer-auths=pap attributes=Filter-Id:web
/user-manager/user/add name=<login> password=<password> group=web
```

`<caddy-address>` — адреса, з якої надходять запити Caddy: адреса контейнера або його
підмережа. Якщо атрибут `Filter-Id` уже є, цей рядок пропустіть. Firewall має приймати
UDP 1812 від контейнера в ланцюжку `input`.

Це звичайний обліковий запис User Manager: інші клієнти RADIUS того самого роутера
теж його приймуть, якщо самі не перевіряють атрибути.

## Встановлення вручну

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

Без доступу до registry завантажте `caddy-radius-<версія>-<arch>.tar` з
[Releases](https://github.com/kernelorg/caddy-radius/releases) і вкажіть `file=` замість `remote-image=`.

## Caddyfile

В образі є типовий [Caddyfile](Caddyfile), він використовує змінні вище. Щоб узяти
власний, підключіть каталог із ним у `/etc/caddy`:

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

| Параметр | Типово | Опис |
|---|---|---|
| `server <host:port>...` | обов'язковий | сервери RADIUS, опитуються по черзі до першої відповіді |
| `secret <secret>` | обов'язковий | спільний секрет |
| `require_filter_id <value>` | — | який `Filter-Id` має бути в користувача; без параметра увійде кожен, кого прийняв RADIUS |
| `user <name> <bcrypt>` | — | локальний користувач, хеш видає `caddy hash-password`; можна повторювати |
| `protocol udp\|radsec` | `udp` | транспорт, див. [RadSec](#radsec) |
| `tls_ca <file>` | — | radsec: CA сертифіката сервера (PEM); без параметра беруться системні |
| `tls_cert <cert> <key>` | — | radsec: сертифікат і ключ клієнта (PEM), якщо їх вимагає сервер |
| `tls_server_name <name>` | — | radsec: ім'я, яке має бути в сертифікаті сервера, замість адреси з `server` |
| `nas_identifier <id>` | `caddy` | атрибут `NAS-Identifier` |
| `cache <duration>\|off` | `1m` | скільки пам'ятати вдалий вхід; стільки ж працюватиме вимкнений обліковий запис |
| `max_failures <count> <window>` | `10 1m` | кількість помилок з однієї адреси до блокування та вікно |
| `realm <realm>` | `restricted` | realm, який показує браузер |

У `server`, `secret` і `require_filter_id` працюють підстановки `{env.ІМ'Я}` та
`{file./шлях}` (файл не має закінчуватися переведенням рядка).

Якщо RADIUS не відповідає, його користувачі отримують відмову, а локальні входять.

## RadSec

RADIUS поверх TLS (RFC 6614), порт TCP 2083. Логін і пароль ідуть до сервера RADIUS
зашифрованими. `secret` не потрібен: у RadSec він завжди `radsec`.

```
radius_auth {
	server            192.168.88.1:2083
	protocol          radsec
	tls_ca            /data/radius-ca.pem
	require_filter_id web
}
```

У User Manager замість рядка `router` вище:

```
/user-manager/set radsec-certificate=<certificate>
/user-manager/router/add name=caddy address=<caddy-address> protocol=radsec shared-secret=radsec
```

У сертифікаті сервера має бути адреса з `server`, інакше задайте `tls_server_name`.
Firewall має приймати TCP 2083 від контейнера.

## Інші збірки

```
xcaddy build --with github.com/kernelorg/caddy-radius
```

## Ліцензія

`radius_auth` і файли контейнера: [MIT](LICENSE). Caddy поширюється під
[Apache License 2.0](https://github.com/caddyserver/caddy/blob/master/LICENSE).
