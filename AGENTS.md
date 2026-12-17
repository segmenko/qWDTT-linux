# qWDTT-linux

## Что это
qWDTT-linux — Linux CLI-клиент VPN через TURN-серверы (Go). Режимы подключения: WireGuard (TUN), Raw TUN, локальный SOCKS5. Управляет профилями, подключением/переключением, DNS/bypass, импортом и подписками.

VPN-ядро (DTLS/TURN, воркеры, диспетчер пакетов, обфускация, VK-авторизация, капча) встроено в тот же бинарник (`internal/goclient`, self-reexec через `goclient.ChildArg`). Отдельного процесса/репозитория `go_client` в этом дереве нет.

## Стек
- Go 1.26.0 (`go.mod`), зависимости закоммичены в `vendor/`
- Linux-only: `netlink`, `nftables`, TUN (`/dev/net/tun`), `cap_net_admin`
- Ключевые deps: wireguard/wgctrl, wireproxy, go-socks5, nftables, netlink, dbus, go-daemon

## Структура (актуальная)

```text
cmd/qwdtt/                 # CLI: main.go (диспетчер + self-reexec), commands.go, main_test.go
internal/
  goclient/                # Встроенное VPN-ядро (DTLS/TURN, сессии, воркеры, обфускация, VK auth, капча)
  adapter/goclient/        # Запуск/протокол go_client-режима (stdin/stdout, RAWCONF, TURN_CREDS, TUN fd через SCM_RIGHTS)
  connect/                 # Оркестрация подключения (tun/socks/raw)
  core/
    config/                # Core/Config/Event: обёртка над адаптером, lifecycle
    raw/                   # Raw TUN, MSS clamping
    net/                   # Bypass router (домены/CIDR)
    wireproxy/             # WireGuard через wireproxy + SOCKS5
  config/                  # Пути/конфиг (config dir, device_id, split-cfg); состояние демонов — internal/daemon (state.go: снимок + resolver + kernel-lock)
  profile/                 # Профили (load/save/enable/rename)
  subscription/            # Подписки
  daemon/                  # Демон, pid/log/socket, сигналы
  captcha/                 # Unix-socket капча / BL_RELOAD
  notify/                  # D-Bus уведомления
  suspend/                 # suspend/resume (D-Bus)
  utils/                   # Парсинг wdtt:// qwdtt://, форматирование, утилиты
  wireguard/               # WG-конфиг/маршруты/детали запущенных профилей
modules/nixos/default.nix  # NixOS модуль
completions/               # bash/fish completion
flake.nix flake.lock       # Nix flake
go.mod go.sum vendor/      # Зависимости (vendor — источник истины для сборки)
```

## Как устроено (happy path)

### Запуск CLI
1. `main.go` парсит команду.
2. Если `argv[1] == goclient.ChildArg` — процесс уходит в режим встроенного VPN-ядра (`goclient.Main()`), это self-reexec.
3. Иначе выполняется CLI-команда из `commands.go`.

### Подключение (`connect`)
1. Загрузить/провалидировать профиль, проверить конфликты и режим.
2. Для `tun/raw` убедиться, что есть `cap_net_admin`.
3. Демонизироваться, подготовить `core.Config`.
4. `core.New(...).Start()` запускает встроенное ядро (через адаптер/self-reexec).
5. Получить события/конфиг (RAWCONF/WG/капча/статистика), поднять TUN/WireGuard/маршруты/nftables по выбранному режиму.
6. Писать лог/статус, обрабатывать сигналы и остановку.

## Команды (основные)
`add`, `edit`, `remove/rm`, `move/mv`, `list/ls`, `show/sh`, `share`, `enable/en`, `disable/dis`, `import`, `connect/con`, `disconnect/discon`, `switch/sw`, `debug/deb`, `log/lg`, `device-id/id`, `regenerate-id`, `subscription/sub`, `bl`, `version`, `help`.
Ключевые флаги `connect`: `-mode tun|socks|raw`, `-workers`, `-mtu`, `-dns`, `-auto-switch`, `-socks-port/-socks-user/-socks-password/-listen/-pub`, `-raw-port`, `-transport`, `-obfs`, `-notls`, `-captcha`, `-bl/-bl-file`, `-log`, `-toggle`.

## Разработка: happy path

### Перед изменением
- Прочитай только релевантный код: `cmd/qwdtt/main.go` + `cmd/qwdtt/commands.go` для CLI; `internal/connect`/`internal/core/*`/`internal/adapter/goclient`/`internal/goclient` для поведения VPN.
- Следуй существующим паттернам пакета; не добавляй абстракции/зависимости «на будущее».

### Внесение изменения
- Держи правку минимальной и локальной; не трогай несвязанный функционал.
- Новый код кладётся в существующий пакет по ответственности (CLI — `cmd/qwdtt`, оркестрация — `internal/connect`/`internal/core`, ядро VPN — `internal/goclient`).
- Не дублируй логику: сначала найди существующую реализацию (`rg`).
- Зависимости не добавлять. Если всё же пришлось — только с обоснованием и затем `go mod tidy && go mod vendor`.
- Не коммитить/не добавлять секреты, ключи, бинарники, мусор.

### Стиль
- Go-идиомы проекта: `snake_case.go`, короткие пакеты, `camelCase`/`CamelCase`.
- Комментарии не добавлять без запроса.
- Ошибки не глушить; логировать с контекстом, использовать существующие префиксы (`[КЛИЕНТ]`, `[АДАПТЕР]`, `[ТУН]` и т.д.).

### Проверка (обычный путь)
Запускать из `/etc/qWDTT-linux`:
```sh
go build ./...
go vet ./...
go test ./...
```
Для релизной сборки: `go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt`.

### Коммиты
Формат — по фактической конвенции последних коммитов (`fix:`/`feat:`/`restructure:`…), свободные формы («dry …», «renew …», «complete …») не использовать.

- Заголовок: `<type>: <summary>` одной строкой, тип — строчными буквами, summary — с маленькой буквы и без точки в конце.
- Типы: `feat` — новая функциональность; `fix` — исправление; `refactor` — рефакторинг без изменения поведения; `restructure` — перемещения/перекомпоновка пакетов и слоёв; `improve` — доработка существующего; `docs` — документация; `chore` — рутина (vendor, зависимости); `init` — только первичное scaffolding. Scope в скобках не используется — область пишется в summary/теле.
- Коммиты — на русском: summary и тело пишутся по-русски; тип (`feat:`/`fix:`/…), технические имена, пути и идентификаторы остаются как есть. Английский summary не использовать.
- Один коммит — одна логическая тема: крупные перемещения отдельным `restructure`, изменения поведения — отдельным `feat`/`fix` (как серии `restructure` при миграции в `internal/`).
- Релизный коммит: префикс версии перед типом — `v1.5.2 fix: …` (по последнему релизу).
- Тело (для не-trivial коммитов): пустая строка после заголовка, затем буллеты `- …`, сгруппированные по областям с префиксом области (`- bl: …`, `- socks: …`, `- daemon: …`, `- адаптер: …`); строки тела переносить на ~72–80 символов. Важные инварианты/ограничения изменения — отдельным абзацем в конце тела (например: `internal/goclient не изменён.`).
- Маленькие изменения — одним заголовком без тела (как `chore: обновить vendor и зависимости`).

### Версия
Версию менять согласованно там, где она реально задана: `cmd/qwdtt/main.go` (`const version`), строка debug в `cmd/qwdtt/commands.go`, проверка в `cmd/qwdtt/main_test.go`, `flake.nix`, `modules/nixos/default.nix`, `README.md` (ссылки релиза). Не трогать `vendor/` и unrelated числа.

## Ограничения / инварианты
- **Агенту НИКОГДА нельзя использовать connect режимов TUN/TAP (`tun`/`raw`)**: не запускать `qwdtt connect/con -mode tun|raw` (и любые эквиваленты, поднимающие реальные TUN-интерфейсы и маршруты), в том числе для проверки, отладки и «песочниц» — это меняет сеть хоста и может оборвать рабочее соединение пользователя. Проверка подключения агентом — только юнит-тесты и чтение логов/состояния; живые connect в tun/raw выполняет только пользователь.
- **Проверки сети — только логи и прочее чтение, без действующего режима сети**: не использовать для проверок текущую сетевую конфигурацию/режим работы хоста. Разрешены только чтение логов, файлов состояния, списка процессов и просмотр состояния сети без изменений (`ip route/link show` и аналоги); запрещены действия, меняющие сеть или её использование: `connect`/`disconnect`/`switch`/`test` против живых интерфейсов, правки маршрутов/nftables/sysctl, трафик через туннель в качестве проверки, остановка/убийство демонов пользователя.
- Linux-only; Windows-специфичного кода нет.
- `tun/raw` требуют `cap_net_admin`.
- Одновременно активен один профиль в `tun/raw`; autoswitch работает в рамках одного режима.
- VPN-ядро встроено (self-reexec), но логически отделено: CLI/системная сеть — `cmd`+`internal/*`, транспорт/протокол — `internal/goclient` (+ адаптер).
- Лицензия GPL-3.0.

## Быстрые точки входа
| Что | Где |
|---|---|
| CLI диспетчер / версия | `cmd/qwdtt/main.go` |
| Реализация команд | `cmd/qwdtt/commands.go` |
| Оркестрация подключения | `internal/connect/connect.go` |
| Core lifecycle/events | `internal/core/config/events.go` |
| Адаптер к встроенному ядру | `internal/adapter/goclient/adapter.go`, `protocol.go` |
| Встроенное VPN-ядро | `internal/goclient/` (напр. `child.go`, `session.go`, `dispatcher.go`) |
| Raw TUN | `internal/core/raw/raw.go` |
| WireGuard | `internal/wireguard/wireguard.go` |
| Wireproxy/SOCKS | `internal/core/wireproxy/wireproxy.go` |
| Bypass router | `internal/core/net/router.go` |
| Профили/конфиг/демон | `internal/profile/`, `internal/config/`, `internal/daemon/` |
| Nix packaging/module | `flake.nix`, `modules/nixos/default.nix` |
