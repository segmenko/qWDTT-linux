# Проект qWDTT-linux

## Обзор

qWDTT-linux — это клиент VPN через TURN-серверы, написанный на Go. Поддерживает подключения через WireGuard (TUN), Raw TUN и локальный SOCKS5-прокси. Позволяет управлять VPN-профилями из терминала: подключаться вручную или автоматически переключаться между профилями, проверять доступность серверов, настраивать DNS и исключения из туннеля, импортировать и распространять профили.

Ядро VPN (DTLS/TURN сессии, воркеры, диспетчер пакетов, обфускация, VK авторизация) реализовано в отдельном проекте `go_client`, который запускается как отдельный OS-процесс. qWDTT-linux отвечает только за CLI, управление профилями, демонизацию и Linux-специфичную сеть (WireGuard, raw TUN, nftables, маршруты).

## Технологический стек

| Компонент | Технология | Версия |
|-----------|-----------|--------|
| Язык | Go | 1.26.0 |
| WireGuard | golang.zx2c4.com/wireguard | v0.0.0-20231211153847 |
| WireGuard IPC | golang.zx2c4.com/wireguard/wgctrl | v0.0.0-20241231184526 |
| WireProxy | github.com/windtf/wireproxy | v1.1.2 |
| SOCKS5 | github.com/things-go/go-socks5 | v0.0.5 |
| NFTables | github.com/google/nftables | v0.3.0 |
| Netlink | github.com/vishvananda/netlink | v1.3.1 |
| D-Bus | github.com/godbus/dbus/v5 | v5.2.2 |
| Daemonize | github.com/sevlyar/go-daemon | v0.1.7 |
| ConnUtil | github.com/cbeuw/connutil | v1.0.1 |
| QR Terminal | github.com/mdp/qrterminal | v1.0.1 |
| go_client (VPN ядро) | отдельный процесс | /etc/qWDTT-linux/go_client/ |

## Структура репозитория

```
/etc/qWDTT-linux/
├── cmd/qwdtt/              # Точка входа CLI (все команды)
│   ├── main.go             # Диспетчер команд (help, version, add, edit, remove, connect, disconnect, ...)
│   ├── commands.go         # Реализация всех команд
│   └── main_test.go        # Тесты команд
├── go_client/              # Справочная копия внешнего проекта go_client (не участвует в сборке)
├── internal/               # Внутренняя логика приложения
│   ├── goclient/           # Ядро VPN (бывший go_client): DTLS/TURN, воркеры, VK-авторизация, капча; входит в единый бинарник
│   ├── captcha/            # Unix-сокет для капчи и BL_RELOAD
│   ├── config/             # Работа с конфигурацией (configDir, deviceID, split-cfg, профили)
│   ├── connect/            # Логика подключения (tun/socks/raw режимы, orchestration go_client)
│   ├── adapter/goclient/   # Адаптер между qWDTT CLI и go_client подпроцессом (stdin/stdout протокол)
│   ├── daemon/             # PID-файлы, сокеты, DaemonManager, сигналы
│   ├── notify/             # D-Bus уведомления
│   ├── profile/            # Загрузка/сохранение/включение/переименование профилей
│   ├── subscription/       # Управление подписками
│   ├── suspend/            # Мониторинг suspend/resume через D-Bus
│   ├── utils/              # Парсинг URL (wdtt://, qwdtt://), транслитерация, FormatBytes
│   └── core/               # Ядро VPN (Linux-специфичная часть, разделительная логика):
│       ├── config/         # Core структура, Config, Event (обёртка над go_client адаптером)
│       ├── tun/            # Raw TUN через /dev/net/tun, MSS clamping
│       ├── bypass/         # Очистка bypass-маршрутов
│       ├── wireguard/      # Патчинг WG конфига, маршруты
│       ├── wireproxy/      # Запуск WireGuard через wireproxy, SOCKS5
│       ├── net/            # Bypass Router (суффикс-матчинг доменов, CIDR)
│       ├── doh/            # DNS-over-HTTPS
│       ├── stats/          # Статистика трафика
│       └── captcha/        # VkCaptchaError
├── modules/nixos/          # NixOS модуль
│   └── default.nix
├── completions/            # Shell автодополнение
│   ├── qwdtt.bash
│   └── qwdtt.fish
├── flake.nix               # Nix flake для сборки
├── go.mod                  # Манифест зависимостей Go
├── go.sum
├── README.md               # Документация
├── LICENSE                 # GPL-3.0
└── vendor/                 # Закоммиченные зависимости Go
```

## Архитектура

### Слои

1. **CLI слой** (`cmd/qwdtt/`) — обработка аргументов командной строки, диспетчер команд, взаимодействие с пользователем; при `argv[1] == goclient.ChildArg` бинарник переключается в режим go_client (self-reexec)
2. **Прикладная логика** (`internal/`) — реализация подключений, тестирования, уведомлений, управления профилями и подписками
3. **Адаптер go_client** (`internal/adapter/goclient/`) — запуск go_client как OS-процесса (self-reexec единого бинарника или внешний бинарник через `-go-client-binary`), трансляция stdin/stdout протокола (CAPTCHA_SOLVE, VK_AUTH_REQUIRED, TURN_CREDS, RAWCONF, WireGuard конфиг), передача TUN fd через unix сокет (SCM_RIGHTS)
4. **Ядро VPN (Linux-специфичное)** (`internal/core/`) — TUN, WireGuard, маршруты, nftables, DNS, статистика
5. **Ядро VPN (go_client)** (`internal/goclient/`) — DTLS/TURN сессии, воркеры, диспетчер пакетов, обфускация, VK авторизация, капча. Входит в единый бинарник (self-reexec); справочная копия внешнего проекта — `go_client/`

### Основные потоки выполнения

**Подключение (connect):**
1. Валидация профиля (существование, не read-only, конфликты портов/TUN)
2. Проверка `cap_net_admin` (для tun/raw режимов)
3. Демонизация через `sevlyar/go-daemon`
4. Создание `core.Config` с параметрами профиля
5. Запуск `core.New(cfg)` → `c.Start()` → запуск go_client подпроцесса
6. Передача TUN fd в go_client через unix сокет (raw-режим)
7. Обработка событий от go_client (RAWCONF, WireGuard конфиг, капча, статистика)
8. Настройка WireGuard/TUN интерфейса, маршрутов, nftables
9. Мониторинг статистики, уведомления через D-Bus

**Тестирование (test):**
1. Загрузка профиля или парсинг ссылки `wdtt://`/`qwdtt://`
2. Создание `core.Config` и запуск `core.New()`
3. Ожидание событий VKAuth, Connect, InternetCheck
4. Для socks: запуск Wireproxy через go_client
5. Для tun/raw: настройка WireGuard/tun интерфейса, проверка интернета (ping)
6. Teardown (очистка WireGuard, маршрутов)

## Конфигурация

- Профили хранятся в JSON файлах в `~/.config/qwdtt/profiles/` и `~/.config/qwdtt/ro-profiles/`
- Статус включения/выключения профиля хранится в `~/.config/qwdtt/status.json`
- Active profile хранится в `~/.config/qwdtt/active_profile`
- Split-cfg (bypass-маршруты) хранится в `~/.local/run/qwdtt/qwdtt-<profile>.bl`
- Device ID хранится в `~/.config/qwdtt/device_id`

## CLI команды

| Команда | Описание |
|---------|----------|
| `add <name> <url>` | Добавить профиль (wdtt:// или qwdtt://config?) |
| `edit <name> ... [флаги]` | Редактировать профили (-peer, -password, -hashes, -device-id, -listen, -priority, -workers, -groups) |
| `remove <name> ...` | Удалить профили (alias: rm) |
| `move <old> <new>` | Переименовать профиль (alias: mv) |
| `list [<group> ...] [флаги]` | Список профилей (alias: ls) |
| `show <name> ...` | Показать детали профиля (alias: sh) |
| `share <name> [-qwdtt|-q]` | Share-ссылка и QR-код |
| `enable <name> ...` | Включить профили (alias: en) |
| `disable <name> ...` | Отключить профили (alias: dis) |
| `import <file>` | Импортировать профили из JSON/ZIP |
| `connect <profile> [флаги]` | Подключиться к VPN (alias: con) |
| `disconnect <profile> [--all]` | Отключиться (alias: discon) |
| `switch` | Переключить на следующий профиль (alias: sw) |
| `debug [флаги]` | Отладочная информация (alias: deb) |
| `log <profile> [-n N] [-f]` | Показать лог демона (alias: lg) |
| `test <профиль...> [флаги]` | Тестировать подключение |
| `device-id [id]` | Показать/установить Device ID (alias: id) |
| `regenerate-id` | Перегенерировать Device ID |
| `subscription <add|remove|show|move|update>` | Управление подписками (alias: sub) |
| `bl <list|add|remove|find|init|load|unload>` | Управление bypass-списком |
| `version` | Версия |
| `help` | Справка |

### Флаги connect
- `-workers N` — количество воркеров (кратно 9, default: 9)
- `-mtu N` — MTU туннеля (default: 1280)
- `-mode tun\|socks\|raw` — режим подключения
- `-auto-switch` — авто-переключение при сбоях
- `-dns RESOLVER` — DNS резолвер
- `-captcha MODE` — режим обхода капчи (auto, rjs, wv) — передаётся в go_client
- `-socks-port PORT` — порт SOCKS5
- `-socks-user USER` / `-socks-password PASS` — аутентификация SOCKS5
- `-pub` / `--public` — слушать на 0.0.0.0 (только socks)
- `-listen ADDR` — привязать SOCKS5 к адресу (только socks)
- `-raw-port PORT` — порт raw режима (default: 56003)
- `-transport udp\|tcp` — транспорт до TURN-relay
- `-obfs MODE` — режим обфускации (audio/video/unified, default: audio)
- `-notls` — пропустить DTLS (RTP-obfs AEAD напрямую поверх TURN)
- `-bl DOMAINS` — домены для обхода туннеля
- `-bl-file PATH` — файл с доменами для обхода
- `-log` — выводить лог в терминал
- `-toggle` — остановить если запущен, запустить если остановлен
- `-go-client-binary PATH` — путь к бинарнику go_client (обязательно)

### VK авторизация (передаётся в go_client)
- `-vk-auth MODE` — режим VK авторизации (anonymous/account/teams, default: teams)
- `-vk-anon-path MODE` — анонимный путь VK TURN (vkcalls/legacy)
- `-vk-creds-file PATH` — файл с TURN кредами от аккаунта VK
- `-teams-cache PATH` — файл кэша кредов VK Teams

## Правила разработки

### Именование
- Файлы: `snake_case.go`
- Пакеты: короткие имена без подчёркиваний (`core`, `daemon`, `profile`, `connect`, `test`, `wireguard`, `wireproxy`, `net`, `captcha`, `bypass`, `obfs`, `stats`, `wrap`, `err`, `name`)
- Функции: `camelCase`, экспортируемые — с большой буквы
- Константы: `CamelCase` или `UPPER_CASE` для групповых констант

### Организация файлов
- Каждый подпакет `internal/core/` имеет чёткую ответственность
- Корень репозитория не содержит `.go` файлов (вся логика в `cmd/qwdtt/` и `internal/`)
- Тесты находятся рядом с кодом (`*_test.go`)
- go_client лежит в отдельной директории `/etc/qWDTT-linux/go_client/` и не модифицируется

### Зависимости
- `vendor/` закоммичен. При изменении зависимостей: `go mod tidy && go mod vendor`
- Не добавлять новые зависимости без обоснования
- Все зависимости уже зафиксированы в `go.mod` и `go.sum`

### Обработка ошибок
- Использовать `workerErrorHint()` из `internal/core/err/` для читаемых сообщений об ошибках работников
- Не маскировать ошибки временными обходными решениями
- Все ошибки должны логироваться с контекстом

### Логирование
- Префиксы по пакетам: `[КЛИЕНТ]`, `[ГРУППА]`, `[СЕССИЯ]`, `[ДИСП]`, `[СТАТИСТИКА]`, `[КАПЧА]`, `[ТУН]`, `[RAW-DIAG]`, `[АДАПТЕР]`
- Стандартный пакет `log`

### Тестирование
- Тесты находятся в файлах `*_test.go` рядом с кодом
- Запуск: `go test ./...`
- Перед коммитом обязательно запускать все тесты

### Сборка
- `go build -mod=vendor ./cmd/qwdtt`
- Для релиза: `go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt`
- Кросс-сборка: `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt`
- go_client собирается отдельно: `cd go_client && go build -o qwdtt-go-client .`

## Инструкции для AI-агентов

### Перед началом работы:
1. Изучить `cmd/qwdtt/main.go` — понимание структуры CLI команд и диспетчера
2. Изучить `pkg/qwdtt/qwdtt.go` — понимание базовых интерфейсов (`Transport`, `Client`, `Server`, `Link`, `Stream`, `Inbound`)
3. Изучить `internal/adapter/goclient/adapter.go` — понимание протокола взаимодействия с go_client
4. Изучить `internal/core/config/events.go` — обёртка над go_client адаптером
5. Проверить `go.mod` и `vendor/` перед добавлением каких-либо зависимостей
6. Ознакомиться с `modules/nixos/default.nix` и `flake.nix` если вносятся изменения в сборку
7. Не модифицировать код в `/etc/qWDTT-linux/go_client/` — это копия внешнего проекта

### Правила работы с кодом:
- **Не создавать дублирующую бизнес-логику** — если функционал уже существует в `internal/core/` или `go_client/`, использовать его
- **Не нарушать архитектурные границы** — каждый подпакет `internal/core/` имеет чёткую ответственность; не создавать циклических зависимостей между ними
- **Не добавлять новые зависимости без обоснования** — все зависимости закоммичены в `vendor/`; при добавлении нового пакета нужно запускать `go mod tidy && go mod vendor`
- **Не менять публичные интерфейсы без необходимости** — интерфейсы в `pkg/qwdtt/qwdtt.go` используются во всём проекте
- **Не удалять существующий функционал без явного основания**
- **Сохранять обратную совместимость там, где она предусмотрена** — особенно для CLI команд и форматов профилей
- **Проверять связанные тесты после изменений** — `go test ./...`
- **Не маскировать ошибки временными обходными решениями** — использовать `workerErrorHint()` для читаемых сообщений
- **Не придумывать несуществующие API, методы и модули** — использовать только то, что есть в коде
- **Не коммитить бинарники, секреты или ключи** — `.gitignore` уже настроен
- **Не изменять код в `/etc/qWDTT-linux/go_client/`** — это внешний проект, копия

### Действия перед началом задачи:
1. Прочитать соответствующий раздел `internal/core/` или `cmd/qwdtt/commands.go`
2. Понять, какие интерфейсы из `pkg/qwdtt/qwdtt.go` задействованы
3. Проверить существующие тесты для аналогичного функционала

### Действия перед завершением работы:
1. Запустить `go build ./...` и убедиться, что всё компилируется
2. Запустить `go vet ./...` и исправить все предупреждения
3. Запустить `go test ./...` и убедиться, что все тесты проходят
4. Убедиться, что не добавлены ненужные зависимости в `go.mod`/`vendor/`

## Ограничения

- Проект разработан под Linux (код с `netlink`, `nftables` не компилируется на других платформах)
- wintun удалён из зависимостей (был только для Windows)
- TUN/RAW режимы требуют `cap_net_admin` capabilities
- Только один профиль может быть активен одновременно в tun/raw режиме
- Autoswitch работает в одном режиме (только tun или только socks)
- go_client запускается как отдельный процесс, взаимодействие через stdin/stdout протокол и unix сокет (SCM_RIGHTS для TUN fd)
- Лицензия: GPL-3.0

## Ключевые файлы для быстрой навигации

| Назначение | Путь |
|-----------|------|
| Точка входа CLI | `cmd/qwdtt/main.go` |
| Реализация команд | `cmd/qwdtt/commands.go` |
| Ядро типов и интерфейсов | `pkg/qwdtt/qwdtt.go` |
| Регистрация модулей | `registry/registry.go` |
| Ядро VPN (Config, Start, Stop) | `internal/core/config/events.go` |
| Адаптер go_client | `internal/adapter/goclient/adapter.go` |
| Протокол адаптера | `internal/adapter/goclient/protocol.go` |
| DTLS/TURN сессии | `internal/core/session/session.go` (в go_client/) |
| Диспетчер пакетов | `internal/core/dispatcher/dispatcher.go` (в go_client/) |
| Рабочие группы | `internal/core/group/group.go` (в go_client/) |
| TUN интерфейс | `internal/core/raw/raw.go` |
| WireGuard конфиг | `internal/core/wireguard/wgconfig.go` |
| Wireproxy | `internal/core/wireproxy/wireproxy.go` |
| Bypass маршруты | `internal/core/bypass/bypass.go` |
| Допуск путей (Router) | `internal/core/net/router.go` |
| Обфускация | `internal/core/obfs/obfs.go` (в go_client/) |
| Капча | `internal/captcha/captcha.go` |
| Демон (PID, сокеты, сигналы) | `internal/daemon/daemon.go` |
| Профили (загрузка/сохранение) | `internal/profile/profile.go` |
| Подписки | `internal/subscription/subscription.go` |
| Утилиты (URL, транслитерация) | `internal/utils/utils.go` |
| Nix модуль | `modules/nixos/default.nix` |
| Flake | `flake.nix` |
| go_client (VPN ядро) | `/etc/qWDTT-linux/go_client/` |