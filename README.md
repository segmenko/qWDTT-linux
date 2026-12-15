# qWDTT-linux

[![GitHub release](https://img.shields.io/github/v/release/segmenko/qWDTT-linux?display_name=tag)](https://github.com/segmenko/qWDTT-linux/releases)
[![GitHub stars](https://img.shields.io/github/stars/segmenko/qWDTT-linux?style=flat)](https://github.com/segmenko/qWDTT-linux/stargazers)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

**CLI VPN-клиент для Linux, использующий TURN-серверы.** Поддерживает подключения через WireGuard (TUN), Raw TUN и локальный SOCKS5-прокси.

qWDTT-linux помогает управлять VPN-профилями из терминала: подключаться вручную или автоматически переключаться между профилями, проверять доступность серверов, настраивать DNS и исключения из туннеля, а также импортировать и распространять профили.

> Документация описывает возможности и команды проекта. Доступность конкретного сервера, профиля или способа подключения зависит от его конфигурации.

## Содержание

- [Возможности](#возможности)
- [Быстрый старт](#быстрый-старт)
- [Установка](#установка)
  - [NixOS Module](#nixos-module)
  - [Зависимости установки](#зависимости-установки)
  - [Скачивание бинарника](#скачивание-и-установка-бинарника-из-release)
  - [Сборка из исходников](#сборка-из-исходников)
- [Использование](#использование)
- [Команды](#команды)
- [Флаги connect](#флаги-connect)
- [Редактор bypass-списка](#редактор-bypass-списка-qwdtt-bl)
- [Auto-switch и режимы подключения](#auto-switch-и-режимы-подключения)
- [Форматы ссылок](#форматы-ссылок)
- [Управление профилями](#управление-профилями)
- [Подписки](#подписки-subscriptions)
- [DNS Resolvers](#dns-resolvers)
- [Suspend/Resume](#suspendresume)
- [Требования](#требования)
- [Лицензия](#лицензия)

## Возможности

<details>
<summary> show </summary>

### Подключение и сеть

- **Несколько режимов:** WireGuard через TUN, Raw TUN/TAP и SOCKS5 через gVisor.
- **Работа без постоянного запуска от root:** TUN/TAP использует `cap_net_admin` capabilities; SOCKS5 работает без root.
- **Auto-switch:** переключение между профилями при сбоях с учётом приоритетов; только включённые и загружаемые профили, круги повторяются до отключения.
- **DNS:** Yandex, Cloudflare и Google через UDP или DNS-over-HTTPS, а также пользовательские resolvers.
- **Bypass routes:** исключение доменов, IP и CIDR из туннеля; поддерживается JSON-файл и hot-reload с оговорёнными ограничениями.
- **Suspend/Resume:** автоматическое переподключение после пробуждения системы с systemd.

### Профили и управление

- Управление профилями, группами, приоритетами и состояниями enable/disable.
- Read-only профили через NixOS-модуль, в том числе с `sops-nix`.
- Подписки с обновлением профилей по HTTPS.
- Импорт профилей из JSON и ZIP, включая архивы мобильного приложения.
- Экспорт профиля в виде share-ссылки и QR-кода.
- Тестирование одного профиля или целой группы.

### Диагностика и интеграция

- Просмотр логов демона, в том числе в реальном времени.
- Debug-режим для мониторинга состояния соединения.
- D-Bus-уведомления о подключениях и событиях.
- Bash- и Fish-autocompletion.

</details>

## Быстрый старт

После установки бинарника и настройки необходимых capabilities добавьте подписку с HTTPS-сервера. Подписка загрузит набор VPN-профилей:

```bash
# Добавить подписку (имя будет взято из JSON)
qwdtt sub add https://example.com/sub.json

# Или задать подписке своё имя
qwdtt sub add "My VPN" https://example.com/sub.json

# Посмотреть подписки и загруженные профили
qwdtt sub show
qwdtt list

# Подключиться к нужному профилю
qwdtt connect <profile>

qwdtt ls -A # active
```

Замените URL на адрес вашей подписки. Чтобы обновить профили из источника:

```bash
qwdtt sub update "My VPN"
```

**Важно:** обновление подписки заменяет все связанные с ней профили: старые удаляются, затем загружаются актуальные. Приоритет при этом сохраняется у профилей с теми же именами. Используйте только доверенные источники подписок.

Если у вас есть отдельная ссылка `wdtt://` или `qwdtt://`, профиль можно добавить вручную:

```bash
qwdtt add myserver 'wdtt://IP:56000:56001:0:PASS:HASH1,HASH2'
qwdtt connect myserver
```

Замените `IP`, `PASS` и `HASH1,HASH2` реальными значениями из вашей конфигурации. Не публикуйте ссылки и конфигурации, содержащие секреты.

Режим **teams** не требует хешей

Для SOCKS5 вместо системного TUN:

```bash
qwdtt connect myserver -mode socks -socks-port 9050
```

Для автоматического переключения между включёнными профилями:

```bash
qwdtt connect -auto-switch
```

Подробные варианты команд и параметры приведены ниже.

## Важные замечания по безопасности

- Для режимов TUN/Raw требуется `cap_net_admin`; устанавливайте capability только для доверенного бинарника.
- Если SOCKS5 публикуется на внешнем интерфейсе через `--pub`/`--public` или `-listen 0.0.0.0`, задайте `--socks-user` и `--socks-password`. Без аутентификации прокси может быть доступен другим устройствам в сети.
- Профили, ссылки, пароли, Device ID и файлы подписок могут содержать чувствительные данные. Не добавляйте их в публичные issue, логи или репозиторий.
- `qwdtt sub update` заменяет набор профилей соответствующей подписки. Перед обновлением убедитесь, что источник подписки доверенный.

---

## Установка
### NixOS Module
<details>
<summary> show </summary>

Автоматически настраивает capabilities.

Для удобной работы с NixOS-конфигурацией можно использовать **`tack`** — инструмент для pinning (фиксации) flake inputs, каналов Nix и локальных путей. Это помогает явно закреплять используемые источники и пути в конфигурации.


**Пример конфигурации (`/etc/nixos/qwdtt-cli.nix`):**

```nix
{ config, lib, pkgs, ... }:
let
qwdtt = builtins.getFlake "/etc/qWDTT-linux"; # local path after git clone (--impure)
# or with internet https://github.com/segmenko/qWDTT-linux
in
{
  imports =
  [
    qwdtt.nixosModules.qwdtt
  ];
  services.qwdtt = {
    enable = true;
    #secretsManager = "none" # for own manager or auto, sops-nix, agenix
    
    # package = pkgs.qwdtt;  # override package if needed
    deviceId = config.sops.secrets.wdtt-id.path; # Device ID for all profiles (path or string)

    users = [ "alice" ];

    profiles = {
    # read-only profiles can only be enabled/disabled
      phone0 = {
        # alice has access to sops file
        link = config.sops.secrets.phone0.path; # (path or string)
        priority = 100;
      };
      phone1 = {
        link = config.sops.secrets.phone1.path;
      };
      pc0 = {
        link = config.sops.secrets.pc0.path;
        deviceId = config.sops.secrets.pc0.path; # particular Id for profile
      };
    };

    enableBashIntegration = true;
    enableFishIntegration = true;
    # wrappers.enable = true;  # defaults to true
    # wrappers.group = "users";  # a group that can run wrapped binaries
  };
}
```

Модуль автоматически:
- Установит `qwdtt`
- Создаст security wrapper `qwdtt` с `cap_net_admin` для работы без sudo (`services.qwdtt.wrappers.enable = true;`)

Примените конфигурацию:
```bash
sudo nixos-rebuild switch
```

После установки `qwdtt` доступен через `/run/wrappers/bin/qwdtt`, `qwdtt`.
</details>

## Зависимости установки

### Debian/Ubuntu

```bash
sudo apt install iputils-ping curl
```

### Arch Linux

```bash
sudo pacman -S iputils curl
```

### Fedora

```bash
sudo dnf install iputils curl
```

#### До v1.0.0 также
```
patchelf
```

### Скачивание и установка бинарника из Release

Артефакты доступны для платформ:
- x86_64 (`qwdtt-linux-amd64.tar.gz` или `qwdtt-linux-amd64`)
- arm64 (`qwdtt-linux-arm64.tar.gz` или `qwdtt-linux-arm64`)

#### проверка командой
```
uname -m

# x86_64  → amd64
# aarch64 → arm64
```

**Вариант 1: Tarball (включает bash, fish completions)**

```bash
# Скачать и распаковать tarball нужной платформы
# x86_64:
curl -L https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.1/qwdtt-linux-amd64.tar.gz | tar xz
# arm64:
# curl -L https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.1/qwdtt-linux-arm64.tar.gz | tar xz

# Перейти в каталог
cd qwdtt-linux-amd64

# Сделать исполняемым
chmod +x qwdtt

# Опционально: переместить в /usr/local/bin для доступа без полного пути
sudo mv qwdtt /usr/local/bin/

# Установить completions (уже внутри tarball, но можно и вручную)
sudo cp completions/qwdtt.bash /etc/bash_completion.d/qwdtt    # Bash
# mkdir -p ~/.config/fish/completions && cp completions/qwdtt.fish ~/.config/fish/completions/  # Fish

# Установить capabilities
sudo setcap cap_net_admin+eip qwdtt
```

**Вариант 2: Сырой бинарник**

```bash
# x86_64:
curl -L -o qwdtt https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.1/qwdtt-linux-amd64
# arm64:
# curl -L -o qwdtt https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.1/qwdtt-linux-arm64

chmod +x qwdtt
sudo mv qwdtt /usr/local/bin/
sudo setcap cap_net_admin+eip qwdtt
```

<details>
<summary> show </summary>

#### Проверка контрольной суммы

У каждого файла релиза в секции **Assets** страницы релиза рядом с именем показана его SHA-256 подпись (digest) — её можно сверить визуально. Для проверки всех файлов одной командой скачайте `SHA256SUMS.txt` и файлы релиза в один каталог:

```bash
curl -L -O https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.1/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
# Ожидаемый вывод: каждая строка заканчивается на OK
```

</details>

### Установка автодополнения

```bash
# Bash:
sudo cp completions/qwdtt.bash /etc/bash_completion.d/qwdtt
# Fish:
mkdir -p ~/.config/fish/completions
cp completions/qwdtt.fish ~/.config/fish/completions/
```

### Сборка из исходников

Минимальная версия Go — **1.26**.

Ядро VPN (go_client) встроено в бинарник (self-reexec): собирается **один** артефакт, отдельный `qwdtt-go-client` не нужен.

```bash
### Установить Go (ещё не установлен)
# Для x86_64:
wget https://go.dev/dl/go1.26.0.linux-amd64.tar.gz

# Для arm64 (ARM64):
wget https://go.dev/dl/go1.26.0.linux-arm64.tar.gz

sudo tar -C /usr/local -xzf go1.26.0.linux-*.tar.gz
export PATH=$PATH:/usr/local/go/bin

### Собрать из исходников (одна команда)
git clone https://github.com/segmenko/qWDTT-linux
cd qWDTT-linux

# Для x86_64:
go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt

# Для arm64 (ARM64):
GOARCH=arm64 go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt

## Опционально: переместить в /usr/local/bin для доступа без полного пути
# sudo mv qwdtt /usr/local/bin/

### Установить capabilities, иначе только `--mode socks`
sudo setcap cap_net_admin+eip qwdtt
```

**Кросс-сборка для arm64 на x86_64 машине** (без cgo):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt
```

## Использование
<details>
<summary> show </summary>

```bash
# Добавить профиль (wdtt:// ссылка)
qwdtt add myserver wdtt://1.2.3.4:56000:56001:0:pass:hash1,hash2

# Добавить профиль (qwdtt://config ссылка — более гибкий формат с query-параметрами)
# ВАЖНО: для bash обязательно закавычивайте URL с & — иначе bash разобьёт команду
qwdtt add "qwdtt://config?name=МойСервер&peer=1.2.3.4:56000&hashes=hash1,hash2&workers=18&port=9000&pass=secret"

# Добавить профиль по qwdtt://config ссылке (имя берётся из параметра name)
qwdtt add 'qwdtt://config?name=МойСервер&peer=1.2.3.4:56000&hashes=hash1,hash2&workers=18&port=9000&pass=secret'

# Импорт профилей из JSON или ZIP (например, экспорт из мобильного клиента)
qwdtt import /path/to/profiles.json
qwdtt import /path/to/profiles.zip
qwdtt import profiles.json --dry-run      # просмотр без сохранения

# Подключиться
qwdtt con myserver

# Автопереключение профилей с режимом Raw
qwdtt con -auto-switch --mode raw

# С кастомным DNS resolver
qwdtt con myserver -dns doh-cloudflare
qwdtt con myserver -dns custom:8.8.8.8:53,1.1.1.1:53
qwdtt con myserver -dns doh:https://dns.example.com/dns-query

# Debug информация о подключении
qwdtt debug
# или watch -n 1 qwdtt debug


# Просмотр лога профиля (по умолчанию последние 40 строк)
qwdtt log estoniya
qwdtt log estoniya -n 20

# Просмотр лога в реальном времени
qwdtt log autoswitch -f

# Live лог при подключении
qwdtt con -auto-switch -log

# SOCKS5 режим с доступом извне (0.0.0.0 вместо 127.0.0.1)
qwdtt con --mode socks --pub
qwdtt con --mode socks --public --socks-port 9051

# Отключить autoswitch (по имени текущего подпрофиля или без аргументов)
qwdtt discon <current-profile-name>

# Принудительно переключиться на следующий профиль в auto-switch режиме
qwdtt switch

# Отключиться
qwdtt disconnect (выбор, если несколько)

# Управление
qwdtt ls                    # список
qwdtt ls work               # список профилей в группе "work"
qwdtt ls work personal      # список профилей в группах "work" или "personal"
qwdtt edit myserver -priority 100
qwdtt edit srv1 srv2 -priority 100   # изменить приоритет нескольких профилей
qwdtt edit myserver -groups work,personal
qwdtt edit myserver -groups ""
qwdtt disable myserver mysrv2         # отключить несколько профилей
qwdtt enable myserver mysrv2          # включить несколько профилей
qwdtt rm myserver mysrv2              # удалить несколько профилей
qwdtt show myserver mysrv2            # показать несколько профилей
qwdtt move myserver myserver-new      # переименовать профиль
qwdtt share myserver        # QR-код и share-ссылка (wdtt:// формат)
qwdtt share myserver -qwdtt  # QR-код и qwdtt://config? ссылка (alias: -q)
qwdtt share myserver | tail -n1 | wl-copy  # скопировать share-ссылку в буфер обмена
```
</details>

## Команды

```
qwdtt connect <profile> [флаги]      - Подключиться к VPN (alias: con; без профиля — интерактивный выбор)
qwdtt disconnect [profile] [-y]      - Отключиться от VPN (alias: discon; без профиля — единственный запущенный демон или интерактивный выбор; имя текущего подпрофиля autoswitch отключает autoswitch целиком; -y — пропустить подтверждение)
qwdtt switch                         - Переключить на следующий профиль в auto-switch режиме (alias: sw)
qwdtt log [profile] [-n N] [-f]      - Показать лог демона (alias: lg; без профиля — autoswitch, если запущен, иначе первый запущенный демон)
qwdtt share <name> [-qwdtt|-q]       - Показать share-ссылку и QR-код (-qwdtt/-q: qwdtt://config? формат)
qwdtt debug                          - Показать debug-информацию о состоянии подключения (alias: deb)
qwdtt test [profile1 or link...] [флаги]    - Тестировать подключение (VKAuth, Workers, Connect, InternetCheck; без аргументов — все профили)
                                        Аргументы: имена профилей, маски, wdtt:// и qwdtt:// ссылки
qwdtt add <name> <wdtt://... или "qwdtt://config?name=..."> - Добавить профиль
qwdtt edit <name1> [name2] ... [флаги]  - Редактировать профили (флаги применяются ко всем)
qwdtt move <old_name> <new_name>      - Переименовать профиль (alias: mv)
qwdtt remove <name1> [name2] ...     - Удалить профили (alias: rm, запрашивает подтверждение, -y/-yes — без него)
qwdtt list [<group1> ...] [флаги]    - Список профилей, отфильтрованный по группам (alias: ls)
qwdtt show <name1> [name2] ...       - Показать профили (alias: sh)
qwdtt enable <name1> [name2] ...     - Включить профили (alias: en)
qwdtt disable <name1> [name2] ...    - Отключить профили (alias: dis)

# Управление группами: edit, remove, show, enable, disable, test поддерживают -group
qwdtt enable -group work             - Включить все профили группы "work"
qwdtt disable -group work            - Отключить все профили группы "work"
qwdtt en -ro                         - Включить все read-only профили (alias: enable -ro)
qwdtt show -group work               - Показать все профили группы "work"
qwdtt remove -group work             - Удалить все профили группы "work"
qwdtt edit -group work -priority 100 - Изменить все профили группы "work"
qwdtt test -group work               - Протестировать все профили группы "work"

# Маски (glob): edit, remove, show, enable, disable, test принимают маски * ? [abc]
qwdtt rm 'wdtt_*'                    - Удалить все профили, начинающиеся с wdtt_ (с подтверждением)
qwdtt rm 'wdtt_*' -y                 - То же без подтверждения
qwdtt test 'wdtt_*'                  - Протестировать все профили по маске
# ВАЖНО: в fish и bash маску нужно заключать в кавычки, иначе её раскроет сам шелл
qwdtt import <file.json|file.zip> [--dry-run] - Импортировать профили из JSON или ZIP (--dry-run: просмотр без сохранения)
qwdtt bl <add|list|remove|find|init|load|unload> [-file PATH] [-p PROFILE] [-r] - Управление списком обхода туннеля (bypass routes) в JSON-файле
  bl list                   - Показать домены из файла (отметки [!] и [-] для неприменённых/удалённых)
  bl add <d1> [d2...] [-r]  - Добавить домены/IP в файл (-r: hot-reload без переподключения)
  bl remove <d1> [d2...] [-r] - Удалить домены из файла (-r: hot-reload без переподключения)
  bl find <d1> [d2...]      - Проверить, есть ли домены в файле
  bl init [PATH]            - Создать новый bl-file (по умолчанию: qwdtt_bl.json в текущей директории)
  bl load <path>            - Подменить bl-file для уже запущенного tun/raw/socks соединения без переподключения
  bl unload [-p PROFILE]    - Оставить только inline -bl домены, отбросив bl-file
  Для подкоманд, кроме init, можно указать -file PATH или -p/--profile PROFILE;
  без этих флагов программа пытается автоопределить bl-file текущего запущенного профиля.
  Для socks-профилей указывайте -p/--profile.
qwdtt subscription <add|remove|show|move|update> [флаги] - Управление подписками (alias: sub)
  add <url>                    - Добавить подписку (имя берётся из JSON subscriptionName)
  add <name> <url>             - Добавить подписку с явным именем
  remove <name> [-y]           - Удалить подписку и все её профили (alias: rm)
  show [<name>]                - Показать подписку или список всех (alias: sh)
  move <old> <new>             - Переименовать подписку (alias: mv)
  update [<name>] [-y]         - Обновить профили из подписки (перезаписывает все профили)
qwdtt device-id [id]                 - Показать/установить Device ID (alias: id)
qwdtt regenerate-id                  - Перегенерировать Device ID
qwdtt version                        - Версия (alias: --version)
qwdtt help                           - Показать справку (alias: -h, --help)
qwdtt help <command> [sub]           - Справка по команде: флаги и примеры (например: qwdtt help connect)
qwdtt <command> help                 - То же для любой команды (например: qwdtt bl help add, qwdtt connect --help)
```

### Параметры `debug`

- `--proto LIST` — последовательно проверить указанные протоколы; доступны `tls1.0`, `tls1.1`, `tls1.2`, `tls1.3`, `http1`, `http2`, `http3`. По умолчанию проверяются все.
- `--target host:port` — адрес для проверки (по умолчанию `harizma.ai:443`).
- `--timeout N` — таймаут dial/handshake в секундах (по умолчанию `2`).

Примеры:

```bash
qwdtt debug --proto tls1.2,tls1.3
qwdtt debug --proto http2,http3
qwdtt debug --target example.com:443 --proto tls1.2,tls1.3,http1,http2
qwdtt debug --target example.com:443 --proto tls1.3 --timeout 3
```

### Короткие алиасы

```
con    - connect
discon - disconnect
lg     - log
sh     - show
ls     - list
rm     - remove
id     - device-id
en     - enable
dis    - disable
deb    - debug
sub    - subscription
mv     - move
```

## Флаги connect

- `-auto-switch` - переключение между профилями при сбоях
- `-toggle` - остановить запущенный профиль (или autoswitch), либо запустить если не запущен
- `-workers N` - количество воркеров (кратно 9, default: 9)
- `-mtu N` - MTU туннеля (default: 1280, max: 1500)
- `-timeout N` - таймаут для auto-switch (default: 120)
- `-hashes H1,H2` - переопределить хеши профиля
- `-dns RESOLVER` - DNS resolver (default: yandex)
  - Опции: `yandex`, `cloudflare`, `google`
  - DoH: `doh-yandex`, `doh-cloudflare`, `doh-google`
  - Кастомный UDP: `custom:8.8.8.8:53,1.1.1.1:53`
  - Кастомный DoH: `doh:https://dns.example.com/dns-query`
- `-captcha MODE` - режим обхода captcha (default: auto)
  - Опции: `auto`, `rjs`, `wv`
- `-mode MODE` - режим подключения (default: tun)
  - Опции: `tun` — прямой WireGuard через kernel; `socks` — локальный SOCKS5 прокси
  - `raw` — сырой IP-режим через TUN/TAP интерфейс, лучшая оптимизация на сервере
  - Алиасы: `wg`/`wgtun` = `tun`, `rawtun` = `raw`, `wgsocks` = `socks`
- `-socks-port PORT` - порт SOCKS5 (default: 9050, требуется с `-mode socks`)
- `-socks-user USER` - логин SOCKS5 (только с `-mode socks`)
- `-socks-password PASS` - пароль SOCKS5 (только с `-mode socks`)
- `-pub` / `--public` - слушать на 0.0.0.0 вместо 127.0.0.1 (только с `-mode socks`)
  - При публичном доступе (0.0.0.0: `--pub`/`--public` или `-listen 0.0.0.0`) рекомендуется указать `-socks-user` и `-socks-password` для аутентфикации; иначе SOCKS5 доступен без пароля извне (выводится предупреждение)
- `-listen ADDR` - привязать SOCKS5 к конкретному адресу вместо 127.0.0.1 (только с `-mode socks`)
  - Пример: `0.0.0.0`, `192.168.1.5` (не совместим с `-pub`/`--public`)
- `-raw-port PORT` - порт для raw TUN режима (default: 56003, требуется с `-mode raw`)
- `-transport TRANSPORT` - транспорт до TURN-relay: `udp` или `tcp` (default: udp). Использовать `tcp`, если UDP до TURN-relay блокируется
- `-log` - выводить лог демона в терминал в реальном времени
- `-bl` / `--black-list` - обход туннеля для указанных доменов/IP/CIDR: они идут напрямую, остальное — через туннель (режимы `tun`, `raw` и `socks`)
  - Домены передаются через пробел после флага, например: `-bl example.com yandex.ru`; их также можно передать позиционными аргументами после `-bl`.
  - В режиме `socks` bypass работает на уровне SOCKS5-прокси: запросы к этим доменам/IP идут напрямую, не через туннель
- `-bl-file PATH` / `--black-list-file` - прочитать домены из JSON-файла (поле `bypassRoutes`), можно комбинировать с `-bl`
  - Пример: `-bl-file ./qwdtt_bypass_sites.json`
  - **Cross-mode синхронизация kernel-роутов:** если `tun`/`raw`‑профиль подключается *после* уже запущенных `socks`‑профилей с bypass‑списками, их домены автоматически добавляются в kernel host‑роуты (через `127.0.0.1` control-socket, read-only `GET_BL`), чтобы соединения из socks‑daemon не «протекали» в `wg-qwdtt`/`raw-qwdtt`. Требований root у socks‑профиля при этом нет — запрос инициирует kernel‑профиль (где уже есть `cap_net_admin`).
  - **Известное ограничение (не исправлено):** hot‑reload bypass‑списка уже запущенного `socks`‑профиля (`bl load -r` / `-bl ... -r`) **не** пересинхронизирует kernel‑роуты уже поднятого `tun`/`raw`‑профиля — изменения вступят в силу после **переподключения** kernel‑профиля. До переподключения поведение может отличаться от ожидаемого (direct‑трафик socks не будет обходить kernel‑туннель).

- `-notls` - пропустить DTLS (RTP-obfs AEAD напрямую поверх TURN). Осмыслен только для `-mode raw`; в tun/socks режиме игнорируется (WireGuard-конфиг выдаётся сервером по DTLS).
- `-obfs MODE` - режим обфускации (default: audio). Опции: `audio`, `video`, `unified`.
- `-go-client-binary PATH` - путь к внешнему бинарнику go_client. Если не указан, бинарник перезапускает самого себя в режиме go_child (self-reexec, встроенный go_client).
- `-vk-auth MODE` - режим VK авторизации (default: teams). Опции: `anonymous`, `account`, `teams`.
- `-vk-anon-path MODE` - анонимный путь VK TURN. Опции: `vkcalls`, `legacy`.
- `-vk-creds-file PATH` - файл с TURN кредами от аккаунта VK (для `-vk-auth account`).
- `-teams-cache PATH` - файл кэша кредов VK Teams (для `-vk-auth teams`).

## Редактор bypass-списка (`qwdtt bl`)

<details>
<summary> show </summary>

Управляет списком обхода туннеля (поле `bypassRoutes`) в JSON-файле — тем же, что используется с флагом `-bl-file`. Работает как с обычным JSON-файлом, так и с ZIP (редактирование только файла, ZIP только для чтения).

```bash
# Показать все домены из файла (отметки [!] и [-] для неприменённых/удалённых)
qwdtt bl list -file ./qwdtt_bypass_sites.json

# Добавить домены/IP (при необходимости файл создастся)
qwdtt bl add example.com yandex.ru -file ./qwdtt_bypass_sites.json
# -r: применить изменения на лету без переподключения
qwdtt bl add example.com yandex.ru -file ./qwdtt_bypass_sites.json -r

# Удалить домены
qwdtt bl remove example.com -file ./qwdtt_bypass_sites.json
# -r: применить удаление на лету
qwdtt bl remove example.com -file ./qwdtt_bypass_sites.json -r

# Проверить, есть ли домены в файле
qwdtt bl find yandex.ru -file ./qwdtt_bypass_sites.json

# Подменить bl-file у уже запущенного соединения (tun/raw/socks) без переподключения
qwdtt con myserver -bl-file ./qwdtt_bypass_sites.json
qwdtt bl load ./qwdtt_bypass_sites_2.json              # заменить bl-file на лету
qwdtt debug                                           # увидеть новые splitroutes

# Отключить bl-file для запущенного соединения: использовать только inline -bl домены
qwdtt bl unload                                       # автоопределение TUN/RAW
qwdtt bl unload -p socks-profile                      # для socks профиля
```

- Для всех подкоманд, кроме `init`, можно указать `-file PATH` или `-p/--profile PROFILE`; если флаги не заданы, программа пытается автоматически определить bl-file текущего запущенного профиля.
- `-p` / `--profile PROFILE` задаёт целевой профиль; используйте его, в частности, для SOCKS-профилей.
- `-r` / `--reload` — применить изменения на лету (hot-reload) без переподключения. Флаг доступен для `add` и `remove`.
  - **Важно:** для `socks`‑профиля hot‑reload меняет лишь его users‑level bypass‑список; если параллельно запущен `tun`/`raw`‑профиль, kernel‑роуты к его доменам будут пересинхронизированы только при следующем connect kernel‑профиля (см. known limitation выше).
- В режимах `tun`/`raw` поддомены доменов из bypass-списка также идут напрямую: демон перехватывает DNS (порт 53) и по ответам ставит динамические host-маршруты на IP любого поддомена из списка (с TTL из ответа). DNS-over-HTTPS (порт 443) перехват не видит — для таких клиентов поддомен нужно указать явно. В `socks` поддомены покрываются суффиксным матчингом роутера.
- Формат поля `bypassRoutes` (массив или строка с переносами) сохраняется при редактировании; для нового файла создаётся заголовок `qwdtt-bypass`.
- IDN-домены (втб.рф) хранятся в punycode (xn--), а при выводе (`list`) показываются в Unicode.
- `list` помечает неприменённые домены `[!]` и удалённые без `-r` — `[-]`.
</details>

## Флаги list

- `-en` / `-enabled` - показать только включённые профили
- `-dis` / `-disabled` - показать только отключённые профили
- `-ro` - показать только read-only профили
- `-sub` - показать только профили, управляемые подписками
- `-active` / `-A` - показать только запущенные (активные) профили
- `-no-ip` - не показывать IP (адрес сервера) профилей
- `<group1> [group2] ...` - позиционный аргумент: показать только профили из указанных групп (поддерживается несколько)

  Примеры: `qwdtt ls work`, `qwdtt ls work personal`, `qwdtt ls -ro`, `qwdtt ls -en work`, `qwdtt ls -A`, `qwdtt ls -no-ip`

## Флаги edit

- `-peer ADDR` - изменить адрес сервера (IP:PORT)
- `-password PASS` - изменить пароль
- `-hashes H1,H2` - изменить хеши
- `-device-id ID` - изменить Device ID
- `-group GROUP` - применить к профилям группы
- `-listen ADDR` - изменить локальный UDP адрес (default: 127.0.0.1:9000)
 - `-priority N` - установить приоритет профиля (выше = раньше в auto-switch)
 - `-workers N` - установить количество воркеров (должно быть кратно 9: 9, 18, 27, ...)
 - `-groups G1,G2` - установить группы профиля (через запятую, "" или "none" для очистки)

## Флаги enable/disable

- `-group GROUP` - включить/отключить все профили в группе
- `-ro` - только read-only профили (имена с префиксом `ro-`)
- `-sub` - только профили, управляемые подписками

## Флаги test (не рекомендуется часто стучаться в turn)

- `-ro` - тестировать только read-only профили
- `-en` / `-enabled` - тестировать только включённые профили
- `-dis` / `-disabled` - тестировать только отключённые профили
- `-group GROUP` - тестировать все профили группы
- `-sub` - тестировать все профили, управляемые подписками
- `-mode MODE` - режим подключения: `tun`, `socks` или `raw` (алиасы: `wg`/`wgtun`, `rawtun`, `wgsocks`; default: tun)
- `-socks-port N` - порт SOCKS5 (default: 9050, с `-mode socks`)
- `-socks-user USER` - логин SOCKS5 (только с `-mode socks`)
- `-socks-password PASS` - пароль SOCKS5 (только с `-mode socks`)
- `-pub` / `--public` - слушать на 0.0.0.0 вместо 127.0.0.1 (только с `-mode socks`)
- `-listen ADDR` - привязать SOCKS5 к конкретному адресу (только с `-mode socks`)
- `-timeout N` - таймаут тестирования подключения в секундах (default: 10)
- `-delay N` - пауза между профилями в секундах (default: 5)
- `-transport TRANSPORT` - транспорт до TURN-relay: `udp` или `tcp` (default: udp)

  Примеры: `qwdtt test --delay 2`, `qwdtt test myserver mysrv2 --delay 10`, `qwdtt test myserver -mode socks -socks-port 9051`

## Auto-switch и режимы подключения

**Auto-switch (autoswitch):**
- Только один autoswitch daemon может быть запущен одновременно; в режимах `tun`/`raw` одновременно владеет сетью не более одного kernel-демона (второй не стартует)
- Autoswitch работает в одном режиме на всех профилях: `tun` (по умолчанию), `raw` или `socks` (`--mode`)
- Порядок профилей: включённые и загружаемые (есть peer/password), сначала с более высоким приоритетом, при равных — по имени; явно указанный стартовый профиль (`qwdtt con <profile> -auto-switch`) идёт первым, даже если отключён
- При сбое попытки или разрыве текущего соединения — переход к следующему профилю (пауза 2 с; один и тот же `device_id` не переиспользуется чаще, чем раз в 5 с); после последнего профиля круг повторяется с первого — демон сам не завершается
- Список профилей пересобирается в начале каждого круга: enable/disable и смену приоритета подхватывает со следующего круга
- Ручное переключение — `qwdtt switch` (`sw`); остановка — `qwdtt discon` или `qwdtt discon <текущий-подпрофиль>`
- Таймаут на установку соединения одной попытки — `-timeout` (по умолчанию 120 с)

**Режим tun:**
- Алиасы для `-mode` (в `connect` и `test`): `wg`/`wgtun` = `tun`, `rawtun` = `raw`, `wgsocks` = `socks`
- Только одно активное tun-соединение (через WireGuard kernel interface `wg-qwdtt`)
- Туннель работает только по IPv4: на время tun/raw-сессии маршруты `::/1` и `8000::/1` ставятся в unreachable-blackhole, поэтому приложения сразу откатываются на IPv4 вместо зависания на недоступном нативном IPv6 (явные bypass `/128` из bl-списка при этом продолжают ходить напрямую)

**Режим socks:**
- SOCKS5 прокси через gVisor (без root)
- Несколько SOCKS5 соединений возможны одновременно с разными портами (`-socks-port PORT`)

**Режим raw:**
- Использует `netlink` для настройки маршрутов и IP-адреса
- IPv4-only, как и `tun`: IPv6 на время сессии уходит в unreachable-blackhole (`::/1`, `8000::/1`), туннельный адрес выдаётся сервером через RAWCONF
- MSS clamp выполняется через nftables (GO библиотека `google/nftables)
- Флаг `-raw-port PORT` задаёт порт для обратного соединения (default: 56003)

## Форматы ссылок
<details>
<summary> show </summary>

Поддерживаются два формата ссылок для добавления профилей:

**1. wdtt:// (позиционный формат):**
```
wdtt://IP:DTLSPort:PORT2:PORT3:password:hash1,hash2#Name
```
Пример: `wdtt://1.2.3.4:56000:56001:0:pass:hash1,hash2#MyServer`

**2. qwdtt://config (query-параметры, более гибкий):**
```
qwdtt://config?name=Имя&peer=IP:DTLSPort&hashes=hash1,hash2&workers=18&port=9000&pass=пароль
```
Параметры:
- `name` — имя профиля (обязательно для `qwdtt add <URL>`)
- `peer` — адрес сервера в формате `IP:PORT` (обязательно)
- `hashes` — хеши через запятую (один обязателен)
- `workers` — количество воркеров (по умолчанию 9)
- `port` — локальный порт прослушивания (по умолчанию 9000)
- `pass` — пароль (обязательно)

Оба формата поддерживаются в командах `add`, `test` и для `share -qwdtt` (alias `-q`).

> **Важно для bash**: ссылка **qwdtt://config?** содержит символы `&`, которые bash интерпретирует как оператор фонового выполнения. **Обязательно закавычивайте** URL в кавычки:
> ```bash
> # Правильно (одинарные кавычки):
> qwdtt add 'qwdtt://config?name=МойСервер&peer=1.2.3.4:56000&pass=secret'
> qwdtt test 'qwdtt://config?name=МойСервер&peer=1.2.3.4:56000&pass=secret'
> ```
> В fish или zsh эта проблема отсутствует.
</details>

## Управление профилями

**Приоритеты:**
- Профили с более высоким приоритетом используются первыми в `-auto-switch`
- По умолчанию priority = 0
- Пример: `qwdtt edit myserver -priority 100`
- При обновлении подписки прежний приоритет сохраняется у профилей с теми же именами

**Отключенные профили:**
- Не отображаются в интерактивном выборе
- Не используются в `-auto-switch`
- Можно подключиться явно: `qwdtt con disabled-profile`
- Незагружаемые профили (битый JSON, недоступный `link_file`, пустой peer/password) не показываются в `ls` и не участвуют в `-auto-switch`

**Read-only профили (NixOS):**
- Управляются через NixOS конфигурацию
- Имена с префиксом `ro-` (например, `ro-work`)
- Нельзя редактировать или удалить через CLI
- Можно включать/отключать: `qwdtt enable ro-work`
- С флагом `-ro` можно включать/отключать все read-only профили сразу: `qwdtt enable -ro`, `qwdtt disable -ro`
  - Поддержка sops-nix для секретов (device_id, wdtt:// ссылки)
  - Автоматически создаются для указанных пользователей

## Подписки (Subscriptions)

Подписки позволяют получать и автоматически обновлять наборы профилей с HTTPS-сервера.

### Формат JSON подписки

```json
{
  "subscriptionName": "BLUA VPN",
  "description": "Подписка · до 24.08.2026",
  "profiles": [
    {
      "name": "FREELAND",
      "peer": "121.11.142.10:56000",
      "password": "P@ssw0rd",
      "hashes": "hash_1,hash_2",
      "workersPerHash": 16,
      "listenPort": 9000
    }
  ]
}
```

Поддерживаются алиасы: `groupName` вместо `subscriptionName`, `servers` вместо `profiles`,
`workersPerHash` вместо `workers`, `listenPort` вместо `port`,
`pass` вместо `password`. Ответ может быть JSON или Base64 с JSON внутри.

### Команды

| Команда | Описание |
|---------|----------|
| `qwdtt sub add <url>` | Добавить подписку (имя из `subscriptionName` в JSON) |
| `qwdtt sub add <name> <url>` | Добавить подписку с явным именем |
| `qwdtt sub show [<name>]` | Показать подписку или список всех |
| `qwdtt sub move <old> <new>` | Переименовать подписку (alias: mv) |
| `qwdtt sub update [<name>]` | Обновить профили из подписки (заменяет все профили) |
| `qwdtt sub upd [<name>]` | alias для update |
| `qwdtt sub rm <name>` | Удалить подписку и все её профили |

Флаги: `-y` / `-yes` — пропустить подтверждение.

### Ограничения подписок

- Профили из подписки создаются как обычные профили, но находятся в группе с именем подписки
- Группу подписки **нельзя** удалить из профиля (`edit -groups` заблокирован)
- В группу подписки **нельзя** добавить другие профили
- Профили подписки нельзя удалить через `qwdtt rm` — используйте `qwdtt sub rm`
- `qwdtt sub update` **заменяет** все профили подписки (удаляет старые, создаёт новые)

### Примеры

```bash
# Добавить подписку (имя из JSON)
qwdtt sub add https://example.com/sub.json -y

# Добавить подписку с явным именем
qwdtt sub add "My VPN" "https://example.com/sub.json"

# Показать все подписки
qwdtt sub show

# Обновить конкретную подписку
qwdtt sub update "DarkBit VPN"

# Обновить все подписки
qwdtt sub update

# Удалить подписку и все её профили
qwdtt sub rm "DarkBit VPN" -y
```

## DNS Resolvers

<details>
<summary> show </summary>
Поддерживаются следующие DNS resolvers:

**Стандартные UDP:**
- `yandex` (default) - 77.88.8.8, 77.88.8.1
- `cloudflare` - 1.1.1.1, 1.0.0.1
- `google` - 8.8.8.8, 8.8.4.4
- `custom:IP:PORT,IP:PORT` - кастомные UDP серверы

**DNS-over-HTTPS (DoH):**
- `doh-yandex` - https://common.dot.dns.yandex.net/dns-query
- `doh-cloudflare` - https://cloudflare-dns.com/dns-query
- `doh-google` - https://dns.google/dns-query
- `doh:https://...` - кастомный DoH endpoint

Пример: `qwdtt con myserver -dns doh-cloudflare`
</details>

## Suspend/Resume

Автоматическое переподключение после пробуждения через systemd D-Bus. Работает без настройки на системах с systemd.

## Требования

- Linux
- `iputils` (ping), `curl`
- `cap_net_admin` capabilities (иначе будет доступен только socks)
- systemd (для suspend/resume)
- D-Bus session bus (для уведомлений)
- Версия ядра => 4.14 (MSS clamp, стабильность для режима Raw)

## Лицензия

[GNU GPL-3.0](LICENSE)
