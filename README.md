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
- **Auto-switch:** переключение между профилями при сбоях.
- **DNS:** UDP и DNS-over-HTTPS, а также пользовательские resolvers.
- **Bypass routes:** исключение доменов, IP и CIDR из туннеля.
- **Suspend/Resume:** автоматическое переподключение после пробуждения системы с systemd.

### Профили и управление

- Управление профилями, группами, приоритетами и состояниями enable/disable.
- Read-only профили через NixOS-модуль, в том числе с `sops-nix`, `agenix`.
- Подписки с обновлением профилей по HTTPS.
- Импорт профилей из JSON и ZIP, включая архивы мобильного приложения.
- Экспорт профиля в виде share-ссылки и QR-кода в терминале.

### Диагностика и интеграция

- Просмотр логов демона, в том числе в реальном времени.
- D-Bus-уведомления о подключениях и событиях.
- Bash- и Fish-autocompletion.

</details>

## Быстрый старт

Покажем полный цикл: получить профили тремя способами, подключиться, проверить и отключиться. Команды можно выполнять подряд; вместо `IP`, `PASS`, `HASH` и адреса подписки подставьте свои значения. Если бинаря ещё нет — сначала поставьте его по разделу [Установка](#установка).

### 1. Профиль по ссылке `wdtt://`

Позиционный формат ссылки (имя — после `#` или задаётся аргументом перед ссылкой):

```bash
qwdtt add myserver 'wdtt://IP:56000:56001:0:PASS:HASH1,HASH2'
```

Ожидаемый вывод:

```text
[OK] Профиль 'myserver' добавлен
  Peer: IP:56000
  Хешей: 2
```

Режим **teams** не требует хешей — тогда часть `:HASH1,HASH2` в ссылке можно опустить:

```bash
qwdtt add myserver 'wdtt://IP:56000:0:0:PASS#myserver'
# или получить такую ссылку из существующего профиля:
qwdtt share myserver --no-hash
```

Ссылку всегда берите в кавычки: `>`, `&` и `#` интерпретирует shell (подробно — в разделе [«Форматы ссылок»](#форматы-ссылок)).

### 2. Профиль по ссылке `qwdtt://config`

Тот же профиль, но ссылка — с query-параметрами; имя берётся из параметра `name`. Кавычки обязательны: `&` shell трактует как оператор фона, `>` — как перенаправление вывода, `#` может начать комментарий.

```bash
qwdtt add 'qwdtt://config?name=office&peer=IP:56000&pass=PASS&hashes=HASH1,HASH2'
```

Ожидаемый вывод:

```text
[OK] Профиль 'office' добавлен
  Название: office
  Peer: IP:56000
  Хешей: 2
```

### 3. Подписка (несколько профилей по HTTPS)

```bash
qwdtt sub add https://example.com/sub.json
qwdtt sub show
```

Имя подписки берётся из поля `subscriptionName` в JSON; в выводе `sub show` будут URL подписки и список её профилей. Своё имя можно задать явно: `qwdtt sub add "My VPN" https://example.com/sub.json`.

> **Важно:** `qwdtt sub update <имя>` заменяет все профили подписки — подробности в разделе [«Подписки»](#подписки-subscriptions).

### 4. Все профили в одном списке

```bash
qwdtt list
```

Ожидаемо: в списке будут `myserver`, `office` и профили из подписки — дальше все они используются одинаково, независимо от источника.

### 5. Device ID

```bash
qwdtt device-id
```

Ожидаемый вывод:

```text
Текущий Device ID: 0123456789abcdef
```

Device ID — идентификатор устройства при подключении к TURN-серверу. Он хранится в `~/.config/qwdtt/device_id` (права 0600); если файла нет, при первом подключении ID создаётся автоматически. Если `device_id` задан в самом профиле (например, NixOS-модулем), используется он, иначе — глобальный.

> Чтобы сохранить слот подписки и не занять новый лимит устройств на сервере, Device ID можно найти в подробных (verbose) логах Android-приложения и задать здесь тот же:
>
> ```bash
> qwdtt device-id 0123456789abcdef
> # [OK] Новый Device ID: 0123456789abcdef
> ```
>
> Сменить на случайный новый: `qwdtt regenerate-id`.

### 6. Подключиться (SOCKS5, без root) и проверить

```bash
qwdtt connect myserver -mode socks -socks-port 9050
```

Ожидаемый вывод (демон запускается в фоне):

```text
[*] Подключение к профилю 'myserver' запущено в фоновом режиме (PID file: ...)
```

Проверяем, что туннель работает, — запрос через локальный SOCKS5:

```bash
curl --socks5-hostname 127.0.0.1:9050 ipinfo.io
```

Первая строка ответа — `HTTP/2 200`. Состояние соединения видно командами:

```bash
qwdtt ls -A    # активные демоны: myserver в режиме socks
qwdtt debug    # сводка: демоны, autoswitch, bypass-списки, интерфейсы
```

### 7. Обход через файл: `--bl-file` и `qwdtt bl ls`

Домены из файла обхода ходят напрямую, минуя туннель. Создадим файл, добавим домен и переподключимся с ним:

```bash
qwdtt bl init ./qwdtt_bl.json
# [OK] Создан bl-file: ./qwdtt_bl.json (0 доменов)

qwdtt bl add example.com -f ./qwdtt_bl.json
# [+] добавлен: example.com
# [OK] Файл обновлён: "./qwdtt_bl.json" (всего 1 доменов)

qwdtt disconnect myserver
qwdtt connect myserver -mode socks -socks-port 9050 -bl-file ./qwdtt_bl.json

qwdtt bl ls -f ./qwdtt_bl.json
```

Ожидаемый вывод `bl ls` (`ls` — алиас `list`):

```text
Всего: 1 доменов в "./qwdtt_bl.json"

example.com
```

`-bl-file` можно комбинировать с inline `-bl domain1 domain2` — списки объединяются. Подробно про обход, `bl ls` и горячее обновление — в разделе [«Редактор bypass-списка»](#редактор-bypass-списка-qwdtt-bl) ниже.

### 8. Отключиться

```bash
qwdtt disconnect myserver
# [OK] Отключено

qwdtt ls -A    # пусто: активных демонов нет
```

> **Системный туннель вместо SOCKS:** `qwdtt connect myserver` (режим `tun` по умолчанию) требует `cap_net_admin`, зато весь трафик системы идёт через VPN. Автоматическое переключение между включёнными профилями: `qwdtt connect -auto-switch`.
>
> **Не подключается?** Смотрите лог демона (`qwdtt log -f myserver` или для текущего `qwdtt log -f`).

Подробные варианты команд и параметры приведены ниже.

## Важные замечания по безопасности

- Для режимов TUN/Raw требуется `cap_net_admin`; устанавливайте capability только для доверенного бинарника.
- Если SOCKS5 публикуется на внешнем интерфейсе через `--pub`/`--public` или `-listen 0.0.0.0`, задайте `--socks-user` и `--socks-password`. Без аутентификации прокси может быть доступен другим устройствам в сети.
- Профили, ссылки, пароли, Device ID и файлы подписок могут содержать чувствительные данные. Не добавляйте их в публичные issue, логи или репозиторий.
- `qwdtt sub update` заменяет набор профилей подписки — доверяйте только проверенным источникам (подробно — в разделе «Подписки»).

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
curl -L https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.2/qwdtt-linux-amd64.tar.gz | tar xz
# arm64:
# curl -L https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.2/qwdtt-linux-arm64.tar.gz | tar xz

# Перейти в каталог
cd qwdtt-linux-amd64

# Сделать исполняемым
chmod +x qwdtt
# Completions уже внутри tarball — установка отдельно ниже («Установка автодополнения»).
# Перемещение в /usr/local/bin и capabilities — общий финальный шаг после варианта 2.
```

**Вариант 2: Сырой бинарник**

```bash
# x86_64:
curl -L -o qwdtt https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.2/qwdtt-linux-amd64
# arm64:
# curl -L -o qwdtt https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.2/qwdtt-linux-arm64

chmod +x qwdtt
```

**Общий финальный шаг** (для обоих вариантов выше):

```bash
# Опционально: переместить в /usr/local/bin для доступа без полного пути
sudo mv qwdtt /usr/local/bin/
# Установить capabilities (иначе будет доступен только режим socks)
sudo setcap cap_net_admin+eip /usr/local/bin/qwdtt
```

<details>
<summary> show </summary>

#### Проверка контрольной суммы

У каждого файла релиза в секции **Assets** страницы релиза рядом с именем показана его SHA-256 подпись (digest) — её можно сверить визуально. Для проверки всех файлов одной командой скачайте `SHA256SUMS.txt` и файлы релиза в один каталог:

```bash
curl -L -O https://github.com/segmenko/qWDTT-linux/releases/download/v1.5.2/SHA256SUMS.txt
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
# wget https://go.dev/dl/go1.26.0.linux-arm64.tar.gz

sudo tar -C /usr/local -xzf go1.26.0.linux-*.tar.gz
export PATH=$PATH:/usr/local/go/bin

### Собрать из исходников (одна команда)
git clone https://github.com/segmenko/qWDTT-linux
cd qWDTT-linux

# Для x86_64:
go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt

# Для arm64 (ARM64):
# GOARCH=arm64 go build -mod=vendor -trimpath -ldflags="-s -w" -o qwdtt ./cmd/qwdtt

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

### Профили: добавление и импорт

```bash
# Добавление профиля по ссылкам wdtt:// и qwdtt://config — см. шаги 1–2
# Быстрого старта выше и раздел «Форматы ссылок» ниже.

# Импорт профилей из JSON или ZIP (например, экспорт из мобильного клиента)
qwdtt import /path/to/profiles.json
qwdtt import /path/to/profiles.zip
qwdtt import profiles.json --dry-run      # только просмотр, без сохранения
```

### Подключение: режимы, DNS, автосвитч

```bash
# Системный туннель (tun по умолчанию; нужен cap_net_admin)
qwdtt con myserver

# Локальный SOCKS5 без root (порт можно задать явно)
qwdtt con myserver --mode socks --socks-port 9051

# Публичный SOCKS5 (0.0.0.0 вместо 127.0.0.1) — обязательно с авторизацией
qwdtt con myserver --mode socks --pub --socks-user user --socks-password changeme

# Автопереключение между включёнными профилями (в т.ч. в raw-режиме)
qwdtt con -auto-switch
qwdtt con -auto-switch --mode raw
qwdtt con -auto-switch -log               # с живым логом демона в терминале

# Кастомный DNS resolver (все варианты — в разделе «DNS Resolvers» ниже)
qwdtt con myserver -dns doh-cloudflare
```

### Состояние и диагностика

```bash
qwdtt debug                                # сводка состояния подключения
watch -n 1 qwdtt debug                     # то же — мониторинг раз в секунду

qwdtt log myserver                         # последние 40 строк лога
qwdtt log myserver -n 20                   # последние 20 строк
qwdtt log autoswitch -f                    # лог autoswitch в реальном времени
```

### Отключение и переключение

```bash
qwdtt disconnect myserver                  # отключить конкретный профиль
qwdtt disconnect                           # единственный запущенный демон

qwdtt switch                               # следующий профиль в автосвитче
# autoswitch целиком отключается по имени его текущего подпрофиля:
# qwdtt discon <имя-текущего-подпрофиля>
```

### Управление профилями

```bash
qwdtt ls                                   # список профилей
qwdtt ls work                              # только группа work
qwdtt ls work personal                     # группы work или personal

qwdtt edit myserver -priority 100
qwdtt edit srv1 srv2 -priority 100         # то же — нескольким профилям
qwdtt edit myserver -groups work,personal
qwdtt edit myserver -groups none           # очистить группы
qwdtt enable myserver mysrv2               # включить несколько профилей
qwdtt disable myserver mysrv2              # отключить несколько профилей
qwdtt show myserver mysrv2                 # подробности по нескольким профилям
qwdtt move myserver myserver-new           # переименовать профиль
qwdtt rm myserver mysrv2                   # удалить несколько профилей

qwdtt share myserver                       # share-ссылка wdtt:// (+ QR-код в терминале)
qwdtt share myserver -qwdtt                # то же в формате qwdtt://config (alias -q)
qwdtt share myserver --no-hash             # wdtt:// без VK-хешей (в teams не нужны)
qwdtt share myserver -q --no-hash          # qwdtt://config без параметра hashes
qwdtt share --sub                          # ссылки (URL) всех подписок — для `sub add`
qwdtt share --sub <подписка>               # только ссылка указанной подписки
qwdtt share myserver | wl-copy             # скопировать ссылку в буфер (Wayland)
```
</details>

## Команды

| Команда | Что делает |
|---|---|
| `connect <profile> [флаги]` (`con`) | Подключиться; без профиля — только с `-auto-switch` |
| `disconnect [profile]` (`discon`) | Отключиться; имя текущего подпрофиля отключает autoswitch целиком |
| `switch` (`sw`) | Следующий профиль в автосвитче |
| `log [profile] [-n N] [-f]` (`lg`) | Лог демона; без профиля — autoswitch или первый запущенный |
| `debug` (`deb`) | Read-only сводка: autoswitch, демоны с bypass-списками, интерфейсы (без флагов) |
| `add <name> <ссылка>` | Добавить профиль из `wdtt://` или `qwdtt://` |
| `edit <name…> [флаги]` | Изменить профили (флаги применяются ко всем) |
| `move <old> <new>` (`mv`) | Переименовать профиль |
| `remove <name…>` (`rm`) | Удалить профили (с подтверждением; `-y` — без него) |
| `list [группы…] [флаги]` (`ls`) | Список профилей, в т.ч. по группам |
| `show <name…>` (`sh`) | Подробности профилей |
| `enable <name…>` (`en`) / `disable <name…>` (`dis`) | Включить / выключить профили |
| `share <name> [-q] [--no-hash]` \| `share --sub [подписка]` | Ссылка на профиль (+ QR-код в терминале); `--no-hash` вырезает VK-хеши из ссылки профиля; `--sub` — ссылки (URL) подписок |
| `import <file.json\|file.zip> [--dry-run]` | Импорт профилей (`--dry-run` — только просмотр) |
| `bl <подкоманда>` | Файл обхода: `add/list/remove/find/init/load/unload` (подробно ниже) |
| `subscription <подкоманда>` (`sub`) | Подписки: `add/remove/show/move/update` (подробно ниже) |
| `device-id [id]` (`id`) | Показать или задать Device ID |
| `regenerate-id` | Новый случайный Device ID |
| `version` (`--version`) | Версия программы |
| `help [команда]` | Справка (также `<команда> help` и `<команда> --help`) |

- Для `qwdtt://config` имя в `add` можно опустить — оно берётся из параметра `name`.
- `edit`, `remove`, `show`, `enable`, `disable` принимают `-group <имя>` и glob-маски `* ? [abc]` (маску берите в кавычки, иначе её раскроет shell).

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

<details>
<summary> show </summary>

- `-auto-switch` - переключение между профилями при сбоях
- `-toggle` - остановить запущенный профиль (или autoswitch), либо запустить если не запущен
- `-workers N` - количество воркеров (кратно 9; без флага — из профиля, иначе 9)
- `-mtu N` - override MTU туннеля, только `tun`/`raw` (default: 0 = MTU сервера, fallback 1280; явно: 576..1500). В режиме `socks` игнорируется — там используется MTU сервера
- `-timeout N` - таймаут для auto-switch (default: 120)
- `-hashes H1,H2` - переопределить хеши профиля
- `-dns RESOLVER` - DNS resolver (default: yandex; все значения и примеры — см. [DNS Resolvers](#dns-resolvers))
- `-captcha MODE` - режим обхода captcha (default: auto)
  - Опции: `auto`, `rjs`, `wv`
- `-mode MODE` - режим подключения (default: tun)
  - Опции: `tun` — прямой WireGuard через kernel; `socks` — локальный SOCKS5 прокси
  - `raw` — сырой IP-режим через TUN/TAP интерфейс, лучшая оптимизация на сервере
  - Алиасы режимов (`wg`/`wgtun`, `rawtun`, `wgsocks`) — см. [Auto-switch и режимы подключения](#auto-switch-и-режимы-подключения)
- `-socks-port PORT` - порт SOCKS5 (default: 9050, требуется с `-mode socks`)
- `-socks-user USER` - логин SOCKS5 (только с `-mode socks`)
- `-socks-password PASS` - пароль SOCKS5 (только с `-mode socks`)
- `-pub` / `--public` - слушать на 0.0.0.0 вместо 127.0.0.1 (только с `-mode socks`)
  - При публичном доступе (0.0.0.0: `--pub`/`--public` или `-listen 0.0.0.0`) обязательно укажите `-socks-user` и `-socks-password` для аутентификации; иначе SOCKS5 доступен без пароля извне
- `-listen ADDR` - привязать SOCKS5 к конкретному адресу вместо 127.0.0.1 (только с `-mode socks`)
  - Пример: `0.0.0.0`, `192.168.1.5` (при `-pub`/`--public` адрес задаёт он, `-listen` игнорируется)
- `-raw-port PORT` - порт для raw TUN режима (default: 56003, требуется с `-mode raw`)
- `-transport TRANSPORT` - транспорт до TURN-relay: `udp` или `tcp` (default: udp). Использовать `tcp`, если UDP до TURN-relay блокируется
- `-log` - выводить лог демона в терминал в реальном времени
- `-bl` / `--black-list` - обход туннеля для указанных доменов/IP/CIDR: они идут напрямую, остальное — через туннель (режимы `tun`, `raw` и `socks`)
  - Домены передаются через пробел после флага, например: `-bl example.com yandex.ru`; их также можно передать позиционными аргументами после `-bl`.
  - В режиме `socks` bypass работает на уровне SOCKS5-прокси: запросы к этим доменам/IP идут напрямую, не через туннель
- `-bl-file PATH` / `--black-list-file` - прочитать домены из JSON-файла (поле `bypassRoutes`), можно комбинировать с `-bl`
  - Пример: `-bl-file ./qwdtt_bypass_sites.json`
  - Cross-mode синхронизация с уже запущенными socks-профилями и hot-reload — см. [Редактор bypass-списка](#редактор-bypass-списка-qwdtt-bl)

- `-notls` - пропустить DTLS (RTP-obfs AEAD напрямую поверх TURN). Осмыслен только для `-mode raw`; в tun/socks режиме игнорируется (WireGuard-конфиг выдаётся сервером по DTLS).
- `-obfs MODE` - режим обфускации (default: audio). Опции: `audio`, `video`, `unified`.
- `-go-client-binary PATH` - путь к внешнему бинарнику go_client. Если не указан, бинарник перезапускает самого себя в режиме go_child (self-reexec, встроенный go_client).
- `-vk-auth MODE` - режим VK авторизации (default: teams). Опции: `anonymous`, `account`, `teams`.
- `-vk-anon-path MODE` - анонимный путь VK TURN. Опции: `vkcalls`, `legacy`.
- `-vk-creds-file PATH` - файл с TURN кредами от аккаунта VK (для `-vk-auth account`).
- `-teams-cache PATH` - файл кэша кредов VK Teams (для `-vk-auth teams`).

</details>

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
qwdtt debug                                           # проверить обновлённый bypass-список запущенного профиля

# Отключить bl-file для запущенного соединения: использовать только inline -bl домены
qwdtt bl unload                                       # автоопределение TUN/RAW
qwdtt bl unload -p socks-profile                      # для socks профиля
```

- Для всех подкоманд, кроме `init`, можно указать `-file PATH` или `-p/--profile PROFILE`; если флаги не заданы, программа пытается автоматически определить bl-file текущего запущенного профиля.
- `-p` / `--profile PROFILE` задаёт целевой профиль; используйте его, в частности, для SOCKS-профилей.
- `-r` / `--reload` — применить изменения на лету (hot-reload) без переподключения. Флаг доступен для `add` и `remove`.
  - **Cross-mode синхронизация:** если `tun`/`raw`-профиль подключается после уже запущенного `socks` с bypass-списком, домены socks подмешиваются в его kernel host-маршруты (через read-only команду `GET_BL` по unix-сокету демона; запрос инициирует kernel-профиль, у которого есть `cap_net_admin`), чтобы прямой трафик socks не «протекал» в туннель.
  - **Важно:** при hot-reload socks-профиля его обработчик пересинхронизирует kernel-маршруты, если kernel-интерфейс уже поднят (очищает и добавляет заново), но трекаемый список самого kernel-демона при этом не обновляется, а сам socks-процесс может не иметь `cap_net_admin` — в ряде случаев изменения вступят в силу только после переподключения kernel-профиля.
- В режимах `tun`/`raw` поддомены доменов из bypass-списка также идут напрямую: демон перехватывает DNS (порт 53) и по ответам ставит динамические host-маршруты на IP любого поддомена из списка (с TTL из ответа). DNS-over-HTTPS (порт 443) перехват не видит — для таких клиентов поддомен нужно указать явно. В `socks` поддомены покрываются суффиксным матчингом роутера.
- Формат поля `bypassRoutes` (массив или строка с переносами) сохраняется при редактировании; для нового файла создаётся заголовок `qwdtt-bypass`.
- IDN-домены (втб.рф) хранятся в punycode (xn--), а при выводе (`list`) показываются в Unicode.
- `list` помечает неприменённые домены `[!]` и удалённые без `-r` — `[-]`.
</details>

## Флаги list

<details>
<summary> show </summary>

- `-en` / `-enabled` - показать только включённые профили
- `-dis` / `-disabled` - показать только отключённые профили
- `-ro` - показать только read-only профили
- `-sub` - показать только профили, управляемые подписками
- `-active` / `-A` - показать только запущенные (активные) профили
- `-no-ip` - не показывать IP (адрес сервера) профилей
- `<group1> [group2] ...` - позиционный аргумент: показать только профили из указанных групп (поддерживается несколько)

  Примеры: `qwdtt ls work`, `qwdtt ls work personal`, `qwdtt ls -ro`, `qwdtt ls -en work`, `qwdtt ls -A`, `qwdtt ls -no-ip`

</details>

## Флаги edit

<details>
<summary> show </summary>

- `-peer ADDR` - изменить адрес сервера (IP:PORT)
- `-password PASS` - изменить пароль
- `-hashes H1,H2` - изменить хеши
- `-device-id ID` - изменить Device ID
- `-group GROUP` - применить к профилям группы
- `-listen ADDR` - изменить локальный UDP адрес (default: 127.0.0.1:9000)
 - `-priority N` - установить приоритет профиля
 - `-workers N` - установить количество воркеров (должно быть кратно 9: 9, 18, 27, ...)
 - `-groups G1,G2` - установить группы профиля (через запятую, "" или "none" для очистки)

</details>

## Флаги enable/disable

<details>
<summary> show </summary>

- `-group GROUP` - включить/отключить все профили в группе
- `-ro` - только read-only профили (имена с префиксом `ro-`)
- `-sub` - только профили, управляемые подписками

</details>

## Auto-switch и режимы подключения

<details>
<summary> show </summary>

- Это режим, когда программа сама по очереди пробует ваши профили: если один сервер не отвечает или соединение оборвалось, она автоматически переходит к следующему и так по кругу, пока вы не отключитесь.
- Запуск: `qwdtt connect -auto-switch`. Можно указать первый профиль (`qwdtt con myserver -auto-switch`) — перебор начнётся с него.
- Переключаются только включённые профили: сначала с более высоким приоритетом (`qwdtt edit <имя> -priority 100`), при равном приоритете — по имени. Все попытки идут в одном режиме: `tun` (по умолчанию), `raw` или `socks` (`--mode`).
- Вручную переключиться на следующий: `qwdtt switch`. Остановить всё: `qwdtt disconnect`.
- Если сервер не отвечает 120 секунд, программа пробует следующий (это время меняется флагом `-timeout`).

</details>

**Режим tun:**
- Алиасы для `-mode` (в `connect`): `wg`/`wgtun` = `tun`, `rawtun` = `raw`, `wgsocks` = `socks`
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

Поддерживаются два формата ссылок для добавления профилей:

**1. wdtt:// (позиционный формат):**
```
wdtt://IP:DTLSPort:PORT2:PORT3:password:hash1,hash2#Name
```
Пример: `wdtt://1.2.3.4:56000:56001:0:pass:hash1,hash2#MyServer`

В режиме `teams` хеши не нужны — часть `:hash1,hash2` можно опустить:
```
wdtt://IP:DTLSPort:0:0:password#Name
```
Пример: `wdtt://1.2.3.4:56000:0:0:pass#MyServer`. Такую ссылку без хешей собирает `qwdtt share <имя> --no-hash` (для `qwdtt://config` флаг убирает параметр `hashes`; с `-q` — `qwdtt share <имя> -q --no-hash`). На профиль флаг не влияет: хеши остаются в профиле и только не попадают в ссылку.

**2. qwdtt://config (query-параметры, более гибкий):**
```
qwdtt://config?name=Имя&peer=IP:DTLSPort&hashes=hash1,hash2&workers=18&port=9000&pass=пароль
```
Параметры:
- `name` — имя профиля (обязательно для `qwdtt add <URL>`)
- `peer` — адрес сервера в формате `IP:PORT` (обязательно)
- `hashes` — хеши через запятую (в режиме `teams` не нужны; `share --no-hash` опускает их в обоих форматах ссылок)
- `workers` — количество воркеров (по умолчанию 9)
- `port` — локальный порт прослушивания (по умолчанию 9000)
- `pass` — пароль (обязательно)

Оба формата поддерживаются в команде `add` и для `share -qwdtt` (alias `-q`).

> **Важно: кавычки обязательны в любом shell** (bash, zsh, fish). Символы `>`, `&` и `#` в ссылках интерпретирует shell, а не `qwdtt`:
> - `>` — перенаправление вывода: всё после него уйдёт в файл, а до `qwdtt` дойдёт обрезанная ссылка (обычно с ошибкой «не указаны обязательные поля»);
> - `&` — оператор фона (в `qwdtt://config?…`);
> - `#` — может начать комментарий и отрезать имя/остаток ссылки.
>
> **Всегда берите ссылку в одинарные кавычки:**
>
> ```bash
> qwdtt add myserver 'wdtt://1.2.3.4:56000:0:0:pass#MyServer'
> qwdtt add 'qwdtt://config?name=WLRUS&peer=1.2.3.4:56000&pass=secret'
> qwdtt share myserver --no-hash | wl-copy
> ```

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
  "subscriptionName": "TURNPLUS",
  "description": "Подписка · до 24.02.2027",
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
