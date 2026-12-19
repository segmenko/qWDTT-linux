package config

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/qwdtt/qwdtt/internal/adapter/goclient"
	"github.com/qwdtt/qwdtt/internal/core/raw"
)

type EventType string

const (
	EventState EventType = "state"
	EventLog   EventType = "log"
	EventEvent EventType = "event"
	EventError EventType = "error"
	EventStats EventType = "stats"
)

// DefaultSocksPort is the default SOCKS5 port.
const DefaultSocksPort = 9050

type Event struct {
	Type EventType

	Status string

	Level   string
	Message string

	Name string
	Data string

	RxBytes int64
	TxBytes int64
	Workers int32
}

// Config contains connection parameters.
type Config struct {
	PeerAddr      string
	Password      string
	Hashes        []string
	Listen        string
	TurnHosts     []string
	TurnPort      string
	DeviceID      string
	Workers       int
	CaptchaMode   string
	MTU           int
	DNS           string
	Mode          string
	SocksPort     int
	SocksUser     string
	SocksPass     string
	SocksBindAddr string
	WGRawConfig   string
	RawMode       bool
	NoDTLS        bool
	Transport     string
	VkAuthMode    string
	ObfsMode      string
	RawPort       string
	TunFdSockPath string
	// GoClientBinaryPath — path to the go_client binary.
	GoClientBinaryPath string
	VkAnonPath   string
	VkCredsFile  string
	TeamsCacheFile string
}

// Core — runtime controller ядра, обёртка над go_client подпроцессом.
type Core struct {
	cfg      Config
	adapter  *goclient.Adapter
	events   chan Event
	once     sync.Once
	ctx      context.Context
	cancel   context.CancelFunc
	pauseFlag int32
	wrapKey   []byte
	localPort string
	rawTunFD  *os.File
	vkAuthPassed int32
	turnIPsMu sync.Mutex
	turnIPs   []string
	// Путь к unix сокету go_client для передачи TUN fd (raw-режим)
	tunFdSockPath string
}

// NormalizeMode приводит пользовательское имя режима к каноническому
// tun|raw|socks. Алиасы: wg/wgtun → tun, rawtun → raw, wgsocks → socks
// (регистр и пробелы по краям игнорируются). Неизвестное значение
// возвращается как есть с ok=false — валидация ниже даст прежнюю ошибку.
func NormalizeMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tun", "wg", "wgtun":
		return "tun", true
	case "raw", "rawtun":
		return "raw", true
	case "socks", "wgsocks":
		return "socks", true
	}
	return mode, false
}

// New создаёт Core с go_client адаптером.
func New(cfg Config) (*Core, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:9000"
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID = "unknown"
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 9
	}
	if cfg.VkAuthMode == "" {
		cfg.VkAuthMode = "teams"
	}
	if cfg.Mode == "" {
		cfg.Mode = "tun"
	}
	if normalized, ok := NormalizeMode(cfg.Mode); ok {
		cfg.Mode = normalized
	}
	if cfg.SocksPort <= 0 {
		cfg.SocksPort = DefaultSocksPort
	}
	if cfg.Mode != "tun" && cfg.Mode != "socks" && cfg.Mode != "raw" {
		return nil, fmt.Errorf("invalid mode %q: must be \"tun\", \"socks\" or \"raw\"", cfg.Mode)
	}

	t := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if t != "" && t != "udp" && t != "tcp" {
		return nil, fmt.Errorf("invalid transport %q: must be \"udp\" or \"tcp\"", cfg.Transport)
	}
	if t != "tcp" {
		cfg.Transport = "udp"
	}

	// -notls (NoDTLS) осмыслен только для raw-режима: WireGuard-конфиг
	// (GETCONF) сервер выдаёт по DTLS на порту профиля (56000), а raw-порт
	// (56003) отвечает только на GETCONF_RAW. При NoDTLS в tun/socks порт
	// переписывается на raw → воркер-конфигуратор молчит и туннель не
	// поднимается. Поэтому в tun/socks принудительно используем DTLS.
	if cfg.NoDTLS && !cfg.RawMode {
		log.Printf("[CORE] -notls игнорируется в режиме %q: WireGuard-конфиг выдаётся сервером по DTLS (порт профиля); -notls предназначен только для -mode raw", cfg.Mode)
		cfg.NoDTLS = false
	}

	// Для raw/no-DTLS режима go_client должен подключаться к raw-порту сервера
	// (56003 по умолчанию), а не к DTLS-порту (56000). Иначе сервер маршрутизирует
	// соединение в handleConn (DTLS), который не понимает GETCONF_RAW:, и клиент
	// получает i/o timeout на чтении ответа RAWCONF.
	if cfg.RawMode {
		rawPort := cfg.RawPort
		if rawPort == "" {
			rawPort = "56003"
		}
		if peerAddr, err := net.ResolveUDPAddr("udp", cfg.PeerAddr); err == nil {
			host := peerAddr.IP.String()
			if peerAddr.IP.To4() == nil {
				host = "[" + peerAddr.IP.String() + "]"
			}
			cfg.PeerAddr = net.JoinHostPort(host, rawPort)
		}
	}

	// Build go_client arguments
	args := buildGoClientArgs(cfg)

	// Для raw-режима создаём abstract namespace unix-сокет для передачи TUN fd в go_client.
	// go_client слушает на этом сокете через recvTunFD (tun_fd.go), qWDTT-linux подключается
	// и отправляет fd через SCM_RIGHTS (как TunFdBridge в Android приложении).
	if cfg.RawMode {
		cfg.TunFdSockPath = "@qwdtt-tun-" + strconv.Itoa(os.Getpid())
		args = append(args, "-tun-fd-sock", cfg.TunFdSockPath)
	}

	var env []string

	// GoClientBinaryPath is optional: when empty, the adapter reexecs the
	// qwdtt binary itself in go_client child mode (single-binary build).
	if cfg.GoClientBinaryPath != "" {
		if _, err := os.Stat(cfg.GoClientBinaryPath); err != nil {
			return nil, fmt.Errorf("go_client binary not found at %q: %w", cfg.GoClientBinaryPath, err)
		}
	}

	adapter := goclient.NewAdapter(cfg.GoClientBinaryPath, args, env)

	c := &Core{
		cfg:         cfg,
		adapter:     adapter,
		events:      make(chan Event, 256),
		pauseFlag:   0,
	}
	if cfg.RawMode {
		c.tunFdSockPath = cfg.TunFdSockPath
		// Создаём TUN fd ПЕРЕД запуском go_client (как в Android TunFdBridge и старой версии qWDTT)
		tunFd, err := raw.CreateRawTUN(raw.RawIfaceName)
		if err != nil {
			return nil, fmt.Errorf("create raw tun: %w", err)
		}
		c.rawTunFD = tunFd
		// Интерфейс только создан: поднимать его нельзя до полного конфига
		// (SetupRawTUN в конце применения RAWCONF), гарантируем down.
		if err := raw.SetRawTUNDown(raw.RawIfaceName); err != nil {
			tunFd.Close()
			return nil, fmt.Errorf("set raw down: %w", err)
		}
		// MTU флага применяем сразу при создании интерфейса (до RAWCONF):
		// SetupRawTUN позже выставит тот же effective MTU повторно перед up.
		if cfg.MTU > 0 {
			if err := raw.SetRawTUNMTU(raw.RawIfaceName, cfg.MTU); err != nil {
				tunFd.Close()
				return nil, fmt.Errorf("set raw MTU %d: %w", cfg.MTU, err)
			}
		}
		log.Printf("[CORE] Raw-режим: TUN %s создан, ждём go_client", raw.RawIfaceName)
	}
	return c, nil
}

// buildGoClientArgs converts qWDTT Config to go_client CLI flags.
func buildGoClientArgs(cfg Config) []string {
	var args []string

	mode := cfg.Mode
	if mode == "tun" {
		mode = "vpn"
	} else if mode == "raw" {
		mode = "rawtun"
	}

	args = append(args, "-mode", mode)
	args = append(args, "-peer", cfg.PeerAddr)
	args = append(args, "-password", cfg.Password)
	args = append(args, "-device-id", cfg.DeviceID)

	// Listen address: для socks-режима go_client слушает SOCKS5 на флаге -socks,
	// а -listen задаёт UDP-loopback WireGuard (не используется в socks, но go_client
	// его принимает). В tun/raw -listen — это реальный UDP-слушатель WireGuard.
	listenAddr := cfg.Listen
	args = append(args, "-listen", listenAddr)

	// SOCKS5 адрес для go_client (флаг -socks, дефолт 127.0.0.1:1080).
	// Передаём всегда в socks-режиме, чтобы порт совпадал с ожидаемым клиентом.
	if cfg.Mode == "socks" {
		socksBindAddr := "127.0.0.1"
		if cfg.SocksBindAddr != "" {
			socksBindAddr = cfg.SocksBindAddr
		}
		args = append(args, "-socks", fmt.Sprintf("%s:%d", socksBindAddr, cfg.SocksPort))
		if cfg.SocksUser != "" || cfg.SocksPass != "" {
			args = append(args, "-socks-auth")
		}
	}
	args = append(args, "-n", strconv.Itoa(cfg.Workers))
	args = append(args, "-captcha-mode", cfg.CaptchaMode)
	args = append(args, "-go-dns", cfg.DNS)
	args = append(args, "-turn-transport", cfg.Transport)
	args = append(args, "-vk-auth", cfg.VkAuthMode)
	if cfg.VkAnonPath != "" {
		args = append(args, "-vk-anon-path", cfg.VkAnonPath)
	}
	if cfg.VkCredsFile != "" {
		args = append(args, "-vk-creds-file", cfg.VkCredsFile)
	}
	if cfg.TeamsCacheFile != "" {
		args = append(args, "-teams-cache", cfg.TeamsCacheFile)
	}
	args = append(args, "-obfs", cfg.ObfsMode)

	if len(cfg.Hashes) > 0 {
		args = append(args, "-vk", strings.Join(cfg.Hashes, ","))
	}
	if len(cfg.TurnHosts) > 0 {
		args = append(args, "-turn", strings.Join(cfg.TurnHosts, ","))
	}
	if cfg.TurnPort != "" {
		args = append(args, "-port", cfg.TurnPort)
	}
	if cfg.NoDTLS {
		args = append(args, "-notls")
	}
	if cfg.RawMode {
		args = append(args, "-notls")
	}
	if cfg.SocksUser != "" {
		args = append(args, "-socks-user", cfg.SocksUser)
	}
	if cfg.SocksPass != "" {
		args = append(args, "-socks-pass", cfg.SocksPass)
	}

	log.Printf("[CORE] go_client args: %s", strings.Join(args, " "))
	return args
}

// SendTunFD отправляет TUN fd в go_client через unix сокет. Вызывается из
// New() сразу после запуска go_client, чтобы go_client мог получить fd через
// recvTunFD (аналог TunFdBridge в Android приложении).
func (c *Core) SendTunFD(f *os.File) error {
	log.Printf("[CORE] SendTunFD: sockPath=%s", c.tunFdSockPath)
	if c.tunFdSockPath == "" {
		return fmt.Errorf("tunFdSockPath не задан")
	}
	// tunFdSockPath имеет формат "@qwdtt-tun-<pid>" (абстрактный сокет),
	// не нужно убирать "@" - для abstract namespace и Listen, и Dial
	// используют одинаковый адрес с префиксом @.
	addr, err := net.ResolveUnixAddr("unix", c.tunFdSockPath)
	if err != nil {
		return fmt.Errorf("резолв unix сокета: %w", err)
	}

	// go_client может ещё не успеть вызвать ListenUnix — ретраим подключение
	var uc *net.UnixConn
	for attempt := 0; attempt < 25; attempt++ {
		uc, err = net.DialUnix("unix", nil, addr)
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("подключение к unix сокету go_client: %w", err)
	}
	defer uc.Close()

	buf := []byte{0}
	oob := unix.UnixRights(int(f.Fd()))
	_, _, err = uc.WriteMsgUnix(buf, oob, nil)
	if err != nil {
		return fmt.Errorf("отправка TUN fd: %w", err)
	}
	log.Printf("[CORE] TUN fd отправлен в go_client через unix сокет")
	return nil
}

// isTeamsVkAuthMode reports whether mode selects VK Teams auth, which
// mints its own call and needs no VK link hashes. An empty mode follows
// the New() default ("teams"); matching is case-insensitive, mirroring
// the child (setVkAuthMode in internal/goclient).
func isTeamsVkAuthMode(mode string) bool {
	trimmed := strings.TrimSpace(mode)
	return trimmed == "" || strings.EqualFold(trimmed, "teams")
}

func (c *Core) validateForStart() error {
	if c.cfg.PeerAddr == "" {
		return fmt.Errorf("PeerAddr is required")
	}
	if len(c.cfg.Hashes) == 0 && !isTeamsVkAuthMode(c.cfg.VkAuthMode) {
		return fmt.Errorf("Hashes are required")
	}
	if c.cfg.Password == "" {
		return fmt.Errorf("Password is required")
	}
	return nil
}

// Start запускает go_client подпроцесс и возвращает канал событий.
func (c *Core) Start() (<-chan Event, error) {
	if err := c.validateForStart(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	c.ctx = ctx
	c.cancel = cancel

	if err := c.adapter.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start go_client adapter: %w", err)
	}

	// Forward events from adapter to our events channel
	go c.forwardEvents()

	// Handle captcha results from external UI
	go c.handleCaptchaResults()

	// Handle TURN cred requests from go_client (account auth mode)
	go c.handleTurnCreds()

	c.emit(Event{Type: EventState, Status: "connecting"})

	return c.events, nil
}

// forwardEvents translates goclient.Adapter events to qWDTT events.
func (c *Core) forwardEvents() {
	for ev := range c.adapter.Events() {
		if ev.Type == goclient.EventLog {
			if urls := parseTurnLogURLs(ev.Message); len(urls) > 0 {
				c.AddTurnIPs(urls)
				log.Printf("[CORE] TURN bypass: зарегистрированы адреса go_client: %v", urls)
			}
		}
		if ev.Type != goclient.EventLog {
			log.Printf("[CORE] forwardEvents: type=%s name=%s data=%q", ev.Type, ev.Name, ev.Data)
		}
		qEvent := adaptEvent(ev)
		c.dispatch(qEvent)
	}
	close(c.events)
}

// parseTurnLogURLs извлекает TURN-адреса (host:port) из лог-строк go_client:
//
//	[ГРУППА #1] Креды OK, TURN 5.61.0.1:3478, 5.61.0.2:3478, воркеров: 9
//	[TURN] Креды обновлены после quota, TURN 5.61.0.1:3478, 5.61.0.2:3478
//
// go_client печатает их сразу после получения кредов (до RAWCONF), поэтому к
// моменту ApplyRawTUNConfig / ApplyWireGuardConfig GetTurnIPs() уже не пуст —
// ApplyTurnIPsBypass ставит /32-обход через исходный шлюз, и UDP воркеров
// к TURN-релеям не заворачивается в туннель (иначе возникает цикл:
// пакеты воркеров читаются из TUN и отправляются снова).
func parseTurnLogURLs(msg string) []string {
	idx := -1
	if i := strings.Index(msg, "Креды OK, TURN "); i >= 0 {
		idx = i + len("Креды OK, TURN ")
	} else if i := strings.Index(msg, "Креды обновлены после "); i >= 0 {
		if j := strings.Index(msg[i:], " TURN "); j >= 0 {
			idx = i + j + len(" TURN ")
		}
	}
	if idx < 0 || idx >= len(msg) {
		return nil
	}
	rest := msg[idx:]
	if k := strings.Index(rest, ", воркеров"); k >= 0 {
		rest = rest[:k]
	}
	var urls []string
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsAny(part, " \t") {
			continue
		}
		urls = append(urls, part)
	}
	return urls
}

// handleCaptchaResults forwards captcha tokens from CaptchaResultChan to go_client.
func (c *Core) handleCaptchaResults() {
	for token := range c.adapter.CaptchaResult() {
		c.adapter.SolveCaptcha(token)
	}
}

// handleTurnCreds handles TURN cred requests from go_client (account auth mode).
func (c *Core) handleTurnCreds() {
	for payload := range c.adapter.TurnCreds() {
		log.Printf("[CORE] TURN creds requested for hash %s — waiting for external injection", payload.User[:8])
		// The external UI should inject creds via InjectTurnCreds
	}
}

// dispatch sends an event to the events channel.
func (c *Core) dispatch(ev Event) {
	select {
	case c.events <- ev:
	default:
		if ev.Type != EventLog {
			select {
			case <-c.events:
			default:
			}
			select {
			case c.events <- ev:
			default:
			}
		}
	}
}

// adaptEvent translates a goclient.Event to a qWDTT Event.
func adaptEvent(ev goclient.Event) Event {
	qEvent := Event{
		Type:    EventType(ev.Type),
		Status:  ev.Status,
		Level:   ev.Level,
		Message: ev.Message,
		Name:    ev.Name,
		Data:    ev.Data,
		RxBytes: ev.RxBytes,
		TxBytes: ev.TxBytes,
		Workers: ev.Workers,
	}

	// Map go_client event types to qWDTT event types
	switch ev.Type {
	case goclient.EventCaptcha:
		qEvent.Type = EventEvent
		qEvent.Name = "captcha_required"
		qEvent.Data = ev.Data // mode|redirect_uri|session_token
	case goclient.EventConfig:
		qEvent.Type = EventEvent
		qEvent.Name = "config_received"
		qEvent.Data = ev.Data
		log.Printf("[CORE] adaptEvent: EventConfig -> config_received data=%q", ev.Data)
	case goclient.EventVKAuth:
		qEvent.Type = EventEvent
		qEvent.Name = "vk_auth_required"
		qEvent.Data = ev.Name // hash
	case goclient.EventWorkersDone:
		qEvent.Type = EventEvent
		qEvent.Name = "workers_completed"
	case goclient.EventState:
		qEvent.Type = EventState
		qEvent.Status = ev.Status
	case goclient.EventStats:
		qEvent.Type = EventStats
		qEvent.RxBytes = ev.RxBytes
		qEvent.TxBytes = ev.TxBytes
		qEvent.Workers = ev.Workers
	case goclient.EventError:
		qEvent.Type = EventError
	case goclient.EventLog:
		qEvent.Type = EventLog
		qEvent.Message = ev.Message
		if strings.Contains(ev.Message, "[VK Auth] Success") {
			cSetVKAuthPassed(qEvent)
		}
	}

	return qEvent
}

var vkAuthPassedGlobal int32

func cSetVKAuthPassed(_ Event) {
	atomic.StoreInt32(&vkAuthPassedGlobal, 1)
}

// Stop останавливает go_client подпроцесс.
func (c *Core) Stop() {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		if c.adapter != nil {
			_ = c.adapter.Stop()
		}
	})
}

// Pause приостанавливает воркеры.
func (c *Core) Pause() {
	atomic.StoreInt32(&c.pauseFlag, 1)
	if c.adapter != nil {
		c.adapter.Pause()
	}
}

// Resume возобновляет воркеры.
func (c *Core) Resume() {
	atomic.StoreInt32(&c.pauseFlag, 0)
	if c.adapter != nil {
		c.adapter.Resume()
	}
}

// SolveCaptcha передаёт токен капчи в go_client.
func (c *Core) SolveCaptcha(token string) {
	select {
	case <-c.adapter.CaptchaResult():
	default:
	}
	c.adapter.CaptchaResult() <- token
}

// emit отправляет событие в канал событий.
func (c *Core) emit(ev Event) {
	c.dispatch(ev)
}

// SetVKAuthPassed marks that VKAuth has succeeded at least once.
func (c *Core) SetVKAuthPassed() {
	atomic.StoreInt32(&c.vkAuthPassed, 1)
}

// IsVKAuthPassed reports whether VKAuth has succeeded.
func (c *Core) IsVKAuthPassed() bool {
	return atomic.LoadInt32(&c.vkAuthPassed) == 1
}

// AddTurnIPs регистрирует TURN IP-адреса.
func (c *Core) AddTurnIPs(urls []string) {
	c.turnIPsMu.Lock()
	defer c.turnIPsMu.Unlock()
	seen := make(map[string]struct{}, len(c.turnIPs))
	for _, ip := range c.turnIPs {
		seen[ip] = struct{}{}
	}
	for _, u := range urls {
		host, _, _ := net.SplitHostPort(strings.TrimPrefix(u, "turn:"))
		if host == "" {
			host = u
		}
		if _, ok := seen[host]; !ok {
			seen[host] = struct{}{}
			c.turnIPs = append(c.turnIPs, host)
		}
	}
}

// GetTurnIPs возвращает все зарегистрированные TURN IP.
func (c *Core) GetTurnIPs() []string {
	c.turnIPsMu.Lock()
	defer c.turnIPsMu.Unlock()
	result := make([]string, len(c.turnIPs))
	copy(result, c.turnIPs)
	return result
}

// GetWrapKey возвращает выведенный WRAP-ключ.
func (c *Core) GetWrapKey() []byte {
	return c.wrapKey
}

// GetTurnParams возвращает параметры TURN (не используется с go_client — возвращает nil).
func (c *Core) GetTurnParams() interface{} {
	return nil
}

// GetLocalConn возвращает локальный UDP-слушатель (не используется с go_client — возвращает nil).
func (c *Core) GetLocalConn() net.PacketConn {
	return nil
}

// GetLocalPort возвращает локальный порт слушателя.
func (c *Core) GetLocalPort() string {
	return c.localPort
}

// GetCtx возвращает контекст ядра.
func (c *Core) GetCtx() context.Context {
	return c.ctx
}

// GetStats возвращает статистику go_client.
func (c *Core) GetStats() interface{} {
	return nil
}

// GetPauseFlag возвращает указатель на флаг паузы.
func (c *Core) GetPauseFlag() *int32 {
	return &c.pauseFlag
}

// GetRawTunFD возвращает файловый дескриптор raw TUN интерфейса (для raw-режима).
func (c *Core) GetRawTunFD() *os.File {
	return c.rawTunFD
}

// GetRawConf возвращает последний распарсенный RAWCONF из бокса go_client.
func (c *Core) GetRawConf() string {
	if c.adapter != nil {
		return c.adapter.GetRawConf()
	}
	return ""
}

// EmitRunning эмитит событие о том, что туннель активен.
func (c *Core) EmitRunning() {
	c.emit(Event{Type: EventState, Status: "running"})
}

// EmitDisconnected эмитит событие об отключении.
func (c *Core) EmitDisconnected() {
	c.emit(Event{Type: EventState, Status: "disconnected"})
}

// normalizeCaptchaMode нормализует режим капчи.
func normalizeCaptchaMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "rjs", "wv":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

// InjectTurnCreds forwards TURN credentials to go_client for account auth mode.
func (c *Core) InjectTurnCreds(hash string, user, pass string, urls []string) {
	if c.adapter != nil {
		payload := goclient.TurnCredsPayload{
			User:  user,
			Pass:  pass,
			URLs:  urls,
		}
		c.adapter.InjectTurnCreds(hash, payload)
	}
}

// ApplyWireGuardConfig applies WireGuard config via adapter.
// При заданном cfg.MTU (>0) MTU переопределяется на стороне родителя:
// адаптер применит его через LinkSetMTU при разборе конфига.
func (c *Core) ApplyWireGuardConfig(conf string, turnIPs []string, bypassDomains []string) error {
	if c.adapter != nil {
		if c.cfg.MTU > 0 {
			conf = overrideWGMTU(conf, c.cfg.MTU)
		}
		return c.adapter.ApplyWireGuardConfig(conf, turnIPs, bypassDomains)
	}
	return fmt.Errorf("adapter not available")
}

// ApplyRawTUNConfig applies RAWCONF via adapter.
func (c *Core) ApplyRawTUNConfig(ip, dnsCSV string, mtu int, turnIPs []string, bypassDomains []string, tunFd *os.File) error {
	if c.adapter != nil {
		return c.adapter.ApplyRawTUNConfig(ip, dnsCSV, mtu, turnIPs, bypassDomains, tunFd)
	}
	return fmt.Errorf("adapter not available")
}
