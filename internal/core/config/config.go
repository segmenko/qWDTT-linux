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
	"syscall"
	"time"

	"github.com/qwdtt/qwdtt/internal/core/creds"
	"github.com/qwdtt/qwdtt/internal/core/stats"
	"github.com/qwdtt/qwdtt/internal/core/tun"
	"github.com/qwdtt/qwdtt/internal/core/vkteams"
	"github.com/qwdtt/qwdtt/internal/core/wrap"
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
	RawPort       string
	VkAuthMode    string
	TeamsCacheFile string
}

// Core — runtime controller ядра.
type Core struct {
	cfg               Config
	cancel            context.CancelFunc
	ctx               context.Context
	pauseFlag         int32
	CaptchaResultChan chan string
	captchaMode       atomic.Value
	events            chan Event
	once              sync.Once
	turnIPsMu         sync.Mutex
	turnIPs           []string
	vkAuthPassed      int32

	wrapKey   []byte
	tp        *creds.TurnParams
	localConn net.PacketConn
	localPort string
	stats     *stats.Stats
	rawTunFD  *os.File
}

// New создаёт Core.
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
	if cfg.VkAuthMode == "teams" {
		if cfg.Workers > vkteams.TEAMS_MAX_WORKERS {
			cfg.Workers = vkteams.TEAMS_MAX_WORKERS
		}
	} else if cfg.Workers > 108 {
		cfg.Workers = 108
	}
	if cfg.Mode == "" {
		cfg.Mode = "tun"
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
	c := &Core{
		cfg:               cfg,
		CaptchaResultChan: make(chan string, 1),
		events:            make(chan Event, 256),
	}
	c.captchaMode.Store(normalizeCaptchaMode(cfg.CaptchaMode))
	return c, nil
}

// Start запускает ядро.
func (c *Core) Start() (<-chan Event, error) {
	dnsArg := c.cfg.DNS
	if dnsArg == "" {
		dnsArg = "yandex"
	}

	ctx, cancel := context.WithCancel(context.Background())
	c.ctx = ctx
	c.cancel = cancel

	if c.cfg.PeerAddr == "" {
		cancel()
		return nil, fmt.Errorf("PeerAddr is required")
	}
	if c.cfg.VkAuthMode == "teams" {
		if len(c.cfg.Hashes) == 0 {
			c.cfg.Hashes = []string{vkteams.TEAMS_LINK_PLACEHOLDER}
		}
	} else if len(c.cfg.Hashes) == 0 {
		cancel()
		return nil, fmt.Errorf("Hashes are required")
	}
	if c.cfg.Password == "" {
		cancel()
		return nil, fmt.Errorf("Password is required")
	}

	peer, err := net.ResolveUDPAddr("udp", c.cfg.PeerAddr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("resolve peer: %w", err)
	}

	if c.cfg.RawMode || c.cfg.NoDTLS {
		rawPort := c.cfg.RawPort
		if rawPort == "" {
			rawPort = "56003"
		}
		host := peer.IP.String()
		if peer.IP.To4() == nil {
			host = "[" + peer.IP.String() + "]"
		}
		rawPeer, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, rawPort))
		if rerr != nil {
			cancel()
			return nil, fmt.Errorf("resolve raw peer: %w", rerr)
		}
		peer = rawPeer
		log.Printf("[CORE] Raw/NoDTLS peer: %s", peer.String())
	}

	wrapKey, err := wrap.DeriveWrapKey(c.cfg.Password)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("derive wrap key: %w", err)
	}

	c.wrapKey = wrapKey

	maxWorkers := 108
	if c.cfg.VkAuthMode == "teams" {
		maxWorkers = vkteams.TEAMS_MAX_WORKERS
	}
	n := c.cfg.Workers
	if n > maxWorkers {
		n = maxWorkers
	}
	if n < 9 {
		n = 9
	}
	n = (n / 9) * 9

	tp := &creds.TurnParams{
		Hosts:         c.cfg.TurnHosts,
		Port:          c.cfg.TurnPort,
		Hashes:        c.cfg.Hashes,
		WrapKey:       wrapKey,
		ObfsMode:      "audio",
		NoDTLS:        c.cfg.NoDTLS || c.cfg.RawMode,
		RawMode:       c.cfg.RawMode,
		Transport:     c.cfg.Transport,
		VkAuthMode:    c.cfg.VkAuthMode,
		TeamsCacheFile: c.cfg.TeamsCacheFile,
	}

	c.tp = tp

	var localConn net.PacketConn
	var localPort string

	if !c.cfg.RawMode {
		lc := net.ListenConfig{
			Control: func(network, address string, c syscall.RawConn) error {
				var setErr error
				if err := c.Control(func(fd uintptr) {
					setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				}); err != nil {
					return err
				}
				return setErr
			},
		}
		localConn, err = lc.ListenPacket(ctx, "udp", c.cfg.Listen)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("listen %s: %w", c.cfg.Listen, err)
		}
		if addr, ok := localConn.LocalAddr().(*net.UDPAddr); ok {
			localPort = strconv.Itoa(addr.Port)
		}
		if localPort == "" || localPort == "0" {
			localPort = "9000"
		}
	}

	_ = localConn
	_ = localPort

	c.localConn = localConn
	c.localPort = localPort

	if c.cfg.RawMode {
		tunFd, err := tun.CreateRawTUN(tun.RawIfaceName)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("create raw tun: %w", err)
		}
		c.rawTunFD = tunFd
	}

	stats := stats.NewStats()
	c.stats = stats
	emitCaptchaRequest := func(mode, redirectURI, sessionToken string) {
		c.emit(Event{Type: EventEvent, Name: "captcha_required", Data: mode + "|" + redirectURI + "|" + sessionToken})
	}
	emitLog := func(msg string) {
		if strings.Contains(msg, "[VK Auth] Success") {
			c.SetVKAuthPassed()
		}
		c.emit(Event{Type: EventLog, Message: msg})
	}

	shutdownCh := make(chan struct{})
	_ = emitCaptchaRequest
	_ = emitLog
	go func() {
		<-ctx.Done()
		close(shutdownCh)
	}()
	go stats.RunLoop(shutdownCh)

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-shutdownCh:
				return
			case <-ticker.C:
				c.emit(Event{
					Type:    EventStats,
					RxBytes: stats.TotalBytesDown.Load(),
					TxBytes: stats.TotalBytesUp.Load(),
					Workers: stats.ActiveConnections.Load(),
				})
			}
		}
	}()

	c.emit(Event{Type: EventState, Status: "connecting"})

	go func() {
		<-ctx.Done()
		close(c.events)
	}()

	return c.events, nil
}

// Stop останавливает ядро.
func (c *Core) Stop() {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
	})
}

// Pause приостанавливает воркеры.
func (c *Core) Pause() { atomic.StoreInt32(&c.pauseFlag, 1) }

// Resume возобновляет воркеры.
func (c *Core) Resume() { atomic.StoreInt32(&c.pauseFlag, 0) }

// SolveCaptcha передаёт токен капчи в ядро.
func (c *Core) SolveCaptcha(token string) {
	select {
	case <-c.CaptchaResultChan:
	default:
	}
	c.CaptchaResultChan <- token
}

func (c *Core) emit(ev Event) {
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

// SetVKAuthPassed marks that VKAuth has succeeded at least once.
func (c *Core) SetVKAuthPassed() {
	atomic.StoreInt32(&c.vkAuthPassed, 1)
}

// IsVKAuthPassed reports whether VKAuth has succeeded.
func (c *Core) IsVKAuthPassed() bool {
	return atomic.LoadInt32(&c.vkAuthPassed) == 1
}

func (c *Core) getCaptchaMode() string {
	mode, _ := c.captchaMode.Load().(string)
	if mode == "" {
		return "auto"
	}
	return mode
}

func normalizeCaptchaMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "rjs", "wv":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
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

// GetTurnParams возвращает параметры TURN.
func (c *Core) GetTurnParams() *creds.TurnParams {
	return c.tp
}

// GetLocalConn возвращает локальный UDP-слушатель.
func (c *Core) GetLocalConn() net.PacketConn {
	return c.localConn
}

// GetLocalPort возвращает локальный порт слушателя.
func (c *Core) GetLocalPort() string {
	return c.localPort
}

// GetCtx возвращает контекст ядра.
func (c *Core) GetCtx() context.Context {
	return c.ctx
}

// GetStats возвращает статистику ядра.
func (c *Core) GetStats() *stats.Stats {
	return c.stats
}

// GetPauseFlag возвращает указатель на флаг паузы.
func (c *Core) GetPauseFlag() *int32 {
	return &c.pauseFlag
}

// GetRawTunFD возвращает файловый дескриптор raw TUN интерфейса (для raw-режима).
func (c *Core) GetRawTunFD() *os.File {
	return c.rawTunFD
}

// EmitRunning эмитит событие о том, что туннель активен.
func (c *Core) EmitRunning() {
	c.emit(Event{Type: EventState, Status: "running"})
}

// EmitDisconnected эмитит событие об отключении.
func (c *Core) EmitDisconnected() {
	c.emit(Event{Type: EventState, Status: "disconnected"})
}
