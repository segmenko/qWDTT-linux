//go:build linux

package connect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/qwdtt/qwdtt/internal/captcha"
	"github.com/qwdtt/qwdtt/internal/config"
	coreconfig "github.com/qwdtt/qwdtt/internal/core/config"
	coretun "github.com/qwdtt/qwdtt/internal/core/tun"
	corewireproxy "github.com/qwdtt/qwdtt/internal/core/wireproxy"
	"github.com/qwdtt/qwdtt/internal/core/dispatcher"
	"github.com/qwdtt/qwdtt/internal/core/group"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/notify"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/suspend"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// ConnectParams contains all parameters for a connect operation.
type ConnectParams struct {
	ProfileName   string
	AutoSwitch    bool
	AutoStop      bool
	Workers       int
	MTU           int
	Hashes        string
	DNS           string
	CaptchaMode   string
	Mode          string
	SocksPort     int
	SocksUser     string
	SocksPass     string
	SocksBindAddr    bool
	SocksListen      string
	RawPort          int
	Transport        string
	LogFlag          bool
	BlackList        string
	BlackListFile    string
	VkAuthMode       string
	TeamsCacheFile   string
	VkAnonPath       string
	VkCredsFile      string
	AutoSwitchTimeout time.Duration
}

// ConnectResult is the outcome of a connect attempt.
type ConnectResult struct {
	Connected  bool
	WasResume  bool
	Fatal      bool
	Profile    string
	Mode       string
	Error      string
}

var (
	// daemonMode tracks the current connection mode for BL_RELOAD handling.
	daemonMode atomic.Value
	// daemonBlRaw tracks the raw -bl value.
	daemonBlRaw atomic.Value
	// daemonProfileName tracks the daemon profile name.
	daemonProfileName atomic.Value
)

// wgIface is the WireGuard interface name.
const wgIface = "wg-qwdtt"

// defaultListenPort is the default local listen port.
const defaultListenPort = "9000"

// defaultWorkers is the default number of workers.
const defaultWorkers = 9

// Connect runs the connect command logic.
func Connect(params ConnectParams, stdout io.Writer) (*ConnectResult, error) {
	// Default auto-switch timeout.
	if params.AutoSwitchTimeout == 0 {
		params.AutoSwitchTimeout = 120 * time.Second
	}

	// Resolve profile name
	daemonProfile := params.ProfileName
	if daemonProfile == "" && params.AutoSwitch {
		daemonProfile = "autoswitch"
	}
	if daemonProfile == "" {
		return nil, errors.New("профиль не указан и не удалось определить")
	}

	// Validate profile exists (except for auto-switch)
	if !params.AutoSwitch {
		if _, err := profile.LoadProfile(daemonProfile); err != nil {
			return nil, fmt.Errorf("профиль '%s' не найден: %w", daemonProfile, err)
		}
	}

	// Handle --toggle
	if params.AutoStop {
		if params.AutoSwitch && daemon.IsAutoSwitchDaemon() {
			fmt.Fprintln(stdout, "[*] Остановка авто-переключения...")
			if !daemon.KillByPidFile("autoswitch") {
				daemon.KillByPgrep("autoswitch")
			}
			config.ClearAutoswitchCurrentProfile()
			if config.GetActiveProfile() == "autoswitch" {
				config.ClearActiveProfile()
			}
			if wireguard.IsKernelInterfaceActive() {
				if err := wireguard.TeardownWG(); err == nil {
					fmt.Fprintln(stdout, "[OK] WireGuard конфиг удален")
				}
			}
			if cur := config.GetAutoswitchCurrentProfile(); cur != "" {
				config.RemoveSplitCfg(cur)
			}
			fmt.Fprintln(stdout, "[OK] Авто-переключение остановлено")
			return &ConnectResult{Connected: false, Profile: "autoswitch"}, nil
		} else if !params.AutoSwitch && daemon.IsDaemonRunning(daemonProfile) {
			fmt.Fprintf(stdout, "[*] Остановка профиля '%s'...\n", daemonProfile)
			if !daemon.KillByPidFile(daemonProfile) {
				fmt.Fprintln(stdout, "[*] Pid файл не найден, fallback на pgrep...")
				daemon.KillByPgrep(daemonProfile)
			}
			config.RemoveSplitCfg(daemonProfile)
			activeProfile := config.GetActiveProfile()
			if activeProfile == daemonProfile {
				if params.Mode != "raw" {
					if err := wireguard.TeardownWG(); err == nil {
						fmt.Fprintln(stdout, "[OK] WireGuard конфиг удален")
					}
				} else {
					fmt.Fprintln(stdout, "[OK] Raw TUN очищен")
				}
				config.ClearActiveProfile()
			}
			notify.NotifyDisconnectedSync(daemonProfile, params.Mode)
			fmt.Fprintf(stdout, "[OK] Профиль '%s' остановлен\n", daemonProfile)
			return &ConnectResult{Connected: false, Profile: daemonProfile}, nil
		}
	}

	// Pre-connection conflict checks
	if params.AutoSwitch {
		if daemon.IsDaemonRunning("autoswitch") {
			msg := "Авто-переключение уже запущено (PID file: qwdtt-autoswitch.pid). Используйте qwdtt discon для остановки."
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError("autoswitch", msg)
			return nil, errors.New(msg)
		}
		if params.Mode == "tun" && wireguard.IsKernelInterfaceActive() {
			activeProfile := config.GetActiveProfile()
			target := activeProfile
			if target == "" {
				target = "другой процесс"
			}
			msg := fmt.Sprintf("Интерфейс wg-qwdtt уже используется (профиль: %s). Используйте qwdtt discon для остановки.", target)
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError("autoswitch", msg)
			return nil, errors.New(msg)
		}
		if params.Mode == "tun" && wireguard.RawIfaceActive() {
			activeProfile := config.GetActiveProfile()
			target := activeProfile
			if target == "" {
				target = "другой процесс"
			}
			msg := fmt.Sprintf("Интерфейс %s уже используется в raw-режиме (профиль: %s). Используйте qwdtt discon для остановки.", coretun.RawIfaceName, target)
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError("autoswitch", msg)
			return nil, errors.New(msg)
		}
	} else {
		if daemon.IsDaemonRunning(daemonProfile) {
			msg := fmt.Sprintf("Профиль '%s' уже запущен (PID file: qwdtt-%s.pid). Используйте qwdtt discon %s для остановки.", daemonProfile, daemonProfile, daemonProfile)
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError(params.ProfileName, msg)
			return nil, errors.New(msg)
		}
		if params.Mode == "tun" {
			if daemon.IsDaemonRunning("autoswitch") {
				autoswitchMode := config.GetAutoswitchCurrentProfile()
				_ = autoswitchMode
				if autoswitchMode == "tun" || autoswitchMode == "raw" {
					msg := fmt.Sprintf("Уже запущено авто-переключение в режиме %s. Используйте qwdtt discon для остановки.", autoswitchMode)
					log.Printf("[ERROR] %s", msg)
					notify.NotifyError(params.ProfileName, msg)
					return nil, errors.New(msg)
				}
			}
			if wireguard.IsKernelInterfaceActive() {
				activeProfile := config.GetActiveProfile()
				target := activeProfile
				if target == "" {
					target = "другой процесс"
				}
				msg := fmt.Sprintf("Интерфейс wg-qwdtt уже используется (профиль: %s). Используйте qwdtt discon для остановки.", target)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
			if wireguard.RawIfaceActive() {
				activeProfile := config.GetActiveProfile()
				target := activeProfile
				if target == "" {
					target = "другой процесс"
				}
				msg := fmt.Sprintf("Интерфейс %s уже используется в raw-режиме (профиль: %s). Используйте qwdtt discon для остановки.", coretun.RawIfaceName, target)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
		} else if params.Mode == "raw" {
			if wireguard.RawIfaceActive() {
				activeProfile := config.GetActiveProfile()
				target := activeProfile
				if target == "" {
					target = "другой процесс"
				}
				msg := fmt.Sprintf("Интерфейс %s уже используется (профиль: %s). Используйте qwdtt discon для остановки.", coretun.RawIfaceName, target)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
			if wireguard.IsKernelInterfaceActive() {
				activeProfile := config.GetActiveProfile()
				target := activeProfile
				if target == "" {
					target = "другой процесс"
				}
				msg := fmt.Sprintf("Интерфейс wg-qwdtt уже используется в tun-режиме (профиль: %s). Используйте qwdtt discon для остановки.", target)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
		} else if params.Mode == "socks" {
			if isSocksPortInUse(params.SocksPort) {
				msg := fmt.Sprintf("Порт SOCKS5 %d уже используется другим соединением. Укажите другой порт через -socks-port PORT.", params.SocksPort)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
		}
	}

	// Pre-flight: tun/raw modes need cap_net_admin
	checkTunRawCapabilities(params.Mode)

	// Parse bypass configuration
	var splitCfg *wireguard.SplitTunnelConfig
	if params.BlackList != "" || params.BlackListFile != "" {
		combinedBl := params.BlackList
		// Parse positional domains would be handled by the caller
		blDomains := splitDomains(combinedBl)
		if params.BlackListFile != "" {
			fileDomains, err := wireguard.LoadBypassRoutesFile(params.BlackListFile)
			if err != nil {
				return nil, fmt.Errorf("не удалось загрузить файл обхода: %w", err)
			}
			blDomains = append(blDomains, fileDomains...)
		}
		splitCfg = &wireguard.SplitTunnelConfig{
			Mode:    params.Mode,
			Domains: blDomains,
			RawBl:   combinedBl,
			RawFile: params.BlackListFile,
		}
	}

	// Daemonize
	dm := daemon.NewDaemonManager(daemonProfile, params.AutoSwitch)
	_, isChild, err := dm.Start()
	if err != nil {
		return nil, fmt.Errorf("ошибка демонизации: %w", err)
	}

	if !isChild {
		// Parent process
		sockPath := daemon.SocketPath(dm.DaemonProfileName())
		logFile := daemon.LogFilePath(dm.DaemonProfileName())

		sockTimeout := 3 * time.Second
		if params.AutoSwitch {
			sockTimeout = 15 * time.Second
		} else {
			sockTimeout = 10 * time.Second
		}
		if err := waitForSocket(sockPath, sockTimeout); err != nil {
			log.Printf("[WARNING] Демон запущен, но сокет недоступен: %v", err)
		}

		stopCh := make(chan struct{})
		defer close(stopCh)
		go captcha.ForwardStdinToSocket(sockPath, stopCh)

		fmt.Fprintf(stdout, "[*] Подключение к профилю '%s' запущено в фоновом режиме (PID file: %s)\n", daemonProfile, daemon.PidFilePath(dm.DaemonProfileName()))

		if params.LogFlag {
			fmt.Fprintln(stdout, "[*] Вывод лога в реальном времени (Ctrl+C для выхода)")
			go TailLogFile(logFile)
			termCh := make(chan os.Signal, 1)
			signal.Notify(termCh, syscall.SIGINT, syscall.SIGTERM)
			<-termCh
			fmt.Fprintln(stdout, "\n[*] Остановка...")
		}

		return &ConnectResult{Connected: false, Profile: daemonProfile, Mode: params.Mode}, nil
	}

	// Child (daemon) process
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)

	stopCh := make(chan struct{})
	sw := newSwitchProfileSignal()
	go func() {
		for sig := range sigCh {
			log.Printf("\n[*] Получен сигнал: %s", sig)
			switch sig {
			case syscall.SIGUSR1:
				if params.AutoSwitch {
					log.Println("[*] Переключение на следующий профиль...")
					sw.trigger()
				} else {
					log.Println("[*] Перезагрузка конфигурации...")
				}
			case syscall.SIGUSR2:
				log.Println("[*] Переключение уровня логирования...")
			default:
				close(stopCh)
			}
		}
	}()

	daemonMode.Store(params.Mode)
	daemonBlRaw.Store(params.BlackList)
	daemonProfileName.Store(dm.DaemonProfileName())

	cs := captcha.NewCaptchaSocket(dm.DaemonProfileName())
	if err := cs.Start(); err != nil {
		log.Printf("[WARNING] Не удалось запустить socket для капчи: %v", err)
	}
	defer cs.Stop()
	defer dm.Release()

	defer wireguard.TeardownWG()

	// Set active profile
	if params.AutoSwitch {
		if err := config.SetActiveProfile("autoswitch"); err != nil {
			log.Printf("[WARNING] Не удалось сохранить активный профиль: %v", err)
		}
		defer func() {
			config.ClearAutoswitchCurrentProfile()
		}()
	} else if params.Mode == "tun" || params.Mode == "raw" {
		if err := config.SetActiveProfile(params.ProfileName); err != nil {
			log.Printf("[WARNING] Не удалось сохранить активный профиль: %v", err)
		}
	}

	// Build list of profiles to try
	var profiles []string
	if params.AutoSwitch {
		profiles = profileList()
		if params.Mode == "socks" {
			filtered := profiles[:0]
			for _, p := range profiles {
				if !daemon.IsDaemonRunning(p) {
					filtered = append(filtered, p)
				}
			}
			profiles = filtered
		}
		if len(profiles) == 0 {
			return nil, errors.New("нет доступных профилей")
		}
		if params.ProfileName != "" {
			for i, p := range profiles {
				if p == params.ProfileName {
					profiles = append([]string{p}, append(profiles[:i], profiles[i+1:]...)...)
					break
				}
			}
		}
	} else {
		if params.ProfileName == "" {
			return nil, errors.New("профиль не указан")
		}
		profiles = []string{params.ProfileName}
	}

	lastAttemptByDeviceID := make(map[string]time.Time)
	const minRetryInterval = 5 * time.Second

	for {
		for idx, currentProfile := range profiles {
			select {
			case <-stopCh:
				return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
			default:
			}

			if params.AutoSwitch && idx > 0 {
				prof, err := profile.LoadProfile(currentProfile)
				if err == nil && prof.DeviceID != "" {
					if lastAttempt, exists := lastAttemptByDeviceID[prof.DeviceID]; exists {
						elapsed := time.Since(lastAttempt)
						if elapsed < minRetryInterval {
							waitTime := minRetryInterval - elapsed
							log.Printf("[*] Device ID %s использовался недавно, ждем %d секунд...",
								prof.DeviceID[:8]+"...", int(waitTime.Seconds()))
							select {
							case <-time.After(waitTime):
							case <-stopCh:
								return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
							}
						}
					}
				}
			}

			if idx > 0 {
				log.Printf("\n[*] Переключение на профиль '%s'...", currentProfile)
			}

			for {
				if params.AutoSwitch {
					prof, err := profile.LoadProfile(currentProfile)
					if err == nil && prof.DeviceID != "" {
						lastAttemptByDeviceID[prof.DeviceID] = time.Now()
					}
				}

				connected, wasResume, fatal := tryConnectProfile(
					currentProfile,
					params.Workers, params.MTU, params.Hashes, params.DNS, params.CaptchaMode,
					params.AutoSwitch, params.Mode, params.SocksPort, params.SocksUser, params.SocksPass,
					params.SocksBindAddr, params.SocksListen, params.RawPort, params.Transport,
					params.VkAuthMode, params.TeamsCacheFile, params.AutoSwitchTimeout,
					sigCh, stopCh, cs.SolveChan(), sw.get(),
					splitCfg,
					!params.AutoSwitch,
					params.AutoSwitch,
					cs,
					stdout,
				)
				if connected {
					return &ConnectResult{Connected: true, Profile: currentProfile, Mode: params.Mode}, nil
				}

				if fatal && params.AutoSwitch {
					log.Println("[ERROR] Критическая ошибка при настройке туннеля — авто-переключение остановлено.")
					daemon.CleanupPidFile(daemonProfile)
					config.RemoveSplitCfg(daemonProfile)
					_ = wireguard.TeardownWG()
					return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode, Fatal: true}, nil
				}

				select {
				case <-stopCh:
					return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
				default:
				}

				if wasResume {
					log.Printf("[*] Переподключение к профилю '%s' после resume...", currentProfile)
					time.Sleep(2 * time.Second)
					continue
				}

				break
			}

			if idx < len(profiles)-1 {
				log.Printf("[!] Профиль '%s' не работает, пробуем следующий...", currentProfile)
				time.Sleep(2 * time.Second)
			}
		}

		if !params.AutoSwitch {
			log.Println("[!] Профиль не работает")
			return &ConnectResult{Connected: false, Profile: params.ProfileName, Mode: params.Mode}, nil
		}

		log.Println("[!] Все профили не работают, начинаем сначала...")
		time.Sleep(5 * time.Second)
	}
}

// tryConnectProfile attempts to connect to a single profile.
func tryConnectProfile(
	profileName string,
	workers, mtu int,
	hashesOverride, dnsArg, captchaMode string,
	autoSwitch bool,
	mode string,
	socksPort int,
	socksUser, socksPass string,
	pubFlag bool,
	socksListenAddr string,
	rawPort int,
	transport string,
	vkAuthMode string,
	teamsCacheFile string,
	autoSwitchTimeout time.Duration,
	sigCh chan os.Signal,
	stopCh chan struct{},
	captchaCh <-chan string,
	switchProfileCh chan struct{},
	splitCfg *wireguard.SplitTunnelConfig,
	shouldSetActive bool,
	skipActiveProfileClear bool,
	cs *captcha.CaptchaSocket,
	stdout io.Writer,
) (connected bool, wasResume bool, fatal bool) {
	defer config.RemoveSplitCfg(profileName)

	prof, err := profile.LoadProfile(profileName)
	if err != nil {
		notify.NotifyError(profileName, "Ошибка загрузки профиля")
		log.Printf("[ERROR] Ошибка загрузки профиля '%s': %v", profileName, err)
		if !skipActiveProfileClear {
			config.ClearActiveProfile()
		}
		return false, false, false
	}

	deviceID := prof.DeviceID
	if deviceID == "" {
		deviceID = config.GetOrCreateDeviceID()
	}

	if vkAuthMode == "" && prof.VkAuthMode != "" {
		vkAuthMode = prof.VkAuthMode
	}
	if teamsCacheFile == "" && prof.TeamsCacheFile != "" {
		teamsCacheFile = prof.TeamsCacheFile
	}

	cfg := coreconfig.Config{
		PeerAddr:         prof.PeerAddr,
		Password:         prof.Password,
		Hashes:           prof.Hashes,
		Listen:           prof.Listen,
		TurnHosts:        prof.TurnHosts,
		TurnPort:         prof.TurnPort,
		DeviceID:         deviceID,
		Workers:          workers,
		CaptchaMode:      captchaMode,
		MTU:              mtu,
		DNS:              dnsArg,
		Mode:             mode,
		SocksPort:        socksPort,
		SocksUser:        socksUser,
		SocksPass:        socksPass,
		RawMode:          mode == "raw",
		RawPort:          strconv.Itoa(rawPort),
		Transport:        transport,
		VkAuthMode:       vkAuthMode,
		TeamsCacheFile:   teamsCacheFile,
	}

	if workers == defaultWorkers && prof.Workers > 0 {
		cfg.Workers = prof.Workers
	}

	// Переопределение хешей из флага -vk (имеет приоритет над hashesOverride и профилем)
	if hashesOverride != "" {
		cfg.Hashes = nil
		for _, h := range strings.Split(hashesOverride, ",") {
			h = normalizeVKJoinHash(h)
			if h != "" {
				cfg.Hashes = append(cfg.Hashes, h)
			}
		}
	}

	if mode == "socks" {
		cfg.Listen = "127.0.0.1:0"
		if pubFlag {
			cfg.SocksBindAddr = "0.0.0.0"
		} else if socksListenAddr != "" {
			cfg.SocksBindAddr = socksListenAddr
		} else {
			cfg.SocksBindAddr = "127.0.0.1"
		}
	} else if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:" + defaultListenPort
	}

	// Округление количества воркеров вниз до кратного WorkersPerGroup (как в Android-клиенте).
	// Если пользователь запросил некратное число — последняя неполная группа отбрасывается,
	// чтобы каждая группа была ровно по 9 потоков с одной квотой TURN.
	if cfg.Workers < group.WorkersPerGroup {
		cfg.Workers = group.WorkersPerGroup
	}
	cfg.Workers = (cfg.Workers / group.WorkersPerGroup) * group.WorkersPerGroup

	log.Printf("[КЛИЕНТ] Подключение к профилю '%s'...", profileName)
	log.Println("[КЛИЕНТ] ════════════════════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Peer: %s", cfg.PeerAddr)
	log.Printf("[КЛИЕНТ] Workers: %d", cfg.Workers)
	if mode == "socks" {
		log.Printf("[КЛИЕНТ] Mode: SOCKS5 on port %d", socksPort)
	} else if mode == "raw" {
		log.Printf("[КЛИЕНТ] Mode: raw IP (no WireGuard), server raw port %d", rawPort)
	}
	log.Println("[КЛИЕНТ] ════════════════════════════════════════════════════")

	if shouldSetActive {
		if err := config.SetActiveProfile(profileName); err != nil {
			log.Printf("[WARNING] Не удалось сохранить активный профиль: %v", err)
		}
	}

	c, err := coreconfig.New(cfg)
	if err != nil {
		notify.NotifyError(profileName, "Ошибка запуска")
		log.Printf("[ERROR] Ошибка запуска: %v", err)
		if !skipActiveProfileClear {
			config.ClearActiveProfile()
		}
		return false, false, autoSwitch
	}
	events, err := c.Start()
	if err != nil {
		notify.NotifyError(profileName, "Ошибка запуска")
		log.Printf("[ERROR] Ошибка запуска: %v", err)
		if !skipActiveProfileClear {
			config.ClearActiveProfile()
		}
		_ = wireguard.TeardownWG()
		return false, false, autoSwitch
	}

	// ── Значения, сохранённые Core.Start() ──
	tp := c.GetTurnParams()
	localConn := c.GetLocalConn()
	localPort := c.GetLocalPort()
	ctx := c.GetCtx()
	stats := c.GetStats()

	// Peer адрес
	peer, err := net.ResolveUDPAddr("udp", cfg.PeerAddr)
	if err != nil {
		notify.NotifyError(profileName, "Ошибка разрешения пира")
		log.Printf("[ERROR] Ошибка разрешения пира: %v", err)
		if !skipActiveProfileClear {
			config.ClearActiveProfile()
		}
		return false, false, autoSwitch
	}

	// Пароль подключения из конфига
	password := cfg.Password

	// ── Состояние подключения ──
	connected = false
	wgConfigured := false
	rawConfigured := false

	// ── Диспетчер пакетов ──
	var disp *dispatcher.Dispatcher
	if mode == "raw" || mode == "tun" {
		disp = dispatcher.NewDispatcherPendingTUN(ctx, stats)
		rawTunFD := c.GetRawTunFD()
		if rawTunFD != nil {
			disp.AttachTUN(rawTunFD)
			log.Printf("[CORE] Raw-режим: TUN %s создан, диспетчер привязан", coretun.RawIfaceName)
		}
	} else {
		disp = dispatcher.NewDispatcher(ctx, localConn, stats)
	}
	defer disp.Shutdown()

	// ── Канал конфига ──
	configCh := make(chan string, 1)

	var wr *corewireproxy.WireproxyRunner

	// ── Запуск групп воркеров (каждые 9, параллельный старт) ──
	numGroups := (cfg.Workers + group.WorkersPerGroup - 1) / group.WorkersPerGroup
	if numGroups < 1 {
		numGroups = 1
	}
	var workerWg sync.WaitGroup

	for g := 0; g < numGroups; g++ {
		startIdx := g * group.WorkersPerGroup
		endIdx := startIdx + group.WorkersPerGroup
		if endIdx > cfg.Workers {
			endIdx = cfg.Workers
		}
		thisGroupSize := endIdx - startIdx
		if thisGroupSize <= 0 {
			continue
		}

		ids := make([]int, thisGroupSize)
		for i := range ids {
			ids[i] = g*group.WorkersPerGroup + i + 1
		}

		isFirst := (g == 0)
		var cc chan<- string
		if isFirst {
			cc = configCh
		}

		workerWg.Add(1)
		go func(groupID int, hashIndex int, workerIds []int, configChan chan<- string) {
			defer workerWg.Done()
			group.WorkerGroup(
				ctx, groupID, hashIndex, tp, peer, disp, localPort,
				isFirst, configChan, workerIds, c.GetPauseFlag(),
				deviceID, password, stats, nil, nil,
			)
		}(g+1, g, ids, cc)
	}

	// Когда все воркеры завершатся — закрываем configCh
	go func() {
		workerWg.Wait()
		close(configCh)
	}()

	suspendCh := make(chan bool, 1)
	suspendStopCh := make(chan struct{})
	defer close(suspendStopCh)
	go monitorSuspendResume(suspendCh, suspendStopCh)

	var timeout *time.Timer
	if autoSwitch {
		timeout = time.NewTimer(autoSwitchTimeout)
		defer timeout.Stop()
	}

	teardownMode := func() {
		if wgConfigured {
			wireguard.TeardownWG()
		} else if rawConfigured {
			wireguard.TeardownTunnelRoutes()
		}
		if wr != nil {
			wr.Stop()
		}
	}

	for {
		select {
		case result := <-captchaCh:
			log.Println("[*] Получен результат капчи через сокет")
			c.SolveCaptcha(result)
		case <-func() <-chan time.Time {
			if timeout != nil {
				return timeout.C
			}
			return make(<-chan time.Time)
		}():
			log.Println("[!] Таймаут подключения")
			notify.NotifyError(profileName, "Таймаут подключения")
			c.Stop()
			teardownMode()
			if !skipActiveProfileClear {
				config.ClearActiveProfile()
			}
			return false, false, false
		case <-stopCh:
			c.Stop()
			teardownMode()
			if !skipActiveProfileClear {
				notify.NotifyDisconnectedSync(profileName, mode)
				config.ClearActiveProfile()
			}
			return false, false, false
		case <-switchProfileCh:
			log.Printf("[*] Принудительное переключение с профиля '%s'...", profileName)
			c.Stop()
			teardownMode()
			return false, false, false
		case rawConf, ok := <-configCh:
			if !ok {
				if !connected {
					log.Println("[!] Все воркеры завершены без установки туннеля")
					teardownMode()
					if !skipActiveProfileClear {
						config.ClearActiveProfile()
					}
					return false, false, false
				}
				return false, false, false
			}
			if strings.HasPrefix(rawConf, "RAWCONF:") {
				parts := strings.Split(strings.TrimPrefix(rawConf, "RAWCONF:"), "|")
				if len(parts) != 3 {
					log.Printf("[RAW] Некорректный RAWCONF: %q", rawConf)
					continue
				}
				ip, dnsCSV, mtuStr := parts[0], parts[1], parts[2]
				log.Printf("[RAW] Конфиг: IP=%s DNS=%s MTU=%s", ip, dnsCSV, mtuStr)

				mtu := 1280
				if n, err := strconv.Atoi(mtuStr); err == nil && n > 0 {
					mtu = n
				}
				if err := coretun.SetupRawTUN(coretun.RawIfaceName, ip, mtu); err != nil {
					notify.NotifyError(profileName, "Не удалось настроить raw TUN интерфейс")
					log.Printf("[ERROR] Не удалось настроить raw TUN: %v", err)
					continue
				}
				rawConfigured = true
				log.Printf("[OK] Raw TUN интерфейс %s настроен, IP=%s, MTU=%d", coretun.RawIfaceName, ip, mtu)
				log.Println("[OK] Туннель активен")
				c.EmitRunning()
			} else {
				if mode == "socks" {
					var bypassDomains []string
					var bypassIPs []string
					if splitCfg != nil && len(splitCfg.Domains) > 0 {
						bypassDomains = splitCfg.Domains
						bypassIPs, _, _ = wireguard.ResolveDomainIPs(splitCfg.Domains)
					}
					wr = corewireproxy.NewWireproxyRunner(socksPort, socksUser, socksPass, cfg.SocksBindAddr, bypassDomains, bypassIPs)
					log.Println("[OK] Туннель активен")
					c.EmitRunning()
					if err := wr.Start(context.Background(), rawConf); err != nil {
						notify.NotifyError(profileName, "Не удалось запустить SOCKS5 сервер")
						log.Printf("[ERROR] Не удалось запустить SOCKS5 сервер: %v", err)
						continue
					}
					log.Printf("[OK] SOCKS5 сервер запущен на порту %d", socksPort)
					cs.SetRouter(wr.Router())
				} else if mode == "tun" {
					if err := applyWGConfig(rawConf, c.GetTurnIPs(), splitCfg); err != nil {
						notify.NotifyError(profileName, "Ошибка настройки WireGuard")
						log.Printf("[ERROR] Ошибка настройки WireGuard: %v", err)
						continue
					}
					wgConfigured = true
					log.Println("[OK] Туннель активен")
					c.EmitRunning()
				} else {
					rawTunFD := c.GetRawTunFD()
					if rawTunFD == nil {
						notify.NotifyError(profileName, "Raw TUN не создан в Core.Start()")
						log.Printf("[ERROR] Raw TUN fd is nil for raw mode")
						continue
					}
					rawConfigured = true
					log.Printf("[OK] Raw TUN интерфейс %s готов (fd=%d)", coretun.RawIfaceName, rawTunFD.Fd())
					log.Println("[OK] Туннель активен")
					c.EmitRunning()
				}
			}
		case ev, ok := <-events:
			if !ok {
				teardownMode()
				if !skipActiveProfileClear {
					notify.NotifyDisconnectedSync(profileName, mode)
					config.ClearActiveProfile()
				}
				return false, false, false
			}

			switch ev.Type {
			case coreconfig.EventState:
				switch ev.Status {
				case "connecting":
					log.Println("[*] Подключение...")
				case "running":
					if !connected {
						connected = true
						log.Println("[OK] Туннель активен")
					}
					if autoSwitch {
						if err := config.SetAutoswitchCurrentProfile(profileName); err != nil {
							log.Printf("[WARNING] Не удалось сохранить текущий профиль autoswitch: %v", err)
						}
					}
				case "disconnected":
					log.Println("[*] Отключено")
					teardownMode()
					if !skipActiveProfileClear {
						config.ClearActiveProfile()
					}
					return false, false, false
				}
			case coreconfig.EventLog:
				if strings.Contains(ev.Message, "Конфиг получен") {
					log.Printf("[OK] %s", ev.Message)
				} else if ev.Level == "ERROR" {
					log.Printf("[ERROR] %s", ev.Message)
				} else if strings.Contains(ev.Message, "FATAL") {
					notify.NotifyError(profileName, ev.Message)
					log.Printf("[!] %s", ev.Message)
					c.Stop()
					teardownMode()
					if !skipActiveProfileClear {
						config.ClearActiveProfile()
					}
					return false, false, false
				}
			case coreconfig.EventError:
				log.Printf("[ERROR] %s", ev.Message)
			case coreconfig.EventEvent:
				if mode == "raw" && ev.Name == "raw_conf" && !rawConfigured {
					rawConfigured = true
					log.Printf("[*] Raw конфиг получен: %s", ev.Data)

					gw4, gw6 := wireguard.DefaultGateways()
					if gw4 != nil || gw6 != nil {
						wireguard.ApplyTurnIPsBypass(c.GetTurnIPs(), gw4, gw6)
					} else {
						log.Printf("[WARNING] Не найден default gateway, маршруты к TURN не настроены")
					}

					foreignDomains := wireguard.FetchActiveSocksBypassDomains(daemonProfileName.Load().(string))
					ownDomains := []string(nil)
					if splitCfg != nil {
						ownDomains = splitCfg.Domains
					}
					wireguard.AddKernelBypassRoutes(wireguard.MergeBypassDomains(ownDomains, foreignDomains), gw4, gw6)

					log.Println("[*] Проверка работоспособности туннеля...")
					time.Sleep(2 * time.Second)
					if err := wireguard.TestRawConnectivity(); err != nil {
						notify.NotifyError(profileName, "Туннель не работает")
						log.Printf("[ERROR] Туннель не работает: %v", err)
						c.Stop()
						wireguard.TeardownTunnelRoutes()
						if !skipActiveProfileClear {
							config.ClearActiveProfile()
						}
						return false, false, autoSwitch
					}
					log.Println("[OK] Туннель работает корректно")
					log.Println("[*] Весь трафик теперь идет через VPN")

					if splitCfg != nil {
						_ = config.WriteSplitCfg(profileName, splitCfg.RawBl, splitCfg.RawFile, splitCfg.Domains, wireguard.SplitRoutes())
					}

					if autoSwitch {
						if err := config.SetAutoswitchCurrentProfile(profileName); err != nil {
							log.Printf("[WARNING] Не удалось сохранить текущий профиль autoswitch: %v", err)
						}
					}
					notify.NotifyConnected(profileName, mode, int32(cfg.Workers))

					if timeout != nil {
						timeout.Stop()
					}
				} else if ev.Name == "workers_completed" {
					log.Println("[*] All workers completed")
					teardownMode()
					if !skipActiveProfileClear {
						notify.NotifyDisconnectedSync(profileName, mode)
						config.ClearActiveProfile()
					}
					return false, false, false
				} else if ev.Name == "captcha_required" {
					parts := strings.Split(ev.Data, "|")
					if len(parts) >= 1 {
						log.Printf("[!] Captcha required (mode: %s)", parts[0])
					}
				}
			case coreconfig.EventStats:
				if connected && ev.RxBytes > 0 {
					log.Printf("\r[СТАТИСТИКА] RX: %s | TX: %s | Workers: %d   ",
						formatBytes(ev.RxBytes),
						formatBytes(ev.TxBytes),
						ev.Workers)
					notify.NotifyWorkers(profileName, ev.Workers)
				}
			}
			if !vkAuthNotified(profileName) && c.IsVKAuthPassed() {
				notify.NotifyVKAuth(profileName)
				setVkAuthNotified(profileName)
			}
		case <-suspendCh:
			log.Println("\n[*] Обнаружен resume, переподключение...")
			c.Stop()
			teardownMode()
			if !skipActiveProfileClear {
				notify.NotifyDisconnectedSync(profileName, mode)
				config.ClearActiveProfile()
			}
			return false, true, false
		}
	}
}

var vkAuthNotifiedMap sync.Map

func vkAuthNotified(profileName string) bool {
	_, ok := vkAuthNotifiedMap.Load(profileName)
	return ok
}

func setVkAuthNotified(profileName string) {
	vkAuthNotifiedMap.Store(profileName, true)
}

func profileList() []string {
	// Read from both directories
	configDir := config.ConfigDir()
	var names []string

	readFromDir := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			names = append(names, strings.TrimSuffix(e.Name(), ".json"))
		}
	}

	readFromDir(filepath.Join(configDir, "profiles"))
	readFromDir(filepath.Join(configDir, "ro-profiles"))
	return names
}

func checkTunRawCapabilities(mode string) {
	if mode == "socks" {
		return
	}
	if os.Geteuid() == 0 {
		return
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			var caps uint64
			if _, err := fmt.Sscanf(line, "CapEff:\t%x", &caps); err != nil {
				return
			}
			// CAP_NET_ADMIN = 12 on Linux
			if caps&(1<<12) != 0 {
				return
			}
		}
	}
	log.Printf("[ERROR] для режима %s требуется cap_net_admin, а текущий процесс его не имеет.", mode)
	log.Println("'sudo setcap cap_net_admin+eip qwdtt' бинарнику")
	log.Println("или для NixOS включите 'services.qwdtt.wrappers.enable = true;' (security wrapper с cap_net_admin) с импортом модуля как в README.md")
	log.Println("P.S. --mode socks не требует ни root, ни cap_net_admin+eip")
	os.Exit(1)
}

func isSocksPortInUse(port int) bool {
	for _, addr := range []string{
		fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("[::1]:%d", port),
	} {
		conn, err := net.Listen("tcp", addr)
		if err != nil {
			return true
		}
		conn.Close()
	}
	return false
}

func splitDomains(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func waitForSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("socket %s not created within %s", path, timeout)
}

func TailLogFile(path string) {
	for {
		file, err := os.Open(path)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}

		file.Seek(0, io.SeekEnd)
		reader := bufio.NewReader(file)

		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				if err == io.EOF {
					time.Sleep(200 * time.Millisecond)
					continue
				}
				file.Close()
				break
			}
			fmt.Print(line)
		}
	}
}

// applyWGConfig applies a WireGuard configuration to the kernel interface.
// Создаёт настоящий WireGuard интерфейс wg-qwdtt (не raw TUN), назначает IP,
// поднимает интерфейс и настраивает маршруты.
func applyWGConfig(conf string, turnIPs []string, splitCfg *wireguard.SplitTunnelConfig) error {
	addr, mtu, wg, err := parseWGConfig(conf)
	if err != nil {
		return fmt.Errorf("failed to parse wg config: %w", err)
	}

	if addr == "" {
		return fmt.Errorf("no Address found in config")
	}

	var splitCfgDomains []string
	if splitCfg != nil && len(splitCfg.Domains) > 0 {
		splitCfgDomains = splitCfg.Domains
	}

	// If the interface already exists, tear it down first.
	if link, e := netlink.LinkByName(wgIface); e == nil && link != nil {
		if e := TeardownWG(); e != nil {
			return fmt.Errorf("failed to remove existing interface: %w", e)
		}
	}

	// Create the wireguard interface (replaces `ip link add ... type wireguard`).
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: wgIface}}); err != nil {
		return fmt.Errorf("failed to create wireguard interface: %w\n\nRequired network capabilities:\n  sudo setcap cap_net_admin+eip qwdtt\n\nNixOS setup:\n  services.qwdtt.enable = true;  # включает wrappers.enable = true; по умолчанию", err)
	}

	link, err := netlink.LinkByName(wgIface)
	if err != nil {
		TeardownWG()
		return fmt.Errorf("failed to lookup new interface: %w", err)
	}

	// Apply WireGuard keys/peers via wgctrl (replaces `wg setconf`).
	if err := configureWgDevice(&wg); err != nil {
		TeardownWG()
		return err
	}

	if err := netlink.LinkSetUp(link); err != nil {
		TeardownWG()
		return fmt.Errorf("failed to bring up interface: %w", err)
	}

	// Assign addresses (addr may be comma-separated CIDRs or bare IPs).
	for _, a := range strings.Split(addr, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		ipnet, e := parseIPNet(a)
		if e != nil {
			TeardownWG()
			return fmt.Errorf("failed to parse address %q: %w", a, e)
		}
		if e := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet}); e != nil {
			TeardownWG()
			return fmt.Errorf("failed to assign IP %s: %w", ipnet.String(), e)
		}
	}

	mtuInt := 0
	if mtu != "" {
		if n, err := strconv.Atoi(mtu); err == nil {
			mtuInt = n
		}
	}
	if mtuInt > 0 {
		if err := netlink.LinkSetMTU(link, mtuInt); err != nil {
			TeardownWG()
			return fmt.Errorf("failed to set MTU %d: %w", mtuInt, err)
		}
	}

	// Discover the default gateways.
	gw4, gw6 := wireguard.DefaultGateways()

	if gw4 != nil || gw6 != nil {
		wireguard.ApplyTurnIPsBypass(turnIPs, gw4, gw6)

		// Blacklist: более специфичные маршруты через прямой шлюз (обход туннеля).
		wireguard.AddKernelBypassRoutes(splitCfgDomains, gw4, gw6)
	}

	// Полный туннель: IPv4 /1 + IPv6 /1
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		_, dst, perr := net.ParseCIDR(cidr)
		if perr != nil {
			continue
		}
		if e := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst}); e != nil {
			log.Printf("[WARNING] failed to add route %s: %v", cidr, e)
		}
	}

	log.Printf("[*] Интерфейс %s поднят, IP=%s, MTU=%s", wgIface, addr, mtu)
	log.Printf("[*] Маршруты по умолчанию через %s настроены", wgIface)
	log.Printf("[*] TURN-IP обход настроен: %d адресов", len(turnIPs))
	if len(splitCfgDomains) > 0 {
		log.Printf("[*] Split tunnel обход: %d доменов", len(splitCfgDomains))
	}

	return nil
}

// parseWGConfig парсит WG конфиг и возвращает Address, MTU и wgtypes.Config.
func parseWGConfig(conf string) (string, string, wgtypes.Config, error) {
	var addr string
	var mtu string
	var cfg wgtypes.Config

	lines := strings.Split(conf, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Address") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				addr = strings.TrimSpace(parts[1])
			}
		}
		if strings.HasPrefix(trimmed, "MTU") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				mtu = strings.TrimSpace(parts[1])
			}
		}
		if strings.HasPrefix(trimmed, "PrivateKey") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				key, err := wgtypes.ParseKey(strings.TrimSpace(parts[1]))
				if err != nil {
					return "", "", cfg, fmt.Errorf("failed to parse private key: %w", err)
				}
				cfg.PrivateKey = &key
			}
		}
		if strings.HasPrefix(trimmed, "ListenPort") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				port, err := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err != nil {
					return "", "", cfg, fmt.Errorf("failed to parse listen port: %w", err)
				}
				cfg.ListenPort = &port
			}
		}
		if strings.HasPrefix(trimmed, "[Peer]") {
			peer := wgtypes.PeerConfig{}
			for j := i + 1; j < len(lines); j++ {
				pLine := strings.TrimSpace(lines[j])
				if pLine == "" || strings.HasPrefix(pLine, "[") {
					break
				}
				if strings.HasPrefix(pLine, "PublicKey") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						key, err := wgtypes.ParseKey(strings.TrimSpace(pParts[1]))
						if err != nil {
							return "", "", cfg, fmt.Errorf("failed to parse peer public key: %w", err)
						}
						peer.PublicKey = key
					}
				} else if strings.HasPrefix(pLine, "AllowedIPs") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						for _, ip := range strings.Split(strings.TrimSpace(pParts[1]), ",") {
							ip = strings.TrimSpace(ip)
							if ip == "" {
								continue
							}
							_, cidr, err := net.ParseCIDR(ip)
							if err != nil {
								return "", "", cfg, fmt.Errorf("failed to parse allowed IP %q: %w", ip, err)
							}
							peer.AllowedIPs = append(peer.AllowedIPs, *cidr)
						}
					}
				} else if strings.HasPrefix(pLine, "Endpoint") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						ep, err := net.ResolveUDPAddr("udp", strings.TrimSpace(pParts[1]))
						if err != nil {
							return "", "", cfg, fmt.Errorf("failed to parse endpoint %q: %w", strings.TrimSpace(pParts[1]), err)
						}
						peer.Endpoint = ep
					}
				} else if strings.HasPrefix(pLine, "PersistentKeepalive") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						sec, err := strconv.Atoi(strings.TrimSpace(pParts[1]))
						if err != nil {
							return "", "", cfg, fmt.Errorf("failed to parse persistent keepalive: %w", err)
						}
						d := time.Duration(sec) * time.Second
						peer.PersistentKeepaliveInterval = &d
					}
				}
			}
			cfg.Peers = append(cfg.Peers, peer)
		}
	}

	return addr, mtu, cfg, nil
}

// configureWgDevice применяет конфигурацию WireGuard через wgctrl.
func configureWgDevice(cfg *wgtypes.Config) error {
	w, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("failed to init wgctrl: %w", err)
	}
	defer w.Close()
	if err := w.ConfigureDevice(wgIface, *cfg); err != nil {
		return fmt.Errorf("failed to apply config: %w", err)
	}
	return nil
}

// TeardownWG удаляет WireGuard интерфейс и все маршруты.
func TeardownWG() error {
	teardownTunnelRoutes()
	link, err := netlink.LinkByName(wgIface)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}

// teardownTunnelRoutes удаляет маршруты туннеля.
func teardownTunnelRoutes() {
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		_, dst, _ := net.ParseCIDR(cidr)
		_ = netlink.RouteDel(&netlink.Route{Dst: dst})
	}
}

// parseIPNet парсит IP с маской (CIDR) или bare IP с /32 или /128.
func parseIPNet(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CIDR %q: %w", s, err)
		}
		return ipnet, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("некорректный IP %q", s)
	}
	var mask net.IPMask
	if ip.To4() != nil {
		mask = net.CIDRMask(32, 32)
	} else {
		mask = net.CIDRMask(128, 128)
	}
	return &net.IPNet{IP: ip, Mask: mask}, nil
}

// newSwitchProfileSignal creates a new switch profile signal.
func newSwitchProfileSignal() *switchProfileSignal {
	return &switchProfileSignal{ch: make(chan struct{})}
}

type switchProfileSignal struct {
	mu sync.Mutex
	ch chan struct{}
}

func (s *switchProfileSignal) get() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ch
}

func (s *switchProfileSignal) trigger() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.ch)
	s.ch = make(chan struct{})
}

func monitorSuspendResume(notifyCh chan<- bool, stopCh <-chan struct{}) {
	suspend.MonitorSuspendResume(notifyCh, stopCh)
}

// normalizeVKJoinHash извлекает хеш звонка из ссылки или возвращает как есть.
func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}
	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}
