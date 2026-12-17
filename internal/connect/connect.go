//go:build linux

package connect

import (
	"bufio"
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

	"github.com/qwdtt/qwdtt/internal/captcha"
	"github.com/qwdtt/qwdtt/internal/config"
	coreconfig "github.com/qwdtt/qwdtt/internal/core/config"
	corenet "github.com/qwdtt/qwdtt/internal/core/net"
	coreraw "github.com/qwdtt/qwdtt/internal/core/raw"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/notify"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/suspend"
	"github.com/qwdtt/qwdtt/internal/utils"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// ConnectParams contains all parameters for a connect operation.
type ConnectParams struct {
	ProfileName       string
	AutoSwitch        bool
	AutoStop          bool
	Workers           int
	MTU               int
	Hashes            string
	DNS               string
	CaptchaMode       string
	Mode              string
	SocksPort         int
	SocksUser         string
	SocksPass         string
	SocksBindAddr     bool
	SocksListen       string
	RawPort           string
	Transport         string
	LogFlag           bool
	BlackList         string
	BlackListFile     string
	AutoSwitchTimeout time.Duration
	GoClientBinary    string
	NoDTLS            bool
	ObfsMode          string
	VkAuthMode        string
	VkAnonPath        string
	VkCredsFile       string
	TeamsCacheFile    string
}

// ConnectResult is the outcome of a connect attempt.
type ConnectResult struct {
	Connected bool
	WasResume bool
	Fatal     bool
	Profile   string
	Mode      string
	Error     string
}

var (
	daemonMode        atomic.Value
	daemonBlRaw       atomic.Value
	daemonProfileName atomic.Value
)

// daemonStateWriter пишет снимки состояния демона: единственный писатель —
// процесс демона, читатели идут через daemon.ResolveState.
type daemonStateWriter struct {
	mu        sync.Mutex
	profile   string
	mode      string
	socksPort int
	seq       uint64
}

func (w *daemonStateWriter) write(phase daemon.DaemonPhase, current string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	st := daemon.DaemonState{
		PID:            os.Getpid(),
		Profile:        w.profile,
		Mode:           w.mode,
		Phase:          phase,
		CurrentProfile: current,
		SocksPort:      w.socksPort,
		Seq:            w.seq,
		UpdatedAt:      time.Now(),
	}
	if err := daemon.WriteState(st); err != nil {
		log.Printf("[WARNING] не удалось записать состояние демона: %v", err)
	}
}

var activeDaemonState atomic.Pointer[daemonStateWriter]

func writeDaemonState(phase daemon.DaemonPhase, current string) {
	if w := activeDaemonState.Load(); w != nil {
		w.write(phase, current)
	}
}

// autoswitchCurrentFromState — текущий подпрофиль autoswitch из снимка
// состояния (пишет этот же процесс-демон на running).
func autoswitchCurrentFromState() string {
	if res := daemon.ResolveState("autoswitch"); res.State != nil {
		return res.State.CurrentProfile
	}
	return ""
}

const wgIface = "wg-qwdtt"
const defaultListenPort = "9000"
const defaultWorkers = 9

// Connect runs the connect command logic.
func Connect(params ConnectParams, stdout io.Writer) (*ConnectResult, error) {
	if params.AutoSwitchTimeout == 0 {
		params.AutoSwitchTimeout = 120 * time.Second
	}
	if normalized, ok := coreconfig.NormalizeMode(params.Mode); ok {
		params.Mode = normalized
	}

	daemonProfile := params.ProfileName
	if daemonProfile == "" && params.AutoSwitch {
		daemonProfile = "autoswitch"
	}
	if daemonProfile == "" {
		return nil, errors.New("профиль не указан и не удалось определить")
	}

	if !params.AutoSwitch {
		if _, err := profile.LoadProfile(daemonProfile); err != nil {
			return nil, fmt.Errorf("профиль '%s' не найден: %w", daemonProfile, err)
		}
	}

	if params.AutoStop {
		if params.AutoSwitch && daemon.IsAutoSwitchDaemon() {
			fmt.Fprintln(stdout, "[*] Остановка авто-переключения...")
			if !daemon.KillByPidFile("autoswitch") {
				daemon.KillByPgrep("autoswitch")
			}
			daemon.RemoveState("autoswitch")
			fmt.Fprintln(stdout, "[OK] Авто-переключение остановлено")
			return &ConnectResult{Connected: false, Profile: "autoswitch"}, nil
		} else if !params.AutoSwitch && daemon.IsDaemonRunning(daemonProfile) {
			resolved := daemon.ResolveState(daemonProfile)
			fmt.Fprintf(stdout, "[*] Остановка профиля '%s'...\n", daemonProfile)
			if !daemon.KillByPidFile(daemonProfile) {
				fmt.Fprintln(stdout, "[*] Pid файл не найден, fallback на pgrep...")
				daemon.KillByPgrep(daemonProfile)
			}
			config.RemoveSplitCfg(daemonProfile)
			daemon.RemoveState(daemonProfile)
			// Демон уже завершён — выполняем kernel-cleanup, если он владел
			// kernel-режимом (или режим неизвестен у legacy-демона, но
			// интерфейс на месте), чтобы не оставлять висеть интерфейсы и
			// маршруты в случае, если демон был убит жёстко (SIGKILL).
			kernelMode := resolved.State != nil && (resolved.State.Mode == "tun" || resolved.State.Mode == "raw")
			wgActive := wireguard.IsKernelInterfaceActive()
			rawActive := wireguard.RawIfaceActive()
			if kernelMode || (resolved.State == nil && (wgActive || rawActive)) {
				_ = wireguard.TeardownWG()
				coreraw.TeardownRawTUN()
				wireguard.TeardownTunnelRoutes()
				switch {
				case rawActive:
					fmt.Fprintln(stdout, "[OK] Raw TUN очищен")
				case wgActive:
					fmt.Fprintln(stdout, "[OK] WireGuard конфиг удалён")
				}
			}
			// Уведомление об отключении отправляет сам демон при обработке
			// stopCh (NotifyDisconnectedSync, ограничение 1s) — здесь дубль
			// не нужен и только добавлял до 2s к отключению.
			fmt.Fprintf(stdout, "[OK] Профиль '%s' остановлен\n", daemonProfile)
			return &ConnectResult{Connected: false, Profile: daemonProfile}, nil
		}
	}

	if params.AutoSwitch {
		if daemon.IsDaemonRunning("autoswitch") {
			msg := "Авто-переключение уже запущено"
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError("autoswitch", msg)
			return nil, errors.New(msg)
		}
	} else {
		if daemon.IsDaemonRunning(daemonProfile) {
			msg := fmt.Sprintf("Профиль '%s' уже запущен", daemonProfile)
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError(params.ProfileName, msg)
			return nil, errors.New(msg)
		}
	}

	// Быстрый отказ, если kernel-режим уже занят другим демоном. Это только
	// консультативная проверка: авторитетный арбитр — kernel-lock в демоне.
	if params.Mode == "tun" || params.Mode == "raw" {
		for name, d := range wireguard.GetRunningProfileDetails() {
			if name == "autoswitch" && params.AutoSwitch {
				continue
			}
			if d.Mode == "tun" || d.Mode == "raw" {
				msg := fmt.Sprintf("Уже запущен kernel-демон '%s' в режиме %s", name, d.Mode)
				log.Printf("[ERROR] %s", msg)
				notify.NotifyError(params.ProfileName, msg)
				return nil, errors.New(msg)
			}
		}
	} else if params.Mode == "socks" && !params.AutoSwitch {
		if isSocksPortInUse(params.SocksPort) {
			msg := fmt.Sprintf("Порт SOCKS5 %d уже используется", params.SocksPort)
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError(params.ProfileName, msg)
			return nil, errors.New(msg)
		}
	}

	checkTunRawCapabilities(params.Mode)

	if params.BlackListFile != "" {
		expanded, err := utils.ExpandPath(params.BlackListFile)
		if err != nil {
			return nil, err
		}
		if abs, err := filepath.Abs(expanded); err == nil {
			params.BlackListFile = abs
		} else {
			params.BlackListFile = expanded
		}
	}

	var splitCfg *wireguardSplitConfig
	if params.BlackList != "" || params.BlackListFile != "" {
		blDomains := wireguard.SplitDomains(params.BlackList)
		if params.BlackListFile != "" {
			fileDomains, err := wireguard.LoadBypassRoutesFile(params.BlackListFile)
			if err != nil {
				return nil, fmt.Errorf("не удалось загрузить файл обхода: %w", err)
			}
			blDomains = append(blDomains, fileDomains...)
		}
		splitCfg = &wireguardSplitConfig{
			Mode:    params.Mode,
			Domains: blDomains,
			RawBl:   params.BlackList,
			RawFile: params.BlackListFile,
		}
	}

	dm := daemon.NewDaemonManager(daemonProfile, params.AutoSwitch)
	_, isChild, err := dm.Start()
	if err != nil {
		return nil, fmt.Errorf("ошибка демонизации: %w", err)
	}

	if !isChild {
		sockPath := daemon.SocketPath(dm.DaemonProfileName())
		logFile := daemon.LogFilePath(dm.DaemonProfileName())

		fmt.Fprintf(stdout, "[*] Подключение к профилю '%s' запущено в фоновом режиме (PID file: %s)\n", daemonProfile, daemon.PidFilePath(dm.DaemonProfileName()))

		if params.LogFlag {
			fmt.Fprintln(stdout, "[*] Вывод лога в реальном времени (Ctrl+C для выхода)")
			go tailLogFile(logFile)
			termCh := make(chan os.Signal, 1)
			signal.Notify(termCh, syscall.SIGINT, syscall.SIGTERM)
			<-termCh
			fmt.Fprintln(stdout, "\n[*] Остановка лога...")
			return &ConnectResult{Connected: false, Profile: daemonProfile, Mode: params.Mode}, nil
		}

		stopCh := make(chan struct{})
		defer close(stopCh)
		go captcha.ForwardStdinToSocket(sockPath, stopCh)

		sockTimeout := 3 * time.Second
		if params.AutoSwitch {
			sockTimeout = 15 * time.Second
		} else {
			sockTimeout = 10 * time.Second
		}
		if err := waitForSocket(sockPath, sockTimeout); err != nil {
			log.Printf("[WARNING] Демон запущен, но сокет недоступен: %v", err)
		}

		return &ConnectResult{Connected: false, Profile: daemonProfile, Mode: params.Mode}, nil
	}

	// Child (daemon) process
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stopDaemon := func() { stopOnce.Do(func() { close(stopCh) }) }
	// Единожды: уведомление "отключено" при остановке демона. Гарантирует,
	// что спонтанный разрыв (events closed / workers_completed) и последующий
	// выход по stopCh не дадут два уведомления подряд. Отправляется
	// синхронно (лимит 1s): демон завершается сразу после уведомления.
	var stopNotified atomic.Bool
	notifyStopped := func() {
		if !stopNotified.Swap(true) {
			notify.NotifyDisconnectedSync(dm.DaemonProfileName(), params.Mode)
		}
	}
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
				// sync.Once: повторный SIGINT/SIGTERM не должен
				// паниковать на close уже закрытого канала.
				stopDaemon()
			}
		}
	}()

	daemonMode.Store(params.Mode)
	daemonBlRaw.Store(params.BlackList)
	daemonProfileName.Store(dm.DaemonProfileName())

	daemonName := dm.DaemonProfileName()
	// Kernel-lock: ровно один демон владеет tun/raw сетью (включая
	// autoswitch в этих режимах). Socks-параллельность не ограничивается.
	if params.Mode == "tun" || params.Mode == "raw" {
		release, acquired, err := daemon.AcquireKernelLock()
		if err != nil {
			log.Printf("[ERROR] kernel lock: %v", err)
			daemon.CleanupPidFile(daemonName)
			return nil, fmt.Errorf("kernel lock: %w", err)
		}
		if !acquired {
			msg := "kernel-режим (tun/raw) уже занят другим демоном"
			log.Printf("[ERROR] %s", msg)
			notify.NotifyError(daemonName, msg)
			daemon.CleanupPidFile(daemonName)
			return nil, errors.New(msg)
		}
		defer release()
	}
	// Лог обрекаем только после взятия лока: отклонённый второй демон
	// не должен затирать лог живого.
	_ = os.Truncate(daemon.LogFilePath(daemonName), 0)

	stateWriter := &daemonStateWriter{profile: daemonName, mode: params.Mode, socksPort: params.SocksPort}
	activeDaemonState.Store(stateWriter)
	defer daemon.RemoveState(daemonName)
	stateWriter.write(daemon.PhaseStarting, "")

	cs := captcha.NewCaptchaSocket(dm.DaemonProfileName())
	cs.SetStatus(params.Mode, params.SocksPort)
	cs.SetBlReloadHandler(handleBlReloadConnect)
	if err := cs.Start(); err != nil {
		// Сокет — control plane демона: занят живым демоном, продолжать нельзя.
		log.Printf("[ERROR] Не удалось запустить socket для капчи: %v", err)
		daemon.CleanupPidFile(daemonName)
		return nil, fmt.Errorf("socket: %w", err)
	}
	defer cs.Stop()
	defer dm.Release()

	var profiles []string
	if !params.AutoSwitch {
		if params.ProfileName == "" {
			return nil, errors.New("профиль не указан")
		}
		profiles = []string{params.ProfileName}
	}

	lastAttemptByDeviceID := make(map[string]time.Time)
	const minRetryInterval = 5 * time.Second
	const nextAttemptPause = 2 * time.Second

	// profilesAttempted — сколько профилей демон уже пытался подключить:
	// переход между кругами идёт через те же механизмы (лог, пауза,
	// deviceID-троттлинг), что и между профилями внутри круга.
	profilesAttempted := 0
	lastProfile := params.ProfileName

	// Autoswitch пересобирает список профилей на каждый круг, чтобы на
	// ходу подхватывать enable/disable, смену priority и новые профили.
	firstRound := true
	for {
		if params.AutoSwitch {
			profiles = buildAutoswitchProfiles(params.ProfileName, params.Mode)
			if len(profiles) == 0 {
				if firstRound {
					return nil, errors.New("нет доступных профилей")
				}
				log.Println("[!] Нет доступных enabled профилей, повтор через 5 секунд...")
				if !waitAttemptPause(stopCh, 5*time.Second) {
					writeDaemonState(daemon.PhaseStopping, "")
					notifyStopped()
					return &ConnectResult{Connected: false, Profile: params.ProfileName, Mode: params.Mode}, nil
				}
				continue
			}
			firstRound = false
		}
		for idx, currentProfile := range profiles {
			select {
			case <-stopCh:
				writeDaemonState(daemon.PhaseStopping, "")
				notifyStopped()
				return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
			default:
			}

			if params.AutoSwitch && profilesAttempted > 0 {
				prof, err := profile.LoadProfile(currentProfile)
				if err == nil && prof.DeviceID != "" {
					if lastAttempt, exists := lastAttemptByDeviceID[prof.DeviceID]; exists {
						elapsed := time.Since(lastAttempt)
						if elapsed < minRetryInterval {
							waitTime := minRetryInterval - elapsed
							log.Printf("[*] Device ID %s использовался недавно, ждем %d секунд...",
								shortDeviceID(prof.DeviceID)+"...", int(waitTime.Seconds()))
							select {
							case <-time.After(waitTime):
							case <-stopCh:
								notifyStopped()
								return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
							}
						}
					}
				}
			}

			if profilesAttempted > 0 {
				log.Printf("\n[*] Переключение на профиль '%s'...", currentProfile)
			}
			profilesAttempted++
			lastProfile = currentProfile

			for {
				if params.AutoSwitch {
					prof, err := profile.LoadProfile(currentProfile)
					if err == nil && prof.DeviceID != "" {
						lastAttemptByDeviceID[prof.DeviceID] = time.Now()
					}
				}

				connected, wasResume, _ := tryConnectProfile(
					currentProfile,
					params.Workers, params.MTU, params.Hashes, params.DNS, params.CaptchaMode,
					params.AutoSwitch, params.Mode, params.SocksPort, params.SocksUser, params.SocksPass,
					params.SocksBindAddr, params.SocksListen, params.Transport, params.RawPort,
					params.AutoSwitchTimeout,
					sigCh, stopCh, cs.SolveChan(), sw.get(),
					splitCfg,
					notifyStopped,
					cs,
					stdout,
					params.GoClientBinary,
					params.NoDTLS,
					params.ObfsMode,
					params.VkAuthMode,
					params.VkAnonPath,
					params.VkCredsFile,
					params.TeamsCacheFile,
				)
				if connected {
					return &ConnectResult{Connected: true, Profile: currentProfile, Mode: params.Mode}, nil
				}

				select {
				case <-stopCh:
					notifyStopped()
					return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
				default:
				}

				if wasResume {
					log.Printf("[*] Переподключение к профилю '%s' после resume...", currentProfile)
					if !waitAttemptPause(stopCh, nextAttemptPause) {
						writeDaemonState(daemon.PhaseStopping, "")
						notifyStopped()
						return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
					}
					continue
				}

				break
			}

			if idx < len(profiles)-1 {
				log.Printf("[!] Профиль '%s' не работает, пробуем следующий...", currentProfile)
				if !waitAttemptPause(stopCh, nextAttemptPause) {
					writeDaemonState(daemon.PhaseStopping, "")
					notifyStopped()
					return &ConnectResult{Connected: false, Profile: currentProfile, Mode: params.Mode}, nil
				}
			}
		}

		if !params.AutoSwitch {
			log.Println("[!] Профиль не работает")
			return &ConnectResult{Connected: false, Profile: params.ProfileName, Mode: params.Mode}, nil
		}

		// Граница круга — такой же переход к следующему профилю, как внутри
		// круга: та же строка лога, та же пауза, тот же троттлинг на
		// следующей попытке (profilesAttempted > 0). Список при этом
		// пересобирается в начале круга.
		log.Printf("[!] Профиль '%s' не работает, пробуем следующий...", lastProfile)
		if !waitAttemptPause(stopCh, nextAttemptPause) {
			writeDaemonState(daemon.PhaseStopping, "")
			notifyStopped()
			return &ConnectResult{Connected: false, Profile: lastProfile, Mode: params.Mode}, nil
		}
	}
}

type wireguardSplitConfig struct {
	Mode    string
	Domains []string
	RawBl   string
	RawFile string
}

// waitForRawConf ждёт появления RAWCONF в хранилище адаптера (или конца
// попытки/демона). Возвращает false, если ожидание прервано.
func waitForRawConf(attemptDone, stopCh <-chan struct{}, get func() string) bool {
	for {
		if strings.HasPrefix(get(), "RAWCONF:") {
			return true
		}
		select {
		case <-attemptDone:
			return false
		case <-stopCh:
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// rawTunOnce сериализует доставку TUN fd в go_client и применение
// RAWCONF-конфига между event-driven путём (config_received) и
// proactive-страховкой. go_client принимает fd ровно один раз:
// recvTunFD закрывает listener после первого соединения, поэтому
// вторая отправка всегда падает на закрытый сокет.
type rawTunOnce struct {
	mu        sync.Mutex
	delivered bool
	applied   bool
}

// sendOnce вызывает send не более одного раза при успехе; при ошибке
// допускает повтор следующей стороной. Возвращает true, если отправка
// выполнена именно этим вызывающим.
func (r *rawTunOnce) sendOnce(send func() error) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.delivered {
		return false, nil
	}
	if err := send(); err != nil {
		return false, err
	}
	r.delivered = true
	return true, nil
}

// applyOnce аналогично sendOnce применяет RAWCONF ровно один раз при успехе.
func (r *rawTunOnce) applyOnce(apply func() error) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.applied {
		return false, nil
	}
	if err := apply(); err != nil {
		return false, err
	}
	r.applied = true
	return true, nil
}

// effectiveRawMTU выбирает MTU для raw-интерфейса: явный override
// пользователя (mtu > 0, флаг -mtu) побеждает серверный MTU из RAWCONF;
// при override <= 0 используется серверный.
func effectiveRawMTU(serverMTU, override int) int {
	if override > 0 {
		return override
	}
	return serverMTU
}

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
	transport string,
	rawPort string,
	autoSwitchTimeout time.Duration,
	sigCh chan os.Signal,
	stopCh chan struct{},
	captchaCh <-chan string,
	switchProfileCh chan struct{},
	splitCfg *wireguardSplitConfig,
	notifyStopped func(),
	cs *captcha.CaptchaSocket,
	stdout io.Writer,
	goClientBinary string,
	noDTLS bool,
	obfMode string,
	vkAuthMode string,
	vkAnonPath string,
	vkCredsFile string,
	teamsCacheFile string,
) (connected bool, wasResume bool, fatal bool) {
	defer config.RemoveSplitCfg(profileName)

	// Новая попытка: снимок Connecting без current (предыдущий профиль
	// больше не числится активным, пока этот не подтвердится).
	writeDaemonState(daemon.PhaseConnecting, "")

	// Clean up PID file if connection fails. В autoswitch pidfile не
	// трогаем: демон живёт через все попытки, файл нужен ls/sw на
	// протяжении всей его жизни (снимает dm.Release() при выходе).
	daemonProfile := daemonProfileName.Load().(string)
	pidCleaned := false
	defer func() {
		if !pidCleaned && daemonProfile != "" && !autoSwitch {
			daemon.CleanupPidFile(daemonProfile)
		}
	}()

	prof, err := profile.LoadProfile(profileName)
	if err != nil {
		notify.NotifyError(profileName, "Ошибка загрузки профиля")
		log.Printf("[ERROR] Ошибка загрузки профиля '%s': %v", profileName, err)
		return false, false, false
	}

	deviceID := prof.DeviceID
	if deviceID == "" {
		deviceID = config.GetOrCreateDeviceID()
	}

	if hashesOverride != "" {
		prof.Hashes = nil
		for _, h := range strings.Split(hashesOverride, ",") {
			h = normalizeVKJoinHash(h)
			if h != "" {
				prof.Hashes = append(prof.Hashes, h)
			}
		}
	}

	// CLI -workers не задан (0) — берём значение из профиля.
	if workers <= 0 {
		workers = prof.Workers
	}

	// Округление количества воркеров до кратного 9
	if workers < defaultWorkers {
		workers = defaultWorkers
	}
	workers = (workers / defaultWorkers) * defaultWorkers

	log.Printf("[КЛИЕНТ] Подключение к профилю '%s'...", profileName)
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Peer: %s", prof.PeerAddr)
	log.Printf("[КЛИЕНТ] Workers: %d", workers)
	if mode == "socks" {
		log.Printf("[КЛИЕНТ] Mode: SOCKS5 on port %d", socksPort)
	} else if mode == "raw" {
		log.Printf("[КЛИЕНТ] Mode: raw IP (no WireGuard)")
	}
	log.Println("[КЛИЕНТ] ══════════════════════════════════════════════════")

	// Build go_client config
	cfg := coreconfig.Config{
		PeerAddr:           prof.PeerAddr,
		Password:           prof.Password,
		Hashes:             prof.Hashes,
		Listen:             prof.Listen,
		TurnHosts:          prof.TurnHosts,
		TurnPort:           prof.TurnPort,
		DeviceID:           deviceID,
		Workers:            workers,
		CaptchaMode:        captchaMode,
		MTU:                mtu,
		DNS:                dnsArg,
		Mode:               mode,
		SocksPort:          socksPort,
		SocksUser:          socksUser,
		SocksPass:          socksPass,
		RawMode:            mode == "raw",
		RawPort:            rawPort,
		Transport:          transport,
		VkAuthMode:         prof.VkAuthMode,
		GoClientBinaryPath: goClientBinary,
		NoDTLS:             noDTLS,
		ObfsMode:           obfMode,
		VkAnonPath:         vkAnonPath,
		VkCredsFile:        vkCredsFile,
		TeamsCacheFile:     teamsCacheFile,
	}

	// CLI-флаги VK-авторизации перекрывают значения из профиля
	if vkAuthMode != "" {
		cfg.VkAuthMode = vkAuthMode
	}

	var socksKernelRoutes []string
	if mode == "socks" {
		cfg.Listen = "127.0.0.1:0"
		// Parent-side SOCKS5 frontend on the user-facing address/port;
		// the goclient child serves SOCKS on an internal loopback port
		// without auth and is dialed by the frontend for tunneled traffic.
		userBind := "127.0.0.1"
		if pubFlag {
			userBind = "0.0.0.0"
		} else if socksListenAddr != "" {
			userBind = socksListenAddr
		}
		internalPort, ferr := freeLoopbackPort()
		if ferr != nil {
			log.Printf("[ERROR] SOCKS frontend: %v", ferr)
			return false, false, false
		}
		cfg.SocksPort = internalPort
		cfg.SocksBindAddr = "127.0.0.1"
		cfg.SocksUser = ""
		cfg.SocksPass = ""

		var feDomains []string
		if splitCfg != nil {
			feDomains = splitCfg.Domains
		}
		feIPv4, feIPv6, _ := wireguard.ResolveDomainIPs(feDomains)
		feIPs := append(append([]string{}, feIPv4...), feIPv6...)
		frontend, ferr := startSocksFrontend(userBind, socksPort, socksUser, socksPass, net.JoinHostPort("127.0.0.1", strconv.Itoa(internalPort)), feDomains, feIPs, dnsServersForArg(dnsArg))
		if ferr != nil {
			fmt.Fprintln(stdout, "[ERROR] SOCKS frontend:", ferr)
			notify.NotifyError(profileName, "Ошибка запуска SOCKS")
			log.Printf("[ERROR] SOCKS frontend: %v", ferr)
			return false, false, false
		}
		activeSocksFrontend.Store(frontend)
		if cs != nil {
			cs.SetRouter(frontend.Router())
		}
		// When a kernel interface (wg-qwdtt/raw) is already active in a
		// parallel daemon, its /1 routes would capture the frontend's
		// direct-dial connections; install kernel bypass routes for our
		// own domains up-front (same as the old socks-start behavior).
		if len(feDomains) > 0 && (wireguard.IsKernelInterfaceActive() || wireguard.RawIfaceActive()) {
			kgw4, kgw6 := wireguard.DefaultGatewayRoutes()
			socksKernelRoutes = wireguard.AddKernelBypassRoutes(feDomains, kgw4, kgw6)
		}
		defer func() {
			wireguard.ClearKernelBypassRoutes()
			frontend.Stop()
			activeSocksFrontend.CompareAndSwap(frontend, nil)
			if cs != nil {
				cs.SetRouter(corenet.NewRouter(nil, nil))
			}
		}()
		log.Printf("[КЛИЕНТ] SOCKS frontend на %s:%d, внутренний loopback-порт %d", userBind, socksPort, internalPort)
	} else if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:" + defaultListenPort
	}

	if mode == "tun" || mode == "raw" {
		// DNS interceptor for subdomain-aware kernel bypass: installs
		// dynamic routes from DNS answers for bypass-suffix domains.
		// Deferred stop also covers lazy starts from BL_RELOAD.
		defer stopDNSInterceptor()
		var dnsDomains []string
		var dnsBlRaw, dnsBlFile string
		var dnsApplied []string
		if splitCfg != nil {
			dnsDomains = splitCfg.Domains
			dnsBlRaw = splitCfg.RawBl
			dnsBlFile = splitCfg.RawFile
			dnsApplied = splitCfg.Domains
		}
		maybeStartDNSInterceptor(dnsDomains, mode, dnsBlRaw, dnsBlFile, dnsApplied)
	}

	c, err := coreconfig.New(cfg)
	if err != nil {
		fmt.Fprintln(stdout, "[ERROR] Ошибка запуска ядра:", err)
		notify.NotifyError(profileName, "Ошибка запуска")
		log.Printf("[ERROR] Ошибка запуска: %v", err)
		return false, false, false
	}

	log.Printf("[КЛИЕНТ] Ядро создано, go_client=%s", goClientBinary)
	fmt.Fprintln(stdout, "[*] Запуск go_client подпроцесса...")

	events, err := c.Start()
	if err != nil {
		fmt.Fprintln(stdout, "[ERROR] Ошибка старта ядра:", err)
		notify.NotifyError(profileName, "Ошибка запуска")
		log.Printf("[ERROR] Ошибка запуска: %v", err)
		return false, false, false
	}
	// Гарантированно останавливаем ребёнка на любом выходе попытки:
	// без этого disconnected/workers_completed оставляли живой процесс
	// и открытый TUN-fd, и следующий New() умирал на TUNSETIFF busy.
	// Core.Stop идемпотентен, явные вызовы ниже безвредны.
	defer c.Stop()

	log.Printf("[КЛИЕНТ] Ядро запущено, событий канал=%p", events)
	fmt.Fprintln(stdout, "[OK] Ядро запущено, ожидание событий...")

	var bypassDomains []string
	if splitCfg != nil && len(splitCfg.Domains) > 0 {
		bypassDomains = splitCfg.Domains
	}
	// Kernel profiles enrich their bypass list with domains from
	// already-running socks profiles (via read-only GET_BL), so direct
	// socks traffic is not captured by the kernel tunnel.
	if mode == "tun" || mode == "raw" {
		bypassDomains = wireguard.MergeBypassDomains(bypassDomains, wireguard.FetchActiveSocksBypassDomains(profileName))
	}

	var timeout *time.Timer
	if autoSwitch {
		timeout = time.NewTimer(autoSwitchTimeout)
		defer timeout.Stop()
	}

	// В raw-режиме go_client получает RAWCONF и блокируется на recvTunFD(),
	// ожидая TUN fd через unix-сокет. Обычно это инициируется событием
	// config_received из адаптера, но если событие теряется, подстраховываемся
	// proactive-отправкой через 5 секунд. Доставка fd и применение конфига
	// идут через rawTunOnce, чтобы оба пути не дублировали друг друга:
	// повторный SendTunFD падает на закрытый listener ребёнка, а повторный
	// ApplyRawTUNConfig пересоздаёт интерфейс под живым TUN fd.
	delivery := &rawTunOnce{}
	sendTunFdOnce := func() (bool, error) {
		return delivery.sendOnce(func() error {
			tunFd := c.GetRawTunFD()
			if tunFd == nil {
				return errors.New("TUN fd не создан")
			}
			return c.SendTunFD(tunFd)
		})
	}
	applyRawOnce := func(ip, dnsCSV string, serverMTU int, turnIPs []string) (bool, error) {
		return delivery.applyOnce(func() error {
			tunFd := c.GetRawTunFD()
			if tunFd == nil {
				return errors.New("TUN fd не создан")
			}
			return c.ApplyRawTUNConfig(ip, dnsCSV, effectiveRawMTU(serverMTU, mtu), turnIPs, bypassDomains, tunFd)
		})
	}
	attemptDone := make(chan struct{})
	defer close(attemptDone)
	if mode == "raw" {
		go func() {
			// Слушатель ребёнка (recvTunFD) появляется только после RAWCONF:
			// слепой dial до этого гарантированно ловит ECONNREFUSED и
			// шумит ложной ошибкой при медленном хендшейке.
			if !waitForRawConf(attemptDone, stopCh, c.GetRawConf) {
				return
			}
			sentNow, err := sendTunFdOnce()
			if err != nil {
				log.Printf("[CORE] Proactive SendTunFD не удался: %v", err)
				return
			}
			if sentNow {
				log.Printf("[CORE] Proactive SendTunFD: event-driven path не сработал, пробуем явно")
			}
			// Пробуем применить RAWCONF даже если событие не дошло
			conf := c.GetRawConf()
			if !strings.HasPrefix(conf, "RAWCONF:") {
				return
			}
			parts := strings.Split(strings.TrimPrefix(conf, "RAWCONF:"), "|")
			if len(parts) != 3 {
				return
			}
			ip, dnsCSV := parts[0], parts[1]
			serverMTU := 1280
			if n, err := strconv.Atoi(parts[2]); err == nil && n > 0 {
				serverMTU = n
			}
			applied, err := applyRawOnce(ip, dnsCSV, serverMTU, c.GetTurnIPs())
			if err != nil {
				log.Printf("[CORE] Proactive ApplyRawTUNConfig не удался: %v", err)
				return
			}
			if applied {
				log.Printf("[CORE] Proactive ApplyRawTUNConfig успешно, IP=%s, MTU=%d", ip, effectiveRawMTU(serverMTU, mtu))
				c.EmitRunning()
				if timeout != nil {
					timeout.Stop()
				}
			}
		}()
	}

	suspendCh := make(chan bool, 1)
	suspendStopCh := make(chan struct{})
	defer close(suspendStopCh)
	go monitorSuspendResume(suspendCh, suspendStopCh)

	if autoSwitch {
		timeout = time.NewTimer(autoSwitchTimeout)
		defer timeout.Stop()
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
			return false, false, false
		case <-stopCh:
			c.Stop()
			// Уведомление об отключении отправляет внешний цикл демона
			// при выходе по stopCh (notifyStopped, идемпотентно).
			return false, false, false
		case <-switchProfileCh:
			log.Printf("[*] Принудительное переключение с профиля '%s'...", profileName)
			c.Stop()
			return false, false, false
		case ev, ok := <-events:
			if !ok {
				// go_client умер спонтанно; демон сейчас завершится.
				// notifyStopped идемпотентен: если одновременно пришёл
				// stopCh, второго уведомления не будет.
				notifyStopped()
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
						pidCleaned = true
						log.Println("[OK] Туннель активен")
					}
					writeDaemonState(daemon.PhaseRunning, profileName)
				case "disconnected":
					log.Println("[*] Отключено")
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
					return false, false, false
				} else if strings.Contains(ev.Message, "WRAP_AUTH_TIMEOUT") {
					log.Printf("[!] %s", ev.Message)
					log.Printf("[!] Подсказка: попробуйте добавить флаг -notls (прямой режим без DTLS)")
					log.Printf("[!] Или проверьте, что сервер поддерживает DTLS рукопожатие на указанном порту")
					c.Stop()
					return false, false, false
				} else {
					fmt.Println(ev.Message)
				}
			case coreconfig.EventError:
				if strings.Contains(ev.Message, "WRAP_AUTH_TIMEOUT") {
					log.Printf("[ERROR] %s", ev.Message)
					log.Printf("[!] Подсказка: попробуйте добавить флаг -notls (прямой режим без DTLS)")
					log.Printf("[!] Или проверьте, что сервер поддерживает DTLS рукопожатие на указанном порту")
				} else {
					log.Printf("[ERROR] %s", ev.Message)
				}
			case coreconfig.EventEvent:
				log.Printf("[CONNECT] EventEvent: name=%s data=%q", ev.Name, ev.Data)
				if ev.Name == "captcha_required" {
					parts := strings.Split(ev.Data, "|")
					if len(parts) >= 1 {
						log.Printf("[!] Captcha required (mode: %s)", parts[0])
					}
				} else if ev.Name == "vk_auth_required" {
					log.Printf("[!] VK account auth required for hash: %s", ev.Data)
					// External app needs to inject TURN creds via c.InjectTurnCreds()
				} else if ev.Name == "config_received" && ev.Data != "" {
					log.Printf("[CONNECT] config_received: data=%q", ev.Data)
					if strings.HasPrefix(ev.Data, "RAWCONF:") {
						parts := strings.Split(strings.TrimPrefix(ev.Data, "RAWCONF:"), "|")
						if len(parts) == 3 {
							ip, dnsCSV := parts[0], parts[1]
							serverMTU := 1280
							if n, err := strconv.Atoi(parts[2]); err == nil && n > 0 {
								serverMTU = n
							}
							turnIPs := c.GetTurnIPs()

							// TUN fd уже создан в New() и отправлен в go_client через SendTunFD
							tunFd := c.GetRawTunFD()
							if tunFd == nil {
								notify.NotifyError(profileName, "TUN fd не создан")
								log.Printf("[ERROR] TUN fd is nil")
								continue
							}
							log.Printf("[CORE] Используем существующий TUN fd")

							// Отправляем TUN fd в go_client через unix сокет (SCM_RIGHTS)
							// go_client ждёт fd через recvTunFD() после получения RAWCONF
							// (Номер fd в логах не печатаем: os.File.Fd() переводит
							// pollable fd в blocking-режим у обеих копий дескриптора.)
							log.Printf("[CONNECT] Calling SendTunFD")
							sentNow, err := sendTunFdOnce()
							if err != nil {
								notify.NotifyError(profileName, "Не удалось передать TUN fd в go_client")
								log.Printf("[ERROR] Не удалось отправить TUN fd: %v", err)
								continue
							}
							if sentNow {
								log.Printf("[CORE] TUN fd отправлен в go_client")
							} else {
								log.Printf("[CORE] TUN fd уже отправлен proactive-путём")
							}

							// Даже если fd доставил proactive-путь, конфиг применяем здесь:
							// applyRawOnce идемпотентна и применит его только если
							// proactive-путь этого ещё не сделал. Финальную проверку,
							// split-cfg и уведомление ниже выполняем в любом случае.
							applied, err := applyRawOnce(ip, dnsCSV, serverMTU, turnIPs)
							if err != nil {
								notify.NotifyError(profileName, "Не удалось настроить raw TUN интерфейс")
								log.Printf("[ERROR] Не удалось настроить raw TUN: %v", err)
								continue
							}
							if applied {
								log.Printf("[OK] Raw TUN интерфейс настроен, IP=%s, MTU=%d", ip, effectiveRawMTU(serverMTU, mtu))
								log.Println("[OK] Туннель активен")
								c.EmitRunning()
							} else {
								log.Printf("[CORE] Raw TUN уже настроен proactive-путём, продолжаем финальную проверку")
							}

							time.Sleep(2 * time.Second)
							if err := testRawConnectivity(); err != nil {
								notify.NotifyError(profileName, "Туннель не работает")
								log.Printf("[ERROR] Туннель не работает: %v", err)
								c.Stop()
								return false, false, false
							}
							log.Println("[OK] Туннель работает корректно")
							log.Println("[*] Весь трафик теперь идет через VPN")

							if splitCfg != nil {
								_ = config.WriteSplitCfg(profileName, splitCfg.RawBl, splitCfg.RawFile, splitCfg.Domains, wireguard.SplitRoutes())
							}

							notify.NotifyConnected(profileName, mode, int32(workers))

							if timeout != nil {
								timeout.Stop()
							}
						}
					} else if mode == "socks" {
						// SOCKS mode: go_client serves SOCKS on the internal
						// loopback port; the parent frontend (started above)
						// is the user-facing entry point with bypass routing.
						log.Println("[OK] Туннель активен (SOCKS5 режим)")
						c.EmitRunning()
						if splitCfg != nil {
							_ = config.WriteSplitCfg(profileName, splitCfg.RawBl, splitCfg.RawFile, splitCfg.Domains, socksKernelRoutes)
						}
						notify.NotifyConnected(profileName, mode, int32(workers))
						if timeout != nil {
							timeout.Stop()
						}
					} else if mode == "tun" {
						// Apply WireGuard config
						turnIPs := c.GetTurnIPs()
						if err := c.ApplyWireGuardConfig(ev.Data, turnIPs, bypassDomains); err != nil {
							notify.NotifyError(profileName, "Ошибка настройки WireGuard")
							log.Printf("[ERROR] Ошибка настройки WireGuard: %v", err)
							continue
						}
						log.Println("[OK] Туннель активен")
						c.EmitRunning()

						if splitCfg != nil {
							_ = config.WriteSplitCfg(profileName, splitCfg.RawBl, splitCfg.RawFile, splitCfg.Domains, wireguard.SplitRoutes())
						}

						notify.NotifyConnected(profileName, mode, int32(workers))

						if timeout != nil {
							timeout.Stop()
						}
					} else {
						// Raw mode without WireGuard config
						log.Println("[OK] Туннель активен")
						c.EmitRunning()
					}
				} else if ev.Name == "workers_completed" {
					log.Println("[*] All workers completed")
					notifyStopped()
					return false, false, false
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
			// Демон продолжает работать (reconnect после resume),
			// поэтому async-уведомление безопасно и не тормозит
			// переподключение.
			notify.NotifyDisconnected(profileName, mode)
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

// waitAttemptPause — общая пауза между попытками: и между профилями
// внутри круга, и на границе кругов, и перед resume-повтором. Прерывается
// остановкой демона; false означает «демон останавливается».
func waitAttemptPause(stopCh <-chan struct{}, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-stopCh:
		return false
	}
}

func shortDeviceID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// buildAutoswitchProfiles собирает очередь autoswitch на очередной круг:
// только enabled, по приоритету (см. profile.ListEnabledByPriority).
// Явный стартовый профиль идёт первым, даже если он отключён; в socks-
// режиме отдельно запущенные профили по-прежнему исключаются.
func buildAutoswitchProfiles(startProfile, mode string) []string {
	profiles := profile.ListEnabledByPriority()

	startEnabled := false
	for _, p := range profiles {
		if p == startProfile {
			startEnabled = true
			break
		}
	}

	if mode == "socks" {
		filtered := profiles[:0]
		for _, p := range profiles {
			if !daemon.IsDaemonRunning(p) {
				filtered = append(filtered, p)
			}
		}
		profiles = filtered
	}

	if startProfile == "" {
		return profiles
	}
	if pinned, ok := pinProfileFirst(profiles, startProfile); ok {
		return pinned
	}
	if !startEnabled {
		// Отключён (нет в enabled-списке), но существует на диске: явный
		// запрос пользователя важнее disable. Если же профиль был
		// enabled, но отфильтрован выше как уже запущенный (socks),
		// насильно его не возвращаем.
		if _, err := os.Stat(profile.ProfilePath(startProfile)); err == nil {
			return append([]string{startProfile}, profiles...)
		}
	}
	return profiles
}

func pinProfileFirst(profiles []string, name string) ([]string, bool) {
	for i, p := range profiles {
		if p == name {
			return append([]string{p}, append(profiles[:i], profiles[i+1:]...)...), true
		}
	}
	return profiles, false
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
			if caps&(1<<12) != 0 {
				return
			}
		}
	}
	log.Printf("[ERROR] для режима %s требуется cap_net_admin", mode)
	log.Println("'sudo setcap cap_net_admin+eip qwdtt' бинарнику")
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

// tailLogLines is how many last lines tailLogFile shows before following.
const tailLogLines = 40

func sleepOrStop(stop <-chan struct{}, d time.Duration) bool {
	if stop == nil {
		time.Sleep(d)
		return true
	}
	select {
	case <-time.After(d):
		return true
	case <-stop:
		return false
	}
}

// followLogFile печатает последние initialLines строк файла и дальше
// следует за дозаписью потоком байтов (частичные строки не придерживаются).
// Обрезка файла новой сессией демона обнаруживается по размеру на EOF:
// чтение продолжается с начала обрезанного файла, а не ждёт, пока он
// вырастет до прежнего офсета. Возврат — по закрытию stop (nil — никогда).
func followLogFile(path string, out io.Writer, initialLines int, stop <-chan struct{}) {
	var file *os.File
	for file == nil {
		f, err := os.Open(path)
		if err == nil {
			file = f
			break
		}
		if !sleepOrStop(stop, 500*time.Millisecond) {
			return
		}
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return
	}
	if initialLines > 0 && len(data) > 0 {
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(lines) > initialLines {
			lines = lines[len(lines)-initialLines:]
		}
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
	}
	offset := int64(len(data))

	reader := bufio.NewReader(file)
	buf := make([]byte, 4096)
	for {
		n, rerr := reader.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return
			}
			offset += int64(n)
		}
		if rerr == nil {
			continue
		}
		if rerr != io.EOF {
			return
		}
		// EOF: буфер ридера пуст, физический офсет файла равен offset.
		if info, serr := file.Stat(); serr == nil && info.Size() < offset {
			if _, serr := file.Seek(0, io.SeekStart); serr != nil {
				return
			}
			reader.Reset(file)
			offset = 0
			continue
		}
		if !sleepOrStop(stop, 200*time.Millisecond) {
			return
		}
	}
}

func tailLogFile(path string) {
	followLogFile(path, os.Stdout, tailLogLines, nil)
}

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

func testRawConnectivity() error {
	_, err := net.LookupHost("vk.com")
	return err
}

func TailLogFile(path string) {
	followLogFile(path, os.Stdout, 0, nil)
}
