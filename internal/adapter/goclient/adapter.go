package goclient

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/qwdtt/qwdtt/internal/core/raw"
	"github.com/qwdtt/qwdtt/internal/daemon"
	gocore "github.com/qwdtt/qwdtt/internal/goclient"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// Adapter manages a go_client subprocess and translates its protocol
// into qWDTT events. Also handles Linux network setup (TUN, WireGuard).
type Adapter struct {
	binaryPath string
	args       []string
	env        []string

	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	stderr   io.ReadCloser

	events       chan Event
	eventSubs    []chan Event
	eventMu      sync.Mutex
	ctx          context.Context
	cancel       context.CancelFunc
	started      atomic.Bool
	stopping     atomic.Bool
	stopCh       chan struct{}
	wg           sync.WaitGroup
	procDone     chan struct{} // закрывается waitProcess по выходу ребёнка

	captchaResultCh chan string
	turnCredsCh     chan TurnCredsPayload

	// Linux network state
	mu          sync.Mutex
	wgIface     string
	pauseFlag   int32
	localConn   net.PacketConn
	localPort   string
	rawTunFD    *os.File
	wgConfigured  bool
	rawConfigured bool
	rawConfData   string
	rawConfMu     sync.Mutex
	// bypass-маршруты /32 и /128, добавленные ApplyTurnIPsBypass — удаляются при teardown
	bypassRoutes []net.IPNet
}

// NewAdapter creates a new go_client adapter.
func NewAdapter(binaryPath string, args []string, env []string) *Adapter {
	ctx, cancel := context.WithCancel(context.Background())
	return &Adapter{
		binaryPath:      binaryPath,
		args:            args,
		env:             env,
		events:          make(chan Event, 256),
		eventSubs:       make([]chan Event, 0, 4),
		ctx:             ctx,
		cancel:          cancel,
		stopCh:          make(chan struct{}),
		captchaResultCh: make(chan string, 1),
		turnCredsCh:     make(chan TurnCredsPayload, 1),
		wgIface:         "wg-qwdtt",
	}
}

// childWorkDir returns the daemon runtime directory as the child core's
// working directory. The daemon itself runs with WorkDir "/", so inheriting
// the parent cwd would make the child's relative-path writes (wg-turn.conf,
// vk_profile.json) target "/" and fail with permission denied.
func childWorkDir() string {
	dir := daemon.PidFilesDir()
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return dir
	}
	return ""
}

// Start launches the go_client subprocess and begins protocol forwarding.
// When binaryPath is empty, the qwdtt binary reexecs itself in go_client
// child mode (single-binary mode).
func (a *Adapter) Start() error {
	if a.started.Swap(true) {
		return fmt.Errorf("adapter already started")
	}

	cmdPath := a.binaryPath
	cmdArgs := a.args
	if cmdPath == "" {
		self, err := os.Executable()
		if err != nil {
			a.started.Store(false)
			return fmt.Errorf("resolve self executable: %w", err)
		}
		cmdPath = self
		cmdArgs = append([]string{gocore.ChildArg}, a.args...)
	}

	cmd := exec.CommandContext(a.ctx, cmdPath, cmdArgs...)
	// Pdeathsig: если демон (родитель go_client) умрёт по любой причине —
	// SIGKILL, крэш, OOM — go_client-подпроцесс будет убит ядром и не
	// останется сиротой с живыми воркерами/UDP-сокетами/TUN fd.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Dir = childWorkDir()
	if len(a.env) > 0 {
		cmd.Env = a.env
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		a.started.Store(false)
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		a.started.Store(false)
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		a.started.Store(false)
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		a.started.Store(false)
		return fmt.Errorf("start go_client: %w", err)
	}

	a.cmd = cmd
	a.stdin = stdin
	a.stdout = stdout
	a.stderr = stderr
	a.procDone = make(chan struct{})

	a.wg.Add(3)
	go a.forwardStdout()
	go a.forwardStderr()
	go a.waitProcess()

	log.Printf("[ADAPTER] go_client started (pid=%d)", cmd.Process.Pid)
	return nil
}

// Stop signals go_client to stop and cleans up Linux network.
// Sequence:
//  1. Send STOP via stdin and SIGINT to the process simultaneously.
//  2. Wait up to 3 seconds for the process to exit gracefully.
//  3. If still alive, send SIGKILL and wait up to 2 more seconds.
//  4. Cancel the adapter context, tear down Linux network.
//
// forwardStdout/forwardStderr goroutines drain to EOF asynchronously after the
// process dies — we do not block Stop() on them, only on waitProcess (wg entry
// that calls cmd.Wait and signals the OS that the PID is released).
func (a *Adapter) Stop() error {
	if !a.started.Load() {
		return nil
	}
	if a.stopping.Swap(true) {
		return nil
	}
	close(a.stopCh)

	// 1. Best-effort graceful signal: stdin STOP + SIGINT.
	a.sendCommand(CmdStop)
	if a.cmd != nil && a.cmd.Process != nil {
		_ = a.cmd.Process.Signal(syscall.SIGINT)
	}

	// Ждём именно выхода процесса (procDone закрывает waitProcess), а не
	// весь wg: forwarder-горутины могут ещё дренировать пайпы после смерти.
	processDone := a.procDone
	if processDone == nil {
		closed := make(chan struct{})
		close(closed)
		processDone = closed
	}

	const graceful = 3 * time.Second
	const force = 2 * time.Second

	select {
	case <-processDone:
		// Exited cleanly within the graceful window.
	case <-time.After(graceful):
		// 2. Graceful window expired — force-kill.
		if a.cmd != nil && a.cmd.Process != nil {
			log.Printf("[ADAPTER] go_client did not exit within %v, sending SIGKILL", graceful)
			_ = a.cmd.Process.Kill()
		}
		select {
		case <-processDone:
		case <-time.After(force):
			log.Printf("[ADAPTER] go_client did not die after SIGKILL in %v, continuing teardown", force)
		}
	}

	a.cancel()
	a.started.Store(false)

	// Teardown Linux network
	a.teardownNetwork()

	log.Println("[ADAPTER] go_client stopped")
	return nil
}

// Events returns the event channel for consuming go_client events.
func (a *Adapter) Events() <-chan Event {
	return a.events
}

// Subscribe registers a channel to receive all events.
func (a *Adapter) Subscribe(ch chan Event) {
	a.eventMu.Lock()
	a.eventSubs = append(a.eventSubs, ch)
	a.eventMu.Unlock()
}

// Unsubscribe removes a channel from event subscriptions.
func (a *Adapter) Unsubscribe(ch chan Event) {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	for i, c := range a.eventSubs {
		if c == ch {
			a.eventSubs = append(a.eventSubs[:i], a.eventSubs[i+1:]...)
			break
		}
	}
}

// sendCommand sends a raw command to go_client stdin.
func (a *Adapter) sendCommand(cmd string) {
	if a.stdin == nil {
		return
	}
	fmt.Fprintf(a.stdin, "%s\n", cmd)
}

// Pause sends PAUSE to go_client.
func (a *Adapter) Pause() {
	a.sendCommand(CmdPause)
}

// Resume sends RESUME to go_client.
func (a *Adapter) Resume() {
	a.sendCommand(CmdResume)
}

// SolveCaptcha sends a captcha result to go_client.
func (a *Adapter) SolveCaptcha(token string) {
	a.sendCommand("CAPTCHA_RESULT|" + token)
}

// InjectTurnCreds sends TURN credentials to go_client for account auth mode.
func (a *Adapter) InjectTurnCreds(hash string, payload TurnCredsPayload) {
	data, _ := jsonMarshal(payload)
	a.sendCommand(fmt.Sprintf("TURN_CREDS|%s|%s", hash, base64.StdEncoding.EncodeToString(data)))
}

// CaptchaResult returns the channel for sending captcha results from external UI.
func (a *Adapter) CaptchaResult() chan string {
	return a.captchaResultCh
}

// TurnCreds returns the channel for receiving TURN cred requests from go_client.
func (a *Adapter) TurnCreds() <-chan TurnCredsPayload {
	return a.turnCredsCh
}

// forwardStdout reads lines from go_client stdout and dispatches events.
func (a *Adapter) forwardStdout() {
	defer a.wg.Done()
	reader := bufio.NewReaderSize(a.stdout, 64*1024)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF && a.ctx.Err() == nil {
				log.Printf("[ADAPTER] stdout read error: %v", err)
			}
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}

		ev := a.parseLine(reader, line)
		if ev == nil {
			continue
		}

		a.dispatch(*ev)
	}
}

// forwardStderr reads lines from go_client stderr and emits log events.
func (a *Adapter) forwardStderr() {
	defer a.wg.Done()
	scanner := bufio.NewScanner(a.stderr)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		a.dispatch(Event{
			Type:    EventLog,
			Message: line,
		})
	}

	if err := scanner.Err(); err != nil && a.ctx.Err() == nil {
		log.Printf("[ADAPTER] stderr scan error: %v", err)
	}
}

// waitProcess waits for the go_client process to exit.
func (a *Adapter) waitProcess() {
	defer a.wg.Done()
	if a.procDone != nil {
		defer close(a.procDone)
	}
	if a.cmd == nil || a.cmd.Process == nil {
		return
	}
	err := a.cmd.Wait()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			log.Printf("[ADAPTER] go_client exited with code %d", exitErr.ExitCode())
		} else {
			log.Printf("[ADAPTER] go_client wait error: %v", err)
		}
	} else {
		log.Printf("[ADAPTER] go_client exited successfully")
	}
	a.dispatch(Event{Type: EventState, Status: "disconnected"})
}

// dispatch sends an event to the main channel and all subscribers.
func (a *Adapter) dispatch(ev Event) {
	select {
	case a.events <- ev:
	default:
	}
	a.eventMu.Lock()
	subs := a.eventSubs
	a.eventMu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// parseLine parses a line from go_client stdout and returns an Event.
// reader is passed to allow reading multi-line WireGuard config without racing.
func (a *Adapter) parseLine(reader *bufio.Reader, line string) *Event {
	switch {
	case strings.HasPrefix(line, PrefixCaptchaSolve):
		parts := strings.SplitN(strings.TrimPrefix(line, PrefixCaptchaSolve), "|", 3)
		if len(parts) < 3 {
			return nil
		}
		return &Event{
			Type:    EventCaptcha,
			Name:    parts[0], // mode: auto/manual/selected
			Data:    parts[1] + "|" + parts[2], // redirect_uri|session_token
			Message: fmt.Sprintf("captcha required (mode=%s)", parts[0]),
		}

	case strings.HasPrefix(line, PrefixVKAuthReq):
		hash := strings.TrimPrefix(line, PrefixVKAuthReq)
		return &Event{
			Type:    EventVKAuth,
			Name:    hash,
			Message: fmt.Sprintf("VK account auth required for hash %s", hash),
		}

	case strings.HasPrefix(line, PrefixPingResult):
		return &Event{
			Type:    EventLog,
			Message: line,
		}

	case strings.HasPrefix(line, PrefixPingError):
		return &Event{
			Type:    EventError,
			Message: line,
		}

	case strings.HasPrefix(line, PrefixHashCheckStart) || strings.HasPrefix(line, PrefixHashCheck):
		return &Event{
			Type:    EventLog,
			Message: line,
		}

	case strings.HasPrefix(line, PrefixRawConf):
		conf := strings.TrimPrefix(line, PrefixRawConf)
		parts := strings.Split(conf, "|")
		cfg := &ConfigReceived{
			Type: "rawconf",
			Raw:  conf,
		}
		if len(parts) == 3 {
			cfg.IP = parts[0]
			cfg.DNS = parts[1]
			if n, err := strconv.Atoi(parts[2]); err == nil {
				cfg.MTU = n
			}
		}
		return &Event{
			Type: EventConfig,
			Data: conf,
			Message: fmt.Sprintf("raw config: ip=%s dns=%s mtu=%d", cfg.IP, cfg.DNS, cfg.MTU),
		}

	case strings.Contains(line, WGConfigStart):
		log.Printf("[ADAPTER] RAW/WG config box started: %q", line)
		return a.collectWGConfig(reader, line)

	case strings.Contains(line, "RAW Конфиг"):
		log.Printf("[ADAPTER] RAW config box started: %q", line)
		return a.collectWGConfig(reader, line)

	default:
		return &Event{
			Type:    EventLog,
			Message: line,
		}
	}
}

// collectWGConfig collects multi-line config output (WireGuard or RAW) using the shared reader.
func (a *Adapter) collectWGConfig(reader *bufio.Reader, firstLine string) *Event {
	var lines []string
	lines = append(lines, firstLine)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if strings.Contains(line, "╚") {
			break
		}
	}

	conf := strings.Join(lines, "\n")
	log.Printf("[ADAPTER] collectWGConfig: read %d lines, first=%q", len(lines), firstLine)

	// RAW config box format: ╔══════════════ RAW Конфиг ══════════════╗
	if strings.Contains(firstLine, "RAW Конфиг") {
		log.Printf("[ADAPTER] parseRawConfBox: lines=%d", len(lines))
		return a.parseRawConfBox(lines)
	}

	// WireGuard-конфиг приходит в рамке: строки вида "║ Address = ... ║".
	// Снимаем декорацию, иначе parseWGConfig не найдёт Address/PrivateKey
	// (ошибка "no Address found in config") и интерфейс не создастся.
	const boxCutset = "║╔╚╗╝═ \t"
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.Trim(l, boxCutset)
		if l == "" {
			continue
		}
		cleaned = append(cleaned, l)
	}
	conf = strings.Join(cleaned, "\n")
	if len(cleaned) > 0 {
		log.Printf("[ADAPTER] collectWGConfig: cleaned %d lines, first cleaned line: %q", len(cleaned), cleaned[0])
	}

	return &Event{
		Type:    EventConfig,
		Data:    conf,
		Message: "wireguard config received",
	}
}

// parseRawConfBox parses a RAW config box:
//   ╔══════════════ RAW Конфиг ══════════════╗
//   ║ IP = 10.70.0.20                          ║
//   ║ DNS = 77.88.8.8,77.88.8.1                ║
//   ║ MTU = 1300                               ║
//   ╚═════════════════════════════════════════╝
func (a *Adapter) parseRawConfBox(lines []string) *Event {
	var ip, dns, mtu string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "║")
		line = strings.TrimSuffix(line, "║")
		line = strings.TrimSpace(line)

		if strings.HasPrefix(line, "IP =") {
			ip = strings.TrimSpace(strings.TrimPrefix(line, "IP ="))
		} else if strings.HasPrefix(line, "DNS =") {
			dns = strings.TrimSpace(strings.TrimPrefix(line, "DNS ="))
		} else if strings.HasPrefix(line, "MTU =") {
			mtu = strings.TrimSpace(strings.TrimPrefix(line, "MTU ="))
		}
	}

	rawConf := fmt.Sprintf("RAWCONF:%s|%s|%s", ip, dns, mtu)
	log.Printf("[ADAPTER] parseRawConfBox: ip=%s dns=%s mtu=%s rawConf=%s", ip, dns, mtu, rawConf)
	a.rawConfMu.Lock()
	a.rawConfData = rawConf
	a.rawConfMu.Unlock()
	return &Event{
		Type:    EventConfig,
		Data:    rawConf,
		Message: fmt.Sprintf("raw config: ip=%s dns=%s mtu=%s", ip, dns, mtu),
	}
}

// jsonMarshal is a simple JSON marshal for TurnCredsPayload.
func jsonMarshal(p TurnCredsPayload) ([]byte, error) {
	urls := "[]"
	if len(p.URLs) > 0 {
		sb := strings.Builder{}
		sb.WriteString("[")
		for i, u := range p.URLs {
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString(`"` + u + `"`)
		}
		sb.WriteString("]")
		urls = sb.String()
	}
	return []byte(fmt.Sprintf(`{"u":"%s","p":"%s","urls":%s}`, p.User, p.Pass, urls)), nil
}

// ApplyWireGuardConfig applies a WireGuard config string to Linux network.
func (a *Adapter) ApplyWireGuardConfig(conf string, turnIPs []string, bypassDomains []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.wgConfigured {
		a.teardownWGLocked()
	}

	addr, mtu, wgCfg, err := parseWGConfig(conf)
	if err != nil {
		return fmt.Errorf("parse wg config: %w", err)
	}
	if addr == "" {
		return fmt.Errorf("no Address found in config")
	}

	// Remove existing interface if present
	if link, e := netlink.LinkByName(a.wgIface); e == nil && link != nil {
		if e := a.teardownWGLocked(); e != nil {
			return fmt.Errorf("remove existing interface: %w", e)
		}
	}

	// Create WireGuard interface. MTU из конфига (серверный либо override
	// флага, уже переписанный core-слоем в conf) задаём при создании,
	// чтобы интерфейс ни на момент не поднимался с дефолтным MTU.
	wgLink := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: a.wgIface}}
	if mtu != "" {
		if n, err := strconv.Atoi(mtu); err == nil && n > 0 {
			wgLink.LinkAttrs.MTU = n
		}
	}
	if err := netlink.LinkAdd(wgLink); err != nil {
		return fmt.Errorf("create wireguard interface: %w\nsudo setcap cap_net_admin+eip qwdtt", err)
	}

	link, err := netlink.LinkByName(a.wgIface)
	if err != nil {
		a.teardownWGLocked()
		return fmt.Errorf("lookup new interface: %w", err)
	}

	// Apply WireGuard keys/peers via wgctrl
	w, err := wgctrl.New()
	if err != nil {
		a.teardownWGLocked()
		return fmt.Errorf("init wgctrl: %w", err)
	}
	defer w.Close()

	if err := w.ConfigureDevice(a.wgIface, wgCfg); err != nil {
		a.teardownWGLocked()
		return fmt.Errorf("apply wg config: %w", err)
	}

	// Интерфейс пока только создан (down, с MTU из конфига): поднимаем его
	// после адресов и MTU, перед маршрутами (см. ниже).

	// rp_filter=2 (loose): ядро принимает входящие пакеты на wg-qwdtt,
	// даже если обратный маршрут до src идёт через другой интерфейс.
	// Без этого ответные ICMP (и любые другие пакеты) дропаются,
	// потому что маршрут до адреса TURN-сервера ведёт через физический
	// интерфейс, а не через wg-qwdtt.
	for _, kv := range []struct{ key, val string }{
		{"net/ipv4/conf/" + a.wgIface + "/rp_filter", "2"},
		{"net/ipv4/conf/" + a.wgIface + "/accept_local", "1"},
	} {
		path := "/proc/sys/" + kv.key
		if err := os.WriteFile(path, []byte(kv.val), 0); err != nil {
			log.Printf("[ADAPTER] sysctl %s=%s: %v (продолжаем)", kv.key, kv.val, err)
		}
	}
	for _, aStr := range strings.Split(addr, ",") {
		aStr = strings.TrimSpace(aStr)
		if aStr == "" {
			continue
		}
		ipnet, e := parseIPNet(aStr)
		if e != nil {
			a.teardownWGLocked()
			return fmt.Errorf("parse address %q: %w", aStr, e)
		}
		if e := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet}); e != nil {
			a.teardownWGLocked()
			return fmt.Errorf("assign IP %s: %w", ipnet.String(), e)
		}
	}

	// Set MTU
	if mtu != "" {
		if n, err := strconv.Atoi(mtu); err == nil && n > 0 {
			if err := netlink.LinkSetMTU(link, n); err != nil {
				a.teardownWGLocked()
				return fmt.Errorf("set MTU %d: %w", n, err)
			}
		}
	}

	// Поднимаем только теперь: ключи, адреса и MTU уже применены на созданном
	// (down) интерфейсе, а маршруты через устройство требуют интерфейс UP —
	// на down ядро отвечает ENETDOWN на RouteAdd.
	if err := netlink.LinkSetUp(link); err != nil {
		a.teardownWGLocked()
		return fmt.Errorf("bring up interface: %w", err)
	}

	// Apply TURN IP bypass routes: next-hop'ы снимаем ДО туннельных маршрутов
	hops := probeNextHops(turnIPs)
	gw4, gw6 := wireguard.DefaultGatewayRoutes()

	// Full tunnel routes
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, dst, perr := net.ParseCIDR(cidr)
		if perr != nil {
			continue
		}
		if e := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst}); e != nil {
			log.Printf("[WARNING] failed to add route %s: %v", cidr, e)
		}
	}
	if wgConfigHasIPv6(addr, wgCfg) {
		for _, cidr := range []string{"::/1", "8000::/1"} {
			_, dst, perr := net.ParseCIDR(cidr)
			if perr != nil {
				continue
			}
			if e := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst}); e != nil {
				log.Printf("[WARNING] failed to add route %s: %v", cidr, e)
			}
		}
	} else {
		// Серверный конфиг без IPv6: пакеты в ::/1 + 8000::/1 ушли бы
		// в WG и молча дропнулись cryptokey routing. Ставим blackhole:
		// мгновенный unreachable и быстрый fallback приложений на v4.
		for _, cidr := range []string{"::/1", "8000::/1"} {
			_, dst, perr := net.ParseCIDR(cidr)
			if perr != nil {
				continue
			}
			if e := netlink.RouteAdd(&netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE}); e != nil {
				log.Printf("[WARNING] failed to add blackhole route %s: %v", cidr, e)
			}
		}
		log.Printf("[ADAPTER] WireGuard конфиг без IPv6: ::/1 и 8000::/1 blackhole (unreachable)")
	}

	// Bypass ставим ПОСЛЕ туннельных маршрутов (более специфичный /32
	// выигрывает у 0/1), но с next-hop, снятым до них.
	a.ApplyTurnIPsBypass(turnIPs, hops)
	AddKernelBypassRoutes(bypassDomains, gw4, gw6)

	a.wgConfigured = true
	log.Printf("[ADAPTER] WireGuard interface %s up, IP=%s, MTU=%s", a.wgIface, addr, mtu)
	return nil
}

// ApplyRawTUNConfig applies RAWCONF to Linux raw TUN interface.
func (a *Adapter) ApplyRawTUNConfig(ip, dnsCSV string, mtu int, turnIPs []string, bypassDomains []string, tunFd *os.File) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.rawConfigured {
		a.teardownRawLocked()
	}

	if tunFd == nil {
		var err error
		tunFd, err = raw.CreateRawTUN(raw.RawIfaceName)
		if err != nil {
			return fmt.Errorf("create raw tun: %w", err)
		}
		// MTU с момента создания устройства (SetupRawTUN выставит повторно перед up).
		if err := raw.SetRawTUNMTU(raw.RawIfaceName, mtu); err != nil {
			tunFd.Close()
			return fmt.Errorf("set raw MTU %d: %w", mtu, err)
		}
		if err := raw.SetRawTUNDown(raw.RawIfaceName); err != nil {
			tunFd.Close()
			return fmt.Errorf("set raw down: %w", err)
		}
	}
	a.rawTunFD = tunFd

	// Bypass-адреса: TURN-релеи + DNS из RAWCONF, но только адреса Яндекс DNS.
	// Прочие DNS (Cloudflare, Google, custom) ходят через туннель.
	// DoH от Яндекса (common.dot.dns.yandex.net) резолвится в те же IP — покрывается автоматически.
	// Next-hop'ы снимаем ДО SetupRawTUN (иначе 0/1+128/1 уже завернут RouteGet в туннель).
	bypassIPs := append([]string{}, turnIPs...)
	for _, dnsIP := range strings.Split(dnsCSV, ",") {
		if dnsIP = strings.TrimSpace(dnsIP); isYandexDNS(dnsIP) {
			bypassIPs = append(bypassIPs, dnsIP)
		}
	}
	hops := probeNextHops(bypassIPs)
	gw4, gw6 := wireguard.DefaultGatewayRoutes()

	if err := raw.SetupRawTUN(raw.RawIfaceName, ip, mtu); err != nil {
		tunFd.Close()
		a.rawTunFD = nil
		return fmt.Errorf("setup raw tun: %w", err)
	}
	log.Printf("[ADAPTER] Raw TUN %s: ip=%s mtu=%d NAT masquerade+FORWARD configured", raw.RawIfaceName, ip, mtu)

	a.rawConfigured = true

	// Обход ставим ПОСЛЕ туннельных маршрутов (более специфичный /32
	// выигрывает у 0/1), но с next-hop, снятым до них.
	a.ApplyTurnIPsBypass(bypassIPs, hops)
	AddKernelBypassRoutes(bypassDomains, gw4, gw6)

	// Test connectivity
	time.Sleep(2 * time.Second)
	if err := TestRawConnectivity(); err != nil {
		a.teardownRawLocked()
		return fmt.Errorf("raw tunnel connectivity test failed: %w", err)
	}

	log.Printf("[ADAPTER] Raw TUN %s up, IP=%s, MTU=%d", raw.RawIfaceName, ip, mtu)
	return nil
}

// teardownNetwork cleans up all Linux network resources.
func (a *Adapter) teardownNetwork() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.teardownWGLocked()
	a.teardownRawLocked()
}

func (a *Adapter) teardownWGLocked() error {
	// Безусловно: частичный ApplyWireGuardConfig мог оставить интерфейс
	// и маршруты при wgConfigured=false. Все операции идемпотентны.
	a.clearBypassRoutesLocked()
	wireguard.ClearKernelBypassRoutes()
	// Сносим и blackhole-маршруты: они не привязаны к интерфейсу,
	// поэтому одного LinkDel для них недостаточно.
	TeardownTunnelRoutes()
	err := TeardownWG()
	a.wgConfigured = false
	return err
}

func (a *Adapter) teardownRawLocked() {
	// fd закрываем безусловно: созданный в New() rawTunFD удерживает
	// устройство, даже если ApplyRawTUNConfig так и не выполнился.
	if a.rawTunFD != nil {
		_ = a.rawTunFD.Close()
		a.rawTunFD = nil
	}
	if !a.rawConfigured {
		return
	}
	a.clearBypassRoutesLocked()
	wireguard.ClearKernelBypassRoutes()
	raw.TeardownRawTUN()
	a.rawConfigured = false
}

// clearBypassRoutesLocked удаляет все /32 и /128 bypass-маршруты, добавленные
// ApplyTurnIPsBypass (TURN-серверы и Яндекс DNS). Вызывать под a.mu.
func (a *Adapter) clearBypassRoutesLocked() {
	for _, ipnet := range a.bypassRoutes {
		dst := ipnet // копия для передачи указателя
		if err := netlink.RouteDel(&netlink.Route{Dst: &dst}); err != nil {
			log.Printf("[ADAPTER] bypass cleanup: RouteDel %s: %v", ipnet.String(), err)
		} else {
			log.Printf("[ADAPTER] bypass cleanup: удалён маршрут %s", ipnet.String())
		}
	}
	a.bypassRoutes = nil
}

// wgConfigHasIPv6 reports whether the tunnel carries IPv6: a v6 interface
// Address or a v6 peer AllowedIPs entry. Without either, v6 routes into the
// tunnel would be dropped by cryptokey routing, so the caller blackholes
// ::/1 + 8000::/1 instead of routing them into the WG interface.
func wgConfigHasIPv6(addr string, cfg wgtypes.Config) bool {
	for _, aStr := range strings.Split(addr, ",") {
		if ipnet, err := parseIPNet(aStr); err == nil && ipnet.IP.To4() == nil {
			return true
		}
	}
	for _, peer := range cfg.Peers {
		for _, ipnet := range peer.AllowedIPs {
			if ipnet.IP.To4() == nil {
				return true
			}
		}
	}
	return false
}

// parseWGConfig parses a WireGuard config string.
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
					return "", "", cfg, fmt.Errorf("parse private key: %w", err)
				}
				cfg.PrivateKey = &key
			}
		}
		if strings.HasPrefix(trimmed, "ListenPort") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				port, err := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err != nil {
					return "", "", cfg, fmt.Errorf("parse listen port: %w", err)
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
							return "", "", cfg, fmt.Errorf("parse peer public key: %w", err)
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
								return "", "", cfg, fmt.Errorf("parse allowed IP %q: %w", ip, err)
							}
							peer.AllowedIPs = append(peer.AllowedIPs, *cidr)
						}
					}
				} else if strings.HasPrefix(pLine, "Endpoint") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						ep, err := net.ResolveUDPAddr("udp", strings.TrimSpace(pParts[1]))
						if err != nil {
							return "", "", cfg, fmt.Errorf("parse endpoint %q: %w", strings.TrimSpace(pParts[1]), err)
						}
						peer.Endpoint = ep
					}
				} else if strings.HasPrefix(pLine, "PersistentKeepalive") {
					pParts := strings.SplitN(pLine, "=", 2)
					if len(pParts) == 2 {
						sec, err := strconv.Atoi(strings.TrimSpace(pParts[1]))
						if err != nil {
							return "", "", cfg, fmt.Errorf("parse keepalive: %w", err)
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

// parseIPNet parses IP with CIDR mask or bare IP.
func parseIPNet(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("parse CIDR %q: %w", s, err)
		}
		return ipnet, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP %q", s)
	}
	var mask net.IPMask
	if ip.To4() != nil {
		mask = net.CIDRMask(32, 32)
	} else {
		mask = net.CIDRMask(128, 128)
	}
	return &net.IPNet{IP: ip, Mask: mask}, nil
}

// turnNextHop — как пакеты к IP обхода ходили ДО поднятия туннеля.
type turnNextHop struct {
	gw    net.IP
	ifIdx int
}

// probeNextHops спрашивает у ядра текущий маршрут к каждому IP (шлюз и
// isYandexDNS возвращает true, если ip принадлежит Яндекс DNS.
// Полный список: 77.88.8.8, 77.88.8.1 (основные),
// 77.88.8.88, 77.88.8.2 (безопасный), 77.88.8.7, 77.88.8.3 (семейный).
// DoH-эндпоинты Яндекса (common.dot.dns.yandex.net) резолвятся в те же IP.
func isYandexDNS(ip string) bool {
	switch ip {
	case "77.88.8.8", "77.88.8.1",
		"77.88.8.88", "77.88.8.2",
		"77.88.8.7", "77.88.8.3":
		return true
	}
	return false
}

// интерфейс) — вызывать ДО добавления туннельных маршрутов, иначе ядро
// ответит маршрутом в туннель. Не зависит от наличия дефолтного маршрута
// (в основной таблице его может не быть — onlink-конфигурации, policy
// routing), в отличие от перебора таблицы.
func probeNextHops(ips []string) map[string]turnNextHop {
	out := make(map[string]turnNextHop, len(ips))
	for _, ipS := range ips {
		ip := net.ParseIP(ipS)
		if ip == nil {
			continue
		}
		rts, err := netlink.RouteGet(ip)
		if err != nil || len(rts) == 0 {
			log.Printf("[ADAPTER] probeNextHops: RouteGet(%s) не удался: %v (маршрутов: %d)", ipS, err, len(rts))
			continue
		}
		r := rts[0]
		out[ipS] = turnNextHop{gw: r.Gw, ifIdx: r.LinkIndex}
		gws := "nil"
		if r.Gw != nil {
			gws = r.Gw.String()
		}
		log.Printf("[ADAPTER] probeNextHops: %s → gw=%s ifidx=%d", ipS, gws, r.LinkIndex)
	}
	return out
}

// ApplyTurnIPsBypass adds /32 (или /128) routes so TURN traffic bypasses
// the tunnel, используя next-hop'ы, снятые до поднятия туннеля.
// RouteReplace, чтобы повторный вызов не падал с EEXIST.
func (a *Adapter) ApplyTurnIPsBypass(turnIPs []string, hops map[string]turnNextHop) {
	for _, ip := range turnIPs {
		if ip == "" {
			continue
		}
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		h, ok := hops[ip]
		if !ok {
			log.Printf("[ADAPTER] TURN bypass: %s пропущен — next-hop не определён", ip)
			continue
		}
		if h.gw == nil && h.ifIdx == 0 {
			log.Printf("[ADAPTER] TURN bypass: %s пропущен — ни шлюза, ни интерфейса", ip)
			continue
		}
		bits := 32
		if parsed.To4() == nil {
			bits = 128
		}
		_, ipnet, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", ip, bits))
		if ipnet == nil {
			continue
		}
		rt := &netlink.Route{Dst: ipnet}
		if h.gw != nil {
			rt.Gw = h.gw
		} else {
			rt.LinkIndex = h.ifIdx
			rt.Scope = netlink.SCOPE_LINK
		}
		if err := netlink.RouteReplace(rt); err != nil {
			log.Printf("[ADAPTER] TURN bypass: не удалось добавить маршрут %s/%d: %v", ip, bits, err)
		} else {
			a.bypassRoutes = append(a.bypassRoutes, *ipnet)
			if h.gw != nil {
				log.Printf("[ADAPTER] TURN bypass: %s/%d via %s", ip, bits, h.gw.String())
			} else {
				log.Printf("[ADAPTER] TURN bypass: %s/%d dev ifidx=%d (onlink)", ip, bits, h.ifIdx)
			}
		}
	}
}

// AddKernelBypassRoutes installs kernel bypass routes for the given domains
// via the given default gateways (delegates to internal/wireguard, which
// also tracks the added CIDRs for later clearing on reload/teardown).
// Callers snapshot the gateways BEFORE installing tunnel routes.
func AddKernelBypassRoutes(domains []string, gw4, gw6 wireguard.Gateway) {
	if len(domains) == 0 {
		return
	}
	routes := wireguard.AddKernelBypassRoutes(domains, gw4, gw6)
	log.Printf("[ADAPTER] Bypass domains: %v -> %d routes", domains, len(routes))
}

// TestRawConnectivity pings external hosts through the raw TUN interface.
// Раньше здесь был net.LookupHost("vk.com") — DNS через (ещё не настроенный
// или мёртвый) туннель всегда падал, и соединение сносилось. Пинг через
// интерфейс — как в internal/wireguard.TestRawConnectivity.
func TestRawConnectivity() error {
	if _, err := netlink.LinkByName(raw.RawIfaceName); err != nil {
		return fmt.Errorf("interface %s not found", raw.RawIfaceName)
	}
	for _, host := range []string{"1.1.1.1", "8.8.8.8", "208.67.222.222"} {
		cmd := exec.Command("ping", "-c", "1", "-W", "3", "-I", raw.RawIfaceName, host)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no connectivity through %s", raw.RawIfaceName)
}

// TeardownWG removes the WireGuard interface.
func TeardownWG() error {
	link, err := netlink.LinkByName("wg-qwdtt")
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}

// TeardownTunnelRoutes removes tunnel routes.
func TeardownTunnelRoutes() {
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		_, dst, _ := net.ParseCIDR(cidr)
		if dst != nil {
			_ = netlink.RouteDel(&netlink.Route{Dst: dst})
			// v6 CIDR-ы могли стоять как unreachable-blackhole.
			_ = netlink.RouteDel(&netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE})
		}
	}
}

// Wait blocks until the adapter is fully stopped.
func (a *Adapter) Wait() {
	a.wg.Wait()
}

// IsRunning returns whether the adapter is currently running.
func (a *Adapter) IsRunning() bool {
	return a.started.Load() && !a.stopping.Load()
}

// HandleSignal forwards OS signals to go_client.
func (a *Adapter) HandleSignal(sig os.Signal) {
	switch sig {
	case syscall.SIGUSR1:
		// Pass through - handled by connect layer
	case syscall.SIGINT, syscall.SIGTERM:
		_ = a.Stop()
	}
}

// GetLocalPort returns the local port (for SOCKS mode).
func (a *Adapter) GetLocalPort() string {
	return a.localPort
}

// GetWrapKey returns the WRAP key (not available from go_client subprocess).
func (a *Adapter) GetWrapKey() []byte {
	return nil
}

// GetTurnIPs returns TURN IPs (not tracked in adapter).
func (a *Adapter) GetTurnIPs() []string {
	return nil
}

// GetRawTunFD returns the raw TUN file descriptor.
func (a *Adapter) GetRawTunFD() *os.File {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rawTunFD
}

// GetRawConf returns the last parsed RAWCONF string from the config box.
func (a *Adapter) GetRawConf() string {
	a.rawConfMu.Lock()
	defer a.rawConfMu.Unlock()
	return a.rawConfData
}

// GetLocalConn returns the local UDP connection (nil for adapter - go_client manages it).
func (a *Adapter) GetLocalConn() net.PacketConn {
	return nil
}

// GetCtx returns the adapter context.
func (a *Adapter) GetCtx() context.Context {
	return a.ctx
}

// GetPauseFlag returns pointer to pause flag.
func (a *Adapter) GetPauseFlag() *int32 {
	return &a.pauseFlag
}
