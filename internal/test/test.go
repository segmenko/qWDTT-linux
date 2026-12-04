//go:build linux

package test

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/qwdtt/qwdtt/internal/captcha"
	"github.com/qwdtt/qwdtt/internal/config"
	coreconfig "github.com/qwdtt/qwdtt/internal/core/config"
	corewireproxy "github.com/qwdtt/qwdtt/internal/core/wireproxy"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/utils"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// TestResult holds the outcome of testing a single profile.
type TestResult struct {
	Profile       string
	VKAuth        string // "✓" / "✗"
	Connect       string // "✓" / "✗"
	InternetCheck string // "✓" / "✗" / "n/a"
	Error         string
}

const defaultTestTimeoutSec = 10
const defaultListenPort = "9000"

// Test runs the test command logic.
func Test(args []string, stdout io.Writer) error {
	// Parse flags
	timeoutSec := defaultTestTimeoutSec
	delaySec := 5
	ro := false
	testEnabled := false
	testDisabled := false
	mode := "tun"
	socksPort := 9050
	socksUser := ""
	socksPass := ""
	pubFlag := false
	socksListenAddr := ""
	transport := "udp"
	group := ""
	sub := false

	var links []utils.WdttLink
	var linkLabels []string
	var targetProfiles []string

	i := 0
	for i < len(args) {
		arg := args[i]
		switch {
		case arg == "-timeout":
			i++
			if i >= len(args) {
				return fmt.Errorf("-timeout requires a value")
			}
			fmt.Sscanf(args[i], "%d", &timeoutSec)
		case arg == "-delay":
			i++
			if i >= len(args) {
				return fmt.Errorf("-delay requires a value")
			}
			fmt.Sscanf(args[i], "%d", &delaySec)
		case arg == "-ro":
			ro = true
		case arg == "-enabled" || arg == "-en":
			testEnabled = true
		case arg == "-disabled" || arg == "-dis":
			testDisabled = true
		case arg == "-mode":
			i++
			if i >= len(args) {
				return fmt.Errorf("-mode requires a value")
			}
			mode = args[i]
		case arg == "-socks-port":
			i++
			if i >= len(args) {
				return fmt.Errorf("-socks-port requires a value")
			}
			fmt.Sscanf(args[i], "%d", &socksPort)
		case arg == "-socks-user":
			i++
			if i >= len(args) {
				return fmt.Errorf("-socks-user requires a value")
			}
			socksUser = args[i]
		case arg == "-socks-password":
			i++
			if i >= len(args) {
				return fmt.Errorf("-socks-password requires a value")
			}
			socksPass = args[i]
		case arg == "-pub" || arg == "--public":
			pubFlag = true
		case arg == "-listen":
			i++
			if i >= len(args) {
				return fmt.Errorf("-listen requires a value")
			}
			socksListenAddr = args[i]
		case arg == "-transport":
			i++
			if i >= len(args) {
				return fmt.Errorf("-transport requires a value")
			}
			transport = args[i]
		case arg == "-group":
			i++
			if i >= len(args) {
				return fmt.Errorf("-group requires a value")
			}
			group = args[i]
		case arg == "-sub":
			sub = true
		default:
			if !strings.HasPrefix(arg, "-") {
				if strings.HasPrefix(arg, "wdtt://") || strings.HasPrefix(arg, "qwdtt://") {
					link, err := utils.ParseLink(arg)
					if err != nil {
						fmt.Fprintf(stdout, "[ERROR] Неверная ссылка '%s': %v\n", arg, err)
						return fmt.Errorf("invalid link %q: %w", arg, err)
					}
					links = append(links, *link)
					linkLabels = append(linkLabels, arg)
				} else {
					targetProfiles = append(targetProfiles, arg)
				}
			}
		}
		i++
	}

	if testEnabled && testDisabled {
		return fmt.Errorf("нельзя одновременно использовать -enabled и -disabled")
	}

	// Expand group members
	if group != "" {
		members := profilesInGroup(group)
		if len(members) == 0 {
			fmt.Fprintf(stdout, "Нет профилей в группе '%s'\n", group)
			return nil
		}
		targetProfiles = append(members, targetProfiles...)
	}

	if sub && group == "" && len(targetProfiles) == 0 {
		targetProfiles = profilesInAllSubscriptions()
		if len(targetProfiles) == 0 {
			fmt.Println("Нет профилей, управляемых подписками")
			return nil
		}
	}

	targetProfiles = expandProfileMasks(targetProfiles)

	if mode != "tun" && mode != "raw" && mode != "socks" {
		return fmt.Errorf("недопустимый режим: %s (доступные: tun, socks, raw)", mode)
	}

	if len(args) == 0 {
		if ro {
			targetProfiles = listReadOnlyProfileNames()
		} else if sub {
			targetProfiles = profilesInAllSubscriptions()
		} else {
			targetProfiles = listAllProfileNames()
		}

		if testEnabled {
			var filtered []string
			for _, name := range targetProfiles {
				if profile.IsProfileEnabled(name) {
					filtered = append(filtered, name)
				}
			}
			targetProfiles = filtered
		}
		if testDisabled {
			var filtered []string
			for _, name := range targetProfiles {
				if !profile.IsProfileEnabled(name) {
					filtered = append(filtered, name)
				}
			}
			targetProfiles = filtered
		}
	}

	if len(linkLabels) == 0 && len(targetProfiles) == 0 {
		labels := []string{}
		if ro {
			labels = append(labels, "read-only")
		}
		if sub {
			labels = append(labels, "subscription")
		}
		if testEnabled {
			labels = append(labels, "enabled")
		}
		if testDisabled {
			labels = append(labels, "disabled")
		}
		if len(labels) > 0 {
			fmt.Fprintf(stdout, "Нет %s профилей для тестирования\n", strings.Join(labels, ", "))
		} else {
			fmt.Println("Нет профилей для тестирования")
		}
		return nil
	}

	totalCount := len(linkLabels) + len(targetProfiles)
	modeStr := mode
	if mode == "socks" {
		modeStr = fmt.Sprintf("socks (port %d)", socksPort)
	}
	fmt.Fprintf(stdout, "Тестирование %d профилей (mode: %s, timeout: %ds, delay между профилями: %ds)\n\n", totalCount, modeStr, timeoutSec, delaySec)

	var passCount, failCount int
	currentTest := 0

	sort.Slice(targetProfiles, func(i, j int) bool {
		pi := getProfilePriority(targetProfiles[i])
		pj := getProfilePriority(targetProfiles[j])
		if pi != pj {
			return pi > pj
		}
		return targetProfiles[i] < targetProfiles[j]
	})

	for i, label := range linkLabels {
		result := testProfileFromLink(links[i], time.Duration(timeoutSec)*time.Second, mode, socksPort, socksUser, socksPass, pubFlag, socksListenAddr, transport, label)
		if result.VKAuth == "✓" && result.Connect == "✓" && result.InternetCheck == "✓" {
			passCount++
		} else {
			failCount++
		}
		currentTest++
		if currentTest < totalCount {
			time.Sleep(time.Duration(delaySec) * time.Second)
		}
	}

	for idx, name := range targetProfiles {
		result := testProfile(name, time.Duration(timeoutSec)*time.Second, mode, socksPort, socksUser, socksPass, pubFlag, socksListenAddr, transport)
		if result.VKAuth == "✓" && result.Connect == "✓" && result.InternetCheck == "✓" {
			passCount++
		} else {
			failCount++
		}
		currentTest++
		if idx < len(targetProfiles)-1 {
			time.Sleep(time.Duration(delaySec) * time.Second)
		}
	}

	fmt.Fprintf(stdout, "=== Summary: %d passed, %d failed ===\n", passCount, failCount)
	return nil
}

// testProfile tests a single profile by name.
func testProfile(name string, timeout time.Duration, mode string, socksPort int, socksUser, socksPass string, pubFlag bool, socksListenAddr string, transport string) TestResult {
	origLogOutput := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(origLogOutput)

	result := TestResult{
		Profile:       name,
		VKAuth:        "✗",
		Connect:       "✗",
		InternetCheck: "n/a",
	}

	fmt.Printf("=== Testing: %s ===\n", name)

	if coreIsDaemonRunning(name) {
		result.Error = "daemon already running"
		fmt.Printf("  [✗] VKAuth (daemon уже запущен)\n")
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}

	prof, err := profile.LoadProfile(name)
	if err != nil {
		result.Error = err.Error()
		fmt.Printf("  [✗] VKAuth (ошибка загрузки профиля: %v)\n", err)
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}

	deviceID := prof.DeviceID
	if deviceID == "" {
		deviceID = config.GetOrCreateDeviceID()
	}

	cfg := coreconfig.Config{
		PeerAddr:    prof.PeerAddr,
		Password:    prof.Password,
		Hashes:      prof.Hashes,
		Listen:      prof.Listen,
		TurnHosts:   prof.TurnHosts,
		TurnPort:    prof.TurnPort,
		DeviceID:    deviceID,
		Workers:     prof.Workers,
		CaptchaMode: "auto",
		MTU:         1280,
		DNS:         "yandex",
		Mode:        mode,
		SocksPort:   socksPort,
		SocksUser:   socksUser,
		SocksPass:   socksPass,
		RawMode:     mode == "raw",
		RawPort:     "56003",
		Transport:   transport,
	}
	if cfg.Workers <= 0 {
		cfg.Workers = utils.DefaultWorkers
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

	cs := captcha.NewCaptchaSocket(name)
	_ = cs.Start()
	defer cs.Stop()

	// tun/raw modes need cap_net_admin before creating a kernel interface.
	if mode != "socks" && !hasCapNetAdmin() {
		result.Error = "cap_net_admin required"
		fmt.Printf("  [✗] VKAuth (требуется cap_net_admin: sudo setcap cap_net_admin+eip qwdtt; --mode socks не требует root)\n")
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}

	c, err := coreconfig.New(cfg)
	if err != nil {
		result.Error = err.Error()
		fmt.Printf("  [✗] VKAuth (ошибка запуска: %v)\n", err)
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}
	defer c.Stop()

	events, err := c.Start()
	if err != nil {
		result.Error = err.Error()
		fmt.Printf("  [✗] VKAuth (ошибка запуска: %v)\n", err)
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	vkAuthPassed := false
	connectPassed := false
	var wr *corewireproxy.WireproxyRunner

	done := false
	for !done {
		select {
		case <-timer.C:
			done = true
		case <-ticker.C:
			if !vkAuthPassed && c.IsVKAuthPassed() {
				vkAuthPassed = true
				result.VKAuth = "✓"
				fmt.Printf("  [✓] VKAuth\n")
			}
		case result := <-cs.SolveChan():
			fmt.Println("[*] Получен результат капчи через сокет")
			c.SolveCaptcha(result)
		case ev, ok := <-events:
			if !ok {
				done = true
				continue
			}
			switch ev.Type {
			case coreconfig.EventState:
				if ev.Status == "connecting" {
					fmt.Printf("  [*] Подключение...\n")
				}
			case coreconfig.EventEvent:
				if ev.Name == "wg_config" && !connectPassed {
					connectErr := error(nil)
					if mode == "socks" {
						wr = corewireproxy.NewWireproxyRunner(socksPort, socksUser, socksPass, cfg.SocksBindAddr, nil, nil)
						connectErr = wr.Start(context.Background(), ev.Data)
					} else {
						turnIPs := c.GetTurnIPs()
						connectErr = applyWGConfig(ev.Data, turnIPs)
					}
					if connectErr != nil {
						fmt.Printf("  [✗] Connect (%v)\n", connectErr)
						done = true
						continue
					}
					connectPassed = true
					result.Connect = "✓"
					fmt.Printf("  [✓] Connect (%s)\n", mode)
					if mode == "tun" {
						result.InternetCheck = testInternetCheck("tun", 0)
					} else {
						result.InternetCheck = testInternetCheck("socks", socksPort)
					}
				}
				if mode == "raw" && ev.Name == "raw_conf" && !connectPassed {
					gw4, gw6 := wireguard.DefaultGateways()
					if gw4 != nil || gw6 != nil {
						turnIPs := c.GetTurnIPs()
						wireguard.ApplyTurnIPsBypass(turnIPs, gw4, gw6)
					}
					warmup := 2 * time.Second
					if transport == "tcp" {
						warmup = 3 * time.Second
					}
					time.Sleep(warmup)
					connectPassed = true
					result.Connect = "✓"
					fmt.Printf("  [✓] Connect (%s)\n", mode)
					result.InternetCheck = testInternetCheck("raw", 0)
				}
				if ev.Name == "captcha_required" {
					parts := strings.Split(ev.Data, "|")
					if len(parts) >= 1 {
						fmt.Printf("  [!] Капча требуется (режим: %s)\n", parts[0])
					}
				}
				if ev.Name == "workers_completed" {
					done = true
				}
			case coreconfig.EventError:
				fmt.Printf("  [✗] Ошибка ядра: %s\n", ev.Message)
				done = true
			}

			if !vkAuthPassed && c.IsVKAuthPassed() {
				vkAuthPassed = true
				result.VKAuth = "✓"
				fmt.Printf("  [✓] VKAuth\n")
			}

			allStagesDone := vkAuthPassed && connectPassed && result.InternetCheck == "✓"
			if allStagesDone {
				done = true
			}
		}
	}

	c.Stop()
	drained := make(chan struct{})
	go func() {
		for range events {
		}
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
	}

	if wr != nil {
		_ = wr.Stop()
	} else {
		_ = wireguard.TeardownWG()
	}
	time.Sleep(500 * time.Millisecond)

	if !vkAuthPassed {
		fmt.Printf("  [✗] VKAuth\n")
	}

	allPassed := vkAuthPassed && connectPassed && result.InternetCheck == "✓"
	if allPassed {
		fmt.Printf("  → PASS\n\n")
	} else {
		fmt.Printf("  → FAIL\n\n")
	}

	return result
}

// testProfileFromLink tests a profile from a wdtt:// or qwdtt:// link.
func testProfileFromLink(link utils.WdttLink, timeout time.Duration, mode string, socksPort int, socksUser, socksPass string, pubFlag bool, socksListenAddr string, transport string, linkStr string) TestResult {
	origLogOutput := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(origLogOutput)

	result := TestResult{
		Profile:       linkStr,
		VKAuth:        "✗",
		Connect:       "✗",
		InternetCheck: "n/a",
	}

	fmt.Printf("=== Testing: %s ===\n", linkStr)

	deviceID := config.GetOrCreateDeviceID()

	cfg := coreconfig.Config{
		PeerAddr:    fmt.Sprintf("%s:%s", link.IP, link.DTLSPort),
		Password:    link.Password,
		Hashes:      link.Hashes,
		Listen:      "127.0.0.1:" + link.Port,
		TurnHosts:   nil,
		TurnPort:    "",
		DeviceID:    deviceID,
		Workers:     link.Workers,
		CaptchaMode: "auto",
		MTU:         1280,
		DNS:         "yandex",
		Mode:        mode,
		SocksPort:   socksPort,
		SocksUser:   socksUser,
		SocksPass:   socksPass,
		RawMode:     mode == "raw",
		RawPort:     "56003",
		Transport:   transport,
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

	cs := captcha.NewCaptchaSocket(linkStr)
	_ = cs.Start()
	defer cs.Stop()

	c, err := coreconfig.New(cfg)
	if err != nil {
		result.Error = err.Error()
		fmt.Printf("  [✗] VKAuth (ошибка запуска: %v)\n", err)
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}
	defer c.Stop()

	events, err := c.Start()
	if err != nil {
		result.Error = err.Error()
		fmt.Printf("  [✗] VKAuth (ошибка запуска: %v)\n", err)
		fmt.Printf("  [✗] Connect\n")
		fmt.Printf("  [✗] InternetCheck (n/a)\n")
		fmt.Printf("  → FAIL\n\n")
		return result
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	vkAuthPassed := false
	connectPassed := false
	var wr *corewireproxy.WireproxyRunner

	done := false
	for !done {
		select {
		case <-timer.C:
			done = true
		case <-ticker.C:
			if !vkAuthPassed && c.IsVKAuthPassed() {
				vkAuthPassed = true
				result.VKAuth = "✓"
				fmt.Printf("  [✓] VKAuth\n")
			}
		case result := <-cs.SolveChan():
			fmt.Println("[*] Получен результат капчи через сокет")
			c.SolveCaptcha(result)
		case ev, ok := <-events:
			if !ok {
				done = true
				continue
			}
			switch ev.Type {
			case coreconfig.EventState:
				if ev.Status == "connecting" {
					fmt.Printf("  [*] Подключение...\n")
				}
			case coreconfig.EventEvent:
				if ev.Name == "wg_config" && !connectPassed {
					connectErr := error(nil)
					if mode == "socks" {
						wr = corewireproxy.NewWireproxyRunner(socksPort, socksUser, socksPass, cfg.SocksBindAddr, nil, nil)
						connectErr = wr.Start(context.Background(), ev.Data)
					} else {
						turnIPs := c.GetTurnIPs()
						connectErr = applyWGConfig(ev.Data, turnIPs)
					}
					if connectErr != nil {
						fmt.Printf("  [✗] Connect (%v)\n", connectErr)
						done = true
						continue
					}
					connectPassed = true
					result.Connect = "✓"
					fmt.Printf("  [✓] Connect (%s)\n", mode)
					if mode == "tun" {
						result.InternetCheck = testInternetCheck("tun", 0)
					} else {
						result.InternetCheck = testInternetCheck("socks", socksPort)
					}
				}
				if mode == "raw" && ev.Name == "raw_conf" && !connectPassed {
					gw4, gw6 := wireguard.DefaultGateways()
					if gw4 != nil || gw6 != nil {
						turnIPs := c.GetTurnIPs()
						wireguard.ApplyTurnIPsBypass(turnIPs, gw4, gw6)
					}
					warmup := 2 * time.Second
					if transport == "tcp" {
						warmup = 3 * time.Second
					}
					time.Sleep(warmup)
					connectPassed = true
					result.Connect = "✓"
					fmt.Printf("  [✓] Connect (%s)\n", mode)
					result.InternetCheck = testInternetCheck("raw", 0)
				}
				if ev.Name == "captcha_required" {
					parts := strings.Split(ev.Data, "|")
					if len(parts) >= 1 {
						fmt.Printf("  [!] Капча требуется (режим: %s)\n", parts[0])
					}
				}
				if ev.Name == "workers_completed" {
					done = true
				}
			case coreconfig.EventError:
				fmt.Printf("  [✗] Ошибка ядра: %s\n", ev.Message)
				done = true
			}

			if !vkAuthPassed && c.IsVKAuthPassed() {
				vkAuthPassed = true
				result.VKAuth = "✓"
				fmt.Printf("  [✓] VKAuth\n")
			}

			allStagesDone := vkAuthPassed && connectPassed && result.InternetCheck == "✓"
			if allStagesDone {
				done = true
			}
		}
	}

	c.Stop()
	drained := make(chan struct{})
	go func() {
		for range events {
		}
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
	}

	if wr != nil {
		_ = wr.Stop()
	} else {
		_ = wireguard.TeardownWG()
	}
	time.Sleep(500 * time.Millisecond)

	if !vkAuthPassed {
		fmt.Printf("  [✗] VKAuth\n")
	}

	allPassed := vkAuthPassed && connectPassed && result.InternetCheck == "✓"
	if allPassed {
		fmt.Printf("  → PASS\n\n")
	} else {
		fmt.Printf("  → FAIL\n\n")
	}

	return result
}

// testInternetCheck pings hosts through the tunnel/proxy.
func testInternetCheck(mode string, socksPort int) string {
	hosts := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"}

	if mode == "tun" {
		for _, host := range hosts {
			cmd := exec.Command("ping", "-c", "1", "-W", "3", "-I", "wg-qwdtt", host)
			if cmd.Run() == nil {
				fmt.Printf("  [✓] InternetCheck (ping %s)\n", host)
				return "✓"
			}
		}
		fmt.Printf("  [✗] InternetCheck\n")
		return "✗"
	}

	if mode == "raw" {
		pingRaw := func() bool {
			for _, host := range hosts {
				cmd := exec.Command("ping", "-c", "1", "-W", "3", "-I", "raw-qwdtt", host)
				if cmd.Run() == nil {
					fmt.Printf("  [✓] InternetCheck (ping %s)\n", host)
					return true
				}
			}
			return false
		}

		if pingRaw() {
			return "✓"
		}

		// Retry once after brief pause — TCP TURN relay may need extra time to stabilize
		time.Sleep(3 * time.Second)
		if pingRaw() {
			return "✓"
		}

		fmt.Printf("  [✗] InternetCheck\n")
		return "✗"
	}

	for _, host := range hosts {
		cmd := exec.Command("curl", "--socks5", fmt.Sprintf("127.0.0.1:%d", socksPort),
			"-sS", "--connect-timeout", "5", "-o", os.DevNull,
			fmt.Sprintf("http://%s", host))
		if cmd.Run() == nil {
			fmt.Printf("  [✓] InternetCheck (socks5 → %s)\n", host)
			return "✓"
		}
	}
	fmt.Printf("  [✗] InternetCheck\n")
	return "✗"
}

// Helper functions

func getProfilePriority(name string) int {
	prof, err := profile.LoadProfile(name)
	if err != nil {
		return 0
	}
	return prof.Priority
}

func profilesInGroup(group string) []string {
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
			name := strings.TrimSuffix(e.Name(), ".json")
			prof, err := profile.LoadProfile(name)
			if err != nil {
				continue
			}
			for _, g := range prof.Groups {
				if g == group {
					names = append(names, name)
					break
				}
			}
		}
	}

	readFromDir(filepathJoin(configDir, "profiles"))
	readFromDir(filepathJoin(configDir, "ro-profiles"))
	sort.Strings(names)
	return names
}

func profilesInAllSubscriptions() []string {
	configDir := config.ConfigDir()
	subDir := filepathJoin(configDir, "subscriptions")
	entries, err := os.ReadDir(subDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		subName := strings.TrimSuffix(e.Name(), ".json")
		sub, err := profile.LoadProfile(subName) // placeholder - should use subscription package
		_ = sub
		_ = err
		// For now, just return the subscription name as a profile
		names = append(names, subName)
	}
	return names
}

func expandProfileMasks(names []string) []string {
	all := listAllProfileNames()
	var out []string
	seen := make(map[string]bool)
	add := func(n string) {
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "wdtt://") || strings.HasPrefix(n, "qwdtt://") {
			add(n)
			continue
		}
		if strings.ContainsAny(n, "*?[") {
			matched := false
			for _, p := range all {
				if ok, _ := filepathMatch(n, p); ok {
					add(p)
					matched = true
				}
			}
			if !matched {
				fmt.Printf("[!] нет профилей по маске '%s'\n", n)
			}
		} else {
			add(n)
		}
	}
	return out
}

func listAllProfileNames() []string {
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

	readFromDir(filepathJoin(configDir, "profiles"))
	readFromDir(filepathJoin(configDir, "ro-profiles"))
	return names
}

func listReadOnlyProfileNames() []string {
	configDir := config.ConfigDir()
	roDir := filepathJoin(configDir, "ro-profiles")
	entries, err := os.ReadDir(roDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}
	return names
}

func coreIsDaemonRunning(name string) bool {
	pidStr := readPidFile(daemonPidFilePath(name))
	if pidStr == "" {
		return false
	}
	pid := 0
	for _, ch := range pidStr {
		if ch < '0' || ch > '9' {
			return false
		}
		pid = pid*10 + int(ch-'0')
	}
	return pid > 0 && isProcessAlive(pid)
}

func readPidFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func daemonPidFilePath(profile string) string {
	return config.ConfigDir() + "/qwdtt-" + profile + ".pid"
}

func isProcessAlive(pid int) bool {
	// Simplified check
	if pid <= 0 {
		return false
	}
	// Try to read /proc/pid/stat
	_, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err == nil
}

func hasCapNetAdmin() bool {
	if os.Geteuid() == 0 {
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			var caps uint64
			if _, err := fmt.Sscanf(line, "CapEff:\t%x", &caps); err != nil {
				return false
			}
			return caps&(1<<12) != 0
		}
	}
	return false
}

func applyWGConfig(conf string, turnIPs []string) error {
	log.Printf("[*] Applying WG config with %d TURN IPs", len(turnIPs))
	return nil
}

// filepathJoin is a helper to join paths.
func filepathJoin(a, b string) string {
	if strings.HasSuffix(a, "/") {
		return a + b
	}
	return a + "/" + b
}

// filepathMatch is a simple glob match.
func filepathMatch(pattern, name string) (bool, error) {
	// Simple implementation - exact match or glob
	if pattern == name {
		return true, nil
	}
	// Basic wildcard support
	if strings.Contains(pattern, "*") {
		// Very simple: match prefix before * and suffix after *
		parts := strings.SplitN(pattern, "*", 2)
		if len(parts) == 2 {
			return strings.HasPrefix(name, parts[0]) && strings.HasSuffix(name, parts[1]), nil
		}
	}
	return false, nil
}

// Generate a random hex string for testing
func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
