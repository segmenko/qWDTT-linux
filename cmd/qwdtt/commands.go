package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/qwdtt/qwdtt/internal/captcha"
	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/connect"
	coreraw "github.com/qwdtt/qwdtt/internal/core/raw"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/subscription"
	"github.com/qwdtt/qwdtt/internal/test"
	"github.com/qwdtt/qwdtt/internal/utils"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

var usageTail = `
Profile Management:
  add <name> <url>           Add or renew a profile (wdtt:// or qwdtt://config?)
  edit <name1> [name2] ...   Edit existing profiles (-peer, -password, -hashes, -device-id, -listen, -priority, -workers, -groups)
  remove <name1> [name2] ... Remove profiles (alias: rm)
  move <old> <new>           Rename a profile (alias: mv)
  list [<group> ...] [flags] Show profiles (alias: ls)
  show <name1> [name2] ...   Show profile details (alias: sh)
  share <name> [-qwdtt|-q]   Show profile share link and QR code
  enable <name1> [name2] ... Enable profiles (alias: en)
  disable <name1> [name2] ... Disable profiles (alias: dis)
  import <file>              Import profiles from JSON or ZIP (-dry-run)

Subscription:
  subscription <add|remove|show|move|update>  Manage subscriptions (alias: sub)

Connection:
  connect [profile] [flags]  Connect to VPN (alias: con)
  disconnect [profile] [--all]  Disconnect (alias: discon)
  switch                     Switch to next profile (alias: sw)
  log [profile] [-n N] [-f]  Show daemon log (alias: lg)
  debug                      Debug info (alias: deb)
  test [profile...] [flags]  Test profile connectivity

Device ID:
  device-id [id]             Show or set Device ID (alias: id)
  regenerate-id              Generate a new Device ID

Bypass Routes:
  bl <list|add|remove|find|init|load|unload> ...

General:
  version                    Show version
  help                       Show this message

Connect Flags:
  -workers N, -mtu N, -hashes H1,H2, -dns RESOLVER
  -captcha MODE (auto|rjs|wv), -auto-switch|--auto-switch, -timeout N, -toggle|--toggle
  -mode tun|socks|raw
  -socks-port PORT, -socks-user USER, -socks-password PASS
  -pub|--public, -listen ADDR, -raw-port PORT, -transport udp|tcp
  -log, -bl DOMAINS, -bl-file PATH
  -notls, -obfs MODE (audio|video|unified), -go-client-binary PATH
  -vk-auth MODE (anonymous|account|teams), -vk-anon-path MODE (vkcalls|legacy)
  -vk-creds-file PATH, -teams-cache PATH
`

var fullUsage = `qWDTT-linux v%s - VPN client via TURN servers

Usage:  qwdtt [OPTIONS] COMMAND` + usageTail

// Profile command implementations

func cmdAdd(args []string, stdout io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: qwdtt add <name> <wdtt://... or qwdtt://config?name=...>")
	}

	var name, rawURL string

	if strings.HasPrefix(args[0], "wdtt://") || strings.HasPrefix(args[0], "qwdtt://") {
		rawURL = args[0]
	} else {
		if len(args) < 2 {
			return errors.New("usage: qwdtt add <name> <url>")
		}
		name = args[0]
		rawURL = args[1]
	}

	link, err := utils.ParseLink(rawURL)
	if err != nil {
		return fmt.Errorf("ошибка парсинга URL: %w", err)
	}

	if name == "" {
		name = link.Name
		if name == "" || name == "Server" {
			return errors.New("usage: qwdtt add <name> <url>")
		}
	}

	name = utils.TransliterateCyrillic(name)

	devID := config.GetOrCreateDeviceID()

	existing, err := profile.LoadProfile(name)
	profileExisted := err == nil

	listen := "127.0.0.1:9000"
	if link.Port != "" {
		listen = "127.0.0.1:" + link.Port
	}

	workers := link.Workers
	if workers <= 0 {
		workers = utils.DefaultWorkers
	}

	p := profile.ProfileData{
		PeerAddr:   link.IP + ":" + link.DTLSPort,
		Password:   link.Password,
		Hashes:     link.Hashes,
		Listen:     listen,
		Workers:    workers,
		DeviceID:   devID,
		VkAuthMode: "teams",
	}

	if profileExisted && len(existing.Groups) > 0 {
		p.Groups = existing.Groups
	}

	if err := profile.SaveProfile(name, p); err != nil {
		return fmt.Errorf("ошибка сохранения профиля: %w", err)
	}

	if profileExisted {
		fmt.Fprintf(stdout, "[OK] Профиль '%s' обновлён\n", name)
	} else {
		fmt.Fprintf(stdout, "[OK] Профиль '%s' добавлен\n", name)
	}
	if link.Name != "" && link.Name != "Server" {
		fmt.Fprintf(stdout, "  Название: %s\n", link.Name)
	}
	fmt.Fprintf(stdout, "  Peer: %s\n", p.PeerAddr)
	fmt.Fprintf(stdout, "  Хешей: %d\n", len(p.Hashes))
	if p.Workers != utils.DefaultWorkers {
		fmt.Fprintf(stdout, "  Workers: %d\n", p.Workers)
	}
	if link.Port != "" && link.Port != "9000" {
		fmt.Fprintf(stdout, "  Port: %s\n", link.Port)
	}
	return nil
}

func cmdEdit(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt edit <name1> [name2] ... [флаги]")
	}

	// Simple edit: parse flags after names
	names := args
	peer := ""
	password := ""
	hashes := ""
	deviceID := ""
	listen := ""
	priority := -1
	workers := -1
	groups := ""
	group := ""
	vkAuthMode := ""
	teamsCacheFile := ""

	i := 0
	for i < len(names) {
		arg := names[i]
		switch {
		case arg == "-peer" || arg == "--peer":
			i++
			if i >= len(names) {
				return errors.New("-peer requires a value")
			}
			peer = names[i]
		case arg == "-password" || arg == "--password":
			i++
			if i >= len(names) {
				return errors.New("-password requires a value")
			}
			password = names[i]
		case arg == "-hashes" || arg == "--hashes":
			i++
			if i >= len(names) {
				return errors.New("-hashes requires a value")
			}
			hashes = names[i]
		case arg == "-device-id" || arg == "--device-id":
			i++
			if i >= len(names) {
				return errors.New("-device-id requires a value")
			}
			deviceID = names[i]
		case arg == "-listen" || arg == "--listen":
			i++
			if i >= len(names) {
				return errors.New("-listen requires a value")
			}
			listen = names[i]
		case arg == "-priority" || arg == "--priority":
			i++
			if i >= len(names) {
				return errors.New("-priority requires a value")
			}
			fmt.Sscanf(names[i], "%d", &priority)
		case arg == "-workers" || arg == "--workers":
			i++
			if i >= len(names) {
				return errors.New("-workers requires a value")
			}
			fmt.Sscanf(names[i], "%d", &workers)
		case arg == "-groups" || arg == "--groups":
			i++
			if i >= len(names) {
				return errors.New("-groups requires a value")
			}
			groups = names[i]
		case arg == "-group" || arg == "--group":
			i++
			if i >= len(names) {
				return errors.New("-group requires a value")
			}
			group = names[i]
		case arg == "-vk-auth" || arg == "--vk-auth":
			i++
			if i >= len(names) {
				return errors.New("-vk-auth requires a value")
			}
			vkAuthMode = names[i]
		case arg == "-teams-cache" || arg == "--teams-cache":
			i++
			if i >= len(names) {
				return errors.New("-teams-cache requires a value")
			}
			teamsCacheFile = names[i]
		default:
			// It's a name
		}
		i++
	}

	// Re-extract names (non-flag args)
	var targetNames []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && a != "peer" && a != "password" && a != "hashes" && a != "device-id" && a != "listen" && a != "priority" && a != "workers" && a != "groups" && a != "group" &&
			a != "--peer" && a != "--password" && a != "--hashes" && a != "--device-id" && a != "--listen" && a != "--priority" && a != "--workers" && a != "--groups" && a != "--group" {
			targetNames = append(targetNames, a)
		}
	}

	if group != "" {
		// Expand group members
		// For now, just use explicit names
	}

	if len(targetNames) == 0 {
		return errors.New("usage: qwdtt edit <name1> [name2] ... [флаги]")
	}

	var hadErrors bool
	for _, name := range targetNames {
		if strings.HasPrefix(name, "ro-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Cannot edit read-only profile '%s'.\n", name)
			hadErrors = true
			continue
		}

		prof, err := profile.LoadProfile(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}

		changed := false

		if peer != "" {
			prof.PeerAddr = peer
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Peer изменён: %s\n", name, peer)
		}
		if password != "" {
			prof.Password = password
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Пароль изменён\n", name)
		}
		if hashes != "" {
			prof.Hashes = nil
			for _, h := range strings.Split(hashes, ",") {
				h = strings.TrimSpace(h)
				if h != "" {
					prof.Hashes = append(prof.Hashes, h)
				}
			}
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Хеши изменены (%d шт.)\n", name, len(prof.Hashes))
		}
		if deviceID != "" {
			prof.DeviceID = deviceID
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Device ID изменён: %s\n", name, deviceID)
		}
		if listen != "" {
			prof.Listen = listen
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Listen изменён: %s\n", name, listen)
		}
		if priority != -1 {
			prof.Priority = priority
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Приоритет изменён: %d\n", name, priority)
		}
		if workers != -1 {
			if err := utils.ValidateWorkers(workers); err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %s: workers: %v\n", name, err)
				hadErrors = true
				continue
			}
			prof.Workers = workers
			changed = true
			fmt.Fprintf(stdout, "[*] %s: Workers изменён: %d\n", name, workers)
		}
		if groups != "" {
			if prof.Subscription != "" {
				fmt.Fprintf(os.Stderr, "[ERROR] %s: нельзя изменить группы профиля управляемого подпиской '%s'\n", name, prof.Subscription)
				hadErrors = true
				continue
			}
			val := strings.TrimSpace(groups)
			if val == "" || val == "none" {
				prof.Groups = nil
				changed = true
				fmt.Fprintf(stdout, "[*] %s: Группы очищены\n", name)
			} else {
				var newGroups []string
				for _, g := range strings.Split(val, ",") {
					g = strings.TrimSpace(g)
					if g == "" || g == "none" {
						continue
					}
					newGroups = append(newGroups, g)
				}
				prof.Groups = newGroups
				changed = true
				fmt.Fprintf(stdout, "[*] %s: Группы изменены: %v\n", name, prof.Groups)
			}
		}

		if vkAuthMode != "" {
			prof.VkAuthMode = vkAuthMode
			changed = true
			fmt.Fprintf(stdout, "[*] %s: VkAuthMode изменён: %s\n", name, vkAuthMode)
		}
		if teamsCacheFile != "" {
			prof.TeamsCacheFile = teamsCacheFile
			changed = true
			fmt.Fprintf(stdout, "[*] %s: TeamsCacheFile изменён: %s\n", name, teamsCacheFile)
		}

		if !changed {
			fmt.Fprintf(stdout, "[!] %s: параметры не изменены\n", name)
			continue
		}

		if err := profile.SaveProfile(name, *prof); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}
		fmt.Fprintf(stdout, "[OK] Профиль '%s' обновлён\n", name)
	}

	if hadErrors {
		return errors.New("some profiles had errors")
	}
	return nil
}

func cmdRemove(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt remove <name1> [name2] ... [-y]")
	}

	yes := false
	var names []string
	for _, a := range args {
		if n := strings.TrimLeft(a, "-"); strings.HasPrefix(a, "-") && (n == "y" || n == "yes") {
			yes = true
		} else {
			names = append(names, a)
		}
	}

	if len(names) == 0 {
		return errors.New("usage: qwdtt remove <name1> [name2] ... [-y]")
	}

	if !yes {
		fmt.Fprintf(stdout, "Удалить %d профилей:\n", len(names))
		for i, name := range names {
			fmt.Fprintf(stdout, "  %d. %s\n", i+1, name)
		}
		fmt.Print("Продолжить? [y/N]: ")
		var answer string
		fmt.Scanf("%s", &answer)
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("[OK] Отменено")
			return nil
		}
	}

	var hadErrors bool
	for _, name := range names {
		if strings.HasPrefix(name, "ro-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Cannot remove read-only profile '%s'.\n", name)
			hadErrors = true
			continue
		}
		if err := os.Remove(profile.ProfilePath(name)); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}
		fmt.Fprintf(stdout, "[OK] Профиль '%s' удалён\n", name)
	}

	if hadErrors {
		return errors.New("some profiles had errors")
	}
	return nil
}

func cmdMove(args []string, stdout io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: qwdtt move <old_name> <new_name>")
	}

	oldName := args[0]
	newName := args[1]

	if err := profile.RenameProfile(oldName, newName); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "[OK] Профиль '%s' переименован в '%s'\n", oldName, newName)
	return nil
}

func cmdList(args []string, stdout io.Writer) error {
	// Read profiles from both directories
	configDir := config.ConfigDir()
	profilesDir := filepath.Join(configDir, "profiles")
	roProfilesDir := filepath.Join(configDir, "ro-profiles")

	type profileInfo struct {
		name         string
		peer         string
		hashes       int
		status       string
		priority     int
		groups       []string
		active       bool
		mode         string // "tun" or "socks" or "raw" (only set if active)
		socksPort    int    // SOCKS5 port (only set if active)
		readOnly     bool
		subscription string // subscription name if managed, "" otherwise
	}

	var regularProfiles []profileInfo
	var readOnlyProfiles []profileInfo
	var subscriptionProfiles []profileInfo
	maxNameLen := 0
	maxPeerLen := 0

	// ANSI color codes
	const (
		colorReset  = "\033[0m"
		colorGreen  = "\033[32m"
		colorRed    = "\033[31m"
		colorCyan   = "\033[36m"
		colorYellow = "\033[33m"
	)

	// Get list of currently running profiles with details (mode, socks port)
	runningDetails := wireguard.GetRunningProfileDetails()

	// Read profiles from both directories
	readProfilesFromDir := func(dir string, isReadOnly bool) {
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

			// Get status from status.json
			enabled := profile.IsProfileEnabled(name)
			status := "enabled"
			if !enabled {
				status = "disabled"
			}

			active := false
			mode := ""
			socksPort := 0
			if d, ok := runningDetails[name]; ok {
				active = true
				mode = d.Mode
				socksPort = d.SocksPort
			}

			info := profileInfo{
				name:         name,
				peer:         prof.PeerAddr,
				hashes:       len(prof.Hashes),
				status:       status,
				priority:     prof.Priority,
				groups:       prof.Groups,
				active:       active,
				mode:         mode,
				socksPort:    socksPort,
				readOnly:     isReadOnly,
				subscription: prof.Subscription,
			}

			if isReadOnly {
				readOnlyProfiles = append(readOnlyProfiles, info)
			} else if prof.Subscription != "" {
				subscriptionProfiles = append(subscriptionProfiles, info)
			} else {
				regularProfiles = append(regularProfiles, info)
			}

			if len(name) > maxNameLen {
				maxNameLen = len(name)
			}
			if len(prof.PeerAddr) > maxPeerLen {
				maxPeerLen = len(prof.PeerAddr)
			}
		}
	}

	// Read regular profiles
	readProfilesFromDir(profilesDir, false)

	// Read read-only profiles
	readProfilesFromDir(roProfilesDir, true)

	// If the autoswitch daemon is running, mark its current profile as active
	// with the daemon's mode (and SOCKS5 port for socks mode).
	if ad, ok := runningDetails["autoswitch"]; ok {
		if cur := config.GetAutoswitchCurrentProfile(); cur != "" {
			markCurrent := func(src []profileInfo) []profileInfo {
				for i := range src {
					if src[i].name == cur {
						src[i].active = true
						src[i].mode = ad.Mode
						src[i].socksPort = ad.SocksPort
					}
				}
				return src
			}
			regularProfiles = markCurrent(regularProfiles)
			readOnlyProfiles = markCurrent(readOnlyProfiles)
			subscriptionProfiles = markCurrent(subscriptionProfiles)
		}
	}

	// Parse filter flags and positional group arguments
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	en := fs.Bool("en", false, "Show only enabled profiles")
	enabled := fs.Bool("enabled", false, "Show only enabled profiles")
	dis := fs.Bool("dis", false, "Show only disabled profiles")
	disabled := fs.Bool("disabled", false, "Show only disabled profiles")
	ro := fs.Bool("ro", false, "Show only read-only profiles")
	active := fs.Bool("active", false, "Show only running profiles")
	A := fs.Bool("A", false, "Show only running profiles (alias for -active)")
	sub := fs.Bool("sub", false, "Show only profiles managed by any subscription")
	noIP := fs.Bool("no-ip", false, "Do not display profile server IPs (peer column)")

	var groupFilters []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") && arg != "-" {
			// Handle flags that may take values
			name := strings.TrimLeft(arg, "-")
			if name == "en" || name == "enabled" || name == "dis" || name == "disabled" ||
				name == "ro" || name == "active" || name == "A" || name == "sub" || name == "no-ip" {
				// boolean flags, handled by flag.NewFlagSet
				continue
			}
			groupFilters = append(groupFilters, arg)
		} else {
			groupFilters = append(groupFilters, arg)
		}
	}

	// Parse flags using flag package
	flagArgs := []string{}
	positionalArgs := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if name == "en" || name == "enabled" || name == "dis" || name == "disabled" ||
				name == "ro" || name == "active" || name == "A" || name == "sub" || name == "no-ip" {
				// boolean flag, no value
				continue
			}
			// This shouldn't happen for list, but skip gracefully
		} else {
			positionalArgs = append(positionalArgs, arg)
		}
	}
	_ = fs.Parse(flagArgs)
	groupFilters = positionalArgs

	showEnabled := *en || *enabled
	showDisabled := *dis || *disabled
	showActive := *active || *A
	if showEnabled && showDisabled {
		return errors.New("нельзя одновременно использовать -enabled и -disabled")
	}

	if len(groupFilters) > 0 {
		filterByGroups := func(src []profileInfo) []profileInfo {
			var filtered []profileInfo
			for _, p := range src {
				for _, g := range p.groups {
					for _, gf := range groupFilters {
						if g == gf {
							filtered = append(filtered, p)
							goto nextProfile
						}
					}
				}
			nextProfile:
			}
			return filtered
		}
		regularProfiles = filterByGroups(regularProfiles)
		readOnlyProfiles = filterByGroups(readOnlyProfiles)
		subscriptionProfiles = filterByGroups(subscriptionProfiles)
	}

	// Filter by enabled/disabled status
	if showEnabled || showDisabled {
		filterByStatus := func(src []profileInfo) []profileInfo {
			var filtered []profileInfo
			for _, p := range src {
				if (showEnabled && p.status == "enabled") || (showDisabled && p.status == "disabled") {
					filtered = append(filtered, p)
				}
			}
			return filtered
		}
		regularProfiles = filterByStatus(regularProfiles)
		readOnlyProfiles = filterByStatus(readOnlyProfiles)
		subscriptionProfiles = filterByStatus(subscriptionProfiles)
	}

	// Filter: -ro shows only read-only profiles
	if *ro {
		regularProfiles = nil
		subscriptionProfiles = nil
	}

	// Filter: -sub shows only profiles managed by any subscription
	if *sub {
		filterBySub := func(src []profileInfo) []profileInfo {
			var filtered []profileInfo
			for _, p := range src {
				if p.subscription != "" {
					filtered = append(filtered, p)
				}
			}
			return filtered
		}
		regularProfiles = nil
		readOnlyProfiles = nil
		subscriptionProfiles = filterBySub(subscriptionProfiles)
	}

	// Filter: -active/-A shows only running profiles
	if showActive {
		filterActive := func(src []profileInfo) []profileInfo {
			var filtered []profileInfo
			for _, p := range src {
				if p.active {
					filtered = append(filtered, p)
				}
			}
			return filtered
		}
		regularProfiles = filterActive(regularProfiles)
		readOnlyProfiles = filterActive(readOnlyProfiles)
		subscriptionProfiles = filterActive(subscriptionProfiles)
	}

	// Sort profiles by priority (highest first), then by name
	sortProfilesByPriority := func(profiles []profileInfo) {
		sort.Slice(profiles, func(i, j int) bool {
			if profiles[i].priority != profiles[j].priority {
				return profiles[i].priority > profiles[j].priority
			}
			return profiles[i].name < profiles[j].name
		})
	}
	sortProfilesByPriority(regularProfiles)
	sortProfilesByPriority(readOnlyProfiles)
	sortProfilesByPriority(subscriptionProfiles)

	if len(regularProfiles) == 0 && len(readOnlyProfiles) == 0 && len(subscriptionProfiles) == 0 {
		var conditions []string
		if showEnabled {
			conditions = append(conditions, "включённых")
		}
		if showDisabled {
			conditions = append(conditions, "отключённых")
		}
		if *ro {
			conditions = append(conditions, "read-only")
		}
		if showActive {
			conditions = append(conditions, "работающих")
		}
		suffix := ""
		if len(conditions) > 0 {
			suffix = fmt.Sprintf(" (%s)", strings.Join(conditions, ", "))
		}
		if len(groupFilters) > 0 {
			fmt.Fprintf(stdout, "Нет профилей в группе/группах '%s'%s\n", strings.Join(groupFilters, ", "), suffix)
		} else {
			fmt.Fprintln(stdout, "Нет сохранённых профилей"+suffix)
		}
		return nil
	}

	// Show autoswitch status with mode info
	currentAutoswitchProfile := config.GetAutoswitchCurrentProfile()

	printProfiles := func(profiles []profileInfo, title string) {
		if len(profiles) == 0 {
			return
		}
		fmt.Fprintf(stdout, "\n%s:\n", title)
		for _, p := range profiles {
			activeMarker := " "
			modeStr := ""
			if p.active {
				activeMarker = "*"
				if p.mode == "socks" {
					modeStr = fmt.Sprintf(" [socks:%d]", p.socksPort)
				} else if p.mode == "raw" {
					modeStr = " [raw]"
				} else {
					modeStr = " [tun]"
				}
			}

			// Mark current autoswitch profile
			isAutoswitchCurrent := currentAutoswitchProfile == p.name

			// For non-active autoswitch current profile, show marker in mode field
			// For active autoswitch current, show marker after mode field
			autoswitchMarker := ""
			if isAutoswitchCurrent {
				if p.active {
					autoswitchMarker = colorYellow + " [autoswitch]" + colorReset
				} else {
					modeStr = " [autoswitch]"
				}
			}

			// Pad status to fixed width BEFORE coloring
			paddedStatus := fmt.Sprintf("%-8s", p.status)

			// Color the padded status
			statusColor := colorGreen
			if p.status == "disabled" {
				statusColor = colorRed
			}
			coloredStatus := statusColor + paddedStatus + colorReset

			// Color and pad mode string for alignment
			paddedMode := fmt.Sprintf("%-15s", modeStr)
			coloredPaddedMode := paddedMode
			if p.active && p.mode == "socks" {
				coloredPaddedMode = colorCyan + paddedMode + colorReset
			}
			if isAutoswitchCurrent && !p.active {
				coloredPaddedMode = colorYellow + paddedMode + colorReset
			}

			// For active autoswitch profile, don't pad mode string to reduce spacing before [autoswitch]
			if isAutoswitchCurrent && p.active {
				if p.active && p.mode == "socks" {
					coloredPaddedMode = colorCyan + modeStr + colorReset
				} else {
					coloredPaddedMode = modeStr
				}
			}

			groupsStr := ""
			if len(p.groups) > 0 {
				groupsStr = colorCyan + fmt.Sprintf(" [%s]", strings.Join(p.groups, ", ")) + colorReset
			}

			// Build the line dynamically to optionally hide the peer (IP) column
			lineFmt := " %s %-*s"
			lineArgs := []interface{}{activeMarker, maxNameLen, p.name}
			if !*noIP {
				lineFmt += "  %-*s"
				lineArgs = append(lineArgs, maxPeerLen, p.peer)
			}
			lineFmt += "  %d хешей  [%s]  priority: %-3d%s%s%s\n"
			lineArgs = append(lineArgs, p.hashes, coloredStatus, p.priority, groupsStr, coloredPaddedMode, autoswitchMarker)
			fmt.Fprintf(stdout, lineFmt, lineArgs...)
		}
	}

	printProfiles(regularProfiles, "Профили")
	printProfiles(subscriptionProfiles, "Подписки")
	printProfiles(readOnlyProfiles, "Read-only профили")

	// Show autoswitch status with mode info
	if d, ok := runningDetails["autoswitch"]; ok {
		modeStr := d.Mode
		portStr := ""
		if d.Mode == "socks" {
			portStr = fmt.Sprintf(":%d", d.SocksPort)
		}
		if currentAutoswitchProfile != "" {
			fmt.Fprintf(stdout, "\n[*] Режим авто-переключения активен (%s%s, PID: qwdtt-autoswitch)\n", modeStr, portStr)
			fmt.Fprintf(stdout, "[*] Текущий профиль autoswitch: %s%s%s\n", colorYellow, currentAutoswitchProfile, colorReset)
		} else {
			fmt.Fprintf(stdout, "\n[*] Режим авто-переключения активен (%s%s, PID: qwdtt-autoswitch)\n", modeStr, portStr)
			fmt.Fprintln(stdout, "[*] Текущий профиль autoswitch: (нет активного подключения)")
		}
	} else if config.GetActiveProfile() == "autoswitch" {
		fmt.Fprintln(stdout, "\n[*] Режим авто-переключения активен (PID: qwdtt-autoswitch)")
		if currentAutoswitchProfile != "" {
			fmt.Fprintf(stdout, "[*] Текущий профиль autoswitch: %s%s%s\n", colorYellow, currentAutoswitchProfile, colorReset)
		} else {
			fmt.Fprintln(stdout, "[*] Текущий профиль autoswitch: (нет активного подключения)")
		}
	} else {
		activeProfile := config.GetActiveProfile()
		if activeProfile != "" {
			modeStr := ""
			if d, ok := runningDetails[activeProfile]; ok {
				if d.Mode == "socks" {
					modeStr = fmt.Sprintf(" [socks:%d]", d.SocksPort)
				} else if d.Mode == "raw" {
					modeStr = " [raw]"
				} else {
					modeStr = " [tun]"
				}
			}
			fmt.Fprintf(stdout, "\n[*] Текущий профиль: %s%s%s%s\n", colorYellow, activeProfile, colorReset, modeStr)
		}
	}

	return nil
}

func cmdShow(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt show <name1> [name2] ...")
	}

	var hadErrors bool
	for _, name := range args {
		prof, err := profile.LoadProfile(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}

		fmt.Fprintf(stdout, "Профиль: %s", name)
		if strings.HasPrefix(name, "ro-") {
			fmt.Fprintf(stdout, " [read-only]")
		}
		fmt.Println()
		fmt.Fprintf(stdout, "  Peer: %s\n", prof.PeerAddr)
		fmt.Fprintf(stdout, "  Password: %s\n", profile.MaskPassword(prof.Password))
		fmt.Fprintf(stdout, "  Listen: %s\n", prof.Listen)
		fmt.Fprintf(stdout, "  Workers: %d\n", prof.Workers)
		fmt.Fprintf(stdout, "  Priority: %d\n", prof.Priority)
		if len(prof.Groups) > 0 {
			fmt.Fprintf(stdout, "  Groups: %s\n", strings.Join(prof.Groups, ", "))
		}
		if prof.Subscription != "" {
			fmt.Fprintf(stdout, "  Подписка: %s\n", prof.Subscription)
		}
		fmt.Fprintf(stdout, "  Хеши (%d):\n", len(prof.Hashes))
		for i, h := range prof.Hashes {
			fmt.Fprintf(stdout, "    %d. %s\n", i+1, h)
		}
		if prof.VkAuthMode != "" {
			fmt.Fprintf(stdout, "  VkAuthMode: %s\n", prof.VkAuthMode)
		}
		if prof.TeamsCacheFile != "" {
			fmt.Fprintf(stdout, "  TeamsCacheFile: %s\n", prof.TeamsCacheFile)
		}
		if name != args[len(args)-1] {
			fmt.Println()
		}
	}

	if hadErrors {
		return errors.New("some profiles had errors")
	}
	return nil
}

func cmdEnable(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt enable <name1> [name2] ...")
	}

	var hadErrors bool
	for _, name := range args {
		if err := profile.SetProfileEnabled(name, true); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}
		fmt.Fprintf(stdout, "[OK] %s: включен\n", name)
	}

	if hadErrors {
		return errors.New("some profiles had errors")
	}
	return nil
}

func cmdDisable(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt disable <name1> [name2] ...")
	}

	var hadErrors bool
	for _, name := range args {
		if err := profile.SetProfileEnabled(name, false); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", name, err)
			hadErrors = true
			continue
		}
		fmt.Fprintf(stdout, "[OK] %s: отключен\n", name)
	}

	if hadErrors {
		return errors.New("some profiles had errors")
	}
	return nil
}

func cmdDeviceID(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		if data, err := os.ReadFile(config.DeviceIDPath()); err == nil {
			id := strings.TrimSpace(string(data))
			if id != "" {
				fmt.Fprintf(stdout, "Текущий Device ID: %s\n", id)
				return nil
			}
		}
		fmt.Println("Device ID не установлен")
		fmt.Println("Использование: qwdtt device-id <16-символьный-hex-ID>")
		return nil
	}

	newID := strings.TrimSpace(args[0])

	if len(newID) != 16 {
		return errors.New("Device ID должен быть ровно 16 символов")
	}
	for _, c := range newID {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return errors.New("Device ID должен содержать только hex-символы (0-9, a-f)")
		}
	}

	newID = strings.ToLower(newID)

	oldID := ""
	if data, err := os.ReadFile(config.DeviceIDPath()); err == nil {
		oldID = strings.TrimSpace(string(data))
	}

	if err := os.WriteFile(config.DeviceIDPath(), []byte(newID), 0o600); err != nil {
		return fmt.Errorf("ошибка сохранения Device ID: %w", err)
	}

	if oldID != "" && oldID != newID {
		fmt.Fprintf(stdout, "[*] Старый Device ID: %s\n", oldID)
	}
	fmt.Fprintf(stdout, "[OK] Новый Device ID: %s\n", newID)
	return nil
}

func cmdRegenerateID(stdout io.Writer) error {
	deviceIDPath := config.DeviceIDPath()

	oldID := ""
	if data, err := os.ReadFile(deviceIDPath); err == nil {
		oldID = strings.TrimSpace(string(data))
	}

	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Errorf("ошибка генерации Device ID: %w", err)
	}
	newID := hex.EncodeToString(b)

	if err := os.WriteFile(deviceIDPath, []byte(newID), 0o600); err != nil {
		return fmt.Errorf("ошибка сохранения Device ID: %w", err)
	}

	if oldID != "" {
		fmt.Fprintf(stdout, "[*] Старый Device ID: %s\n", oldID)
	}
	fmt.Fprintf(stdout, "[OK] Новый Device ID: %s\n", newID)
	return nil
}

// --- Connection commands ---

// --- Connection commands ---

func cmdConnect(args []string, stdout, stderr io.Writer) error {
	// Parse flags
	params := connect.ConnectParams{
		Workers:        9,
		MTU:            1280,
		Mode:           "tun",
		SocksPort:      9050,
		Transport:      "udp",
		CaptchaMode:    "auto",
		DNS:            "yandex",
		LogFlag:        false,
		AutoStop:       false,
		AutoSwitch:     false,
		GoClientBinary: "",
		ObfsMode:       "audio",
	}

	var profileName string
	var positionalDomains []string

	i := 0
	for i < len(args) {
		arg := args[i]
		// Match flags by trimmed name, so both -flag and --flag are accepted.
		name := strings.TrimLeft(arg, "-")
		if !strings.HasPrefix(arg, "-") || name == "" {
			if profileName == "" {
				profileName = arg
			} else {
				positionalDomains = append(positionalDomains, arg)
			}
			i++
			continue
		}
		switch name {
		case "workers":
			i++
			if i >= len(args) {
				return errors.New("-workers requires a value")
			}
			fmt.Sscanf(args[i], "%d", &params.Workers)
		case "mtu":
			i++
			if i >= len(args) {
				return errors.New("-mtu requires a value")
			}
			fmt.Sscanf(args[i], "%d", &params.MTU)
		case "hashes":
			i++
			if i >= len(args) {
				return errors.New("-hashes requires a value")
			}
			params.Hashes = args[i]
		case "dns":
			i++
			if i >= len(args) {
				return errors.New("-dns requires a value")
			}
			params.DNS = args[i]
		case "captcha":
			i++
			if i >= len(args) {
				return errors.New("-captcha requires a value")
			}
			params.CaptchaMode = args[i]
		case "auto-switch":
			params.AutoSwitch = true
		case "toggle":
			params.AutoStop = true
		case "timeout":
			i++
			if i >= len(args) {
				return errors.New("-timeout requires a value")
			}
			var t int
			if _, err := fmt.Sscanf(args[i], "%d", &t); err != nil {
				return fmt.Errorf("invalid -timeout value: %w", err)
			}
			params.AutoSwitchTimeout = time.Duration(t) * time.Second
		case "mode":
			i++
			if i >= len(args) {
				return errors.New("-mode requires a value")
			}
			params.Mode = args[i]
		case "socks-port":
			i++
			if i >= len(args) {
				return errors.New("-socks-port requires a value")
			}
			if _, err := fmt.Sscanf(args[i], "%d", &params.SocksPort); err != nil || params.SocksPort <= 0 || params.SocksPort > 65535 {
				return fmt.Errorf("invalid -socks-port value %q", args[i])
			}
		case "socks-user":
			i++
			if i >= len(args) {
				return errors.New("-socks-user requires a value")
			}
			params.SocksUser = args[i]
		case "socks-password":
			i++
			if i >= len(args) {
				return errors.New("-socks-password requires a value")
			}
			params.SocksPass = args[i]
		case "pub", "public":
			params.SocksBindAddr = true
		case "listen":
			i++
			if i >= len(args) {
				return errors.New("-listen requires a value")
			}
			params.SocksListen = args[i]
		case "raw-port":
			i++
			if i >= len(args) {
				return errors.New("-raw-port requires a value")
			}
			params.RawPort = args[i]
		case "transport":
			i++
			if i >= len(args) {
				return errors.New("-transport requires a value")
			}
			params.Transport = args[i]
		case "log":
			params.LogFlag = true
		case "bl", "black-list":
			i++
			if i >= len(args) {
				return errors.New("-bl requires a value")
			}
			params.BlackList = args[i]
		case "bl-file", "black-list-file":
			i++
			if i >= len(args) {
				return errors.New("-bl-file requires a value")
			}
			params.BlackListFile = args[i]
		case "go-client-binary":
			i++
			if i >= len(args) {
				return errors.New("-go-client-binary requires a value")
			}
			params.GoClientBinary = args[i]
		case "notls":
			params.NoDTLS = true
		case "obfs":
			i++
			if i >= len(args) {
				return errors.New("-obfs requires a value")
			}
			params.ObfsMode = args[i]
		case "vk-auth":
			i++
			if i >= len(args) {
				return errors.New("-vk-auth requires a value")
			}
			params.VkAuthMode = args[i]
		case "vk-anon-path":
			i++
			if i >= len(args) {
				return errors.New("-vk-anon-path requires a value")
			}
			params.VkAnonPath = args[i]
		case "vk-creds-file":
			i++
			if i >= len(args) {
				return errors.New("-vk-creds-file requires a value")
			}
			params.VkCredsFile = args[i]
		case "teams-cache":
			i++
			if i >= len(args) {
				return errors.New("-teams-cache requires a value")
			}
			params.TeamsCacheFile = args[i]
		default:
			// Skip unknown flags with values
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
		}
		i++
	}

	params.ProfileName = profileName

	// Combine positional domains into blacklist
	if len(positionalDomains) > 0 {
		if params.BlackList != "" {
			params.BlackList += " " + strings.Join(positionalDomains, " ")
		} else {
			params.BlackList = strings.Join(positionalDomains, " ")
		}
	}

	result, err := connect.Connect(params, stdout)
	if err != nil {
		return err
	}
	if result != nil && result.Error != "" {
		return errors.New(result.Error)
	}
	return nil
}

func cmdDisconnect(args []string, stdout, stderr io.Writer) error {
	var profileName string
	all := false
	yes := false

	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			switch strings.TrimLeft(arg, "-") {
			case "all", "a":
				all = true
			case "y", "yes":
				yes = true
			}
		} else {
			profileName = arg
		}
	}

	if all {
		if profileName != "" {
			return errors.New("--all несовместим с указанием профиля")
		}
		if !yes {
			fmt.Print("Продолжить? [y/N]: ")
			var answer string
			fmt.Scanf("%s", &answer)
			answer = strings.ToLower(strings.TrimSpace(answer))
			if answer != "y" && answer != "yes" {
				fmt.Println("[OK] Отменено")
				return nil
			}
		}
		// Disconnect all - use legacy behavior
		return errors.New("disconnect --all: используйте Legacy-бинарник (go build .)")
	}

	if profileName == "" {
		profileName = config.GetActiveProfile()
	}

	// Collect running profiles (PID file + pgrep fallback via IsDaemonRunning)
	var running []string
	configDir := config.ConfigDir()
	readProfilesFromDir := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".json")
			if daemon.IsDaemonRunning(name) {
				running = append(running, name)
			}
		}
	}
	readProfilesFromDir(filepath.Join(configDir, "profiles"))
	readProfilesFromDir(filepath.Join(configDir, "ro-profiles"))
	if daemon.IsDaemonRunning("autoswitch") {
		running = append(running, "autoswitch")
	}

	wasExplicitlySpecified := profileName != ""

	// If no target profile found yet, or multiple running without explicit target
	if profileName == "" || (len(running) > 1 && !wasExplicitlySpecified) {
		if len(running) == 0 {
			return errors.New("Нет активного подключения и профиль не указан")
		}
		if len(running) == 1 {
			profileName = running[0]
		} else {
			// Interactive selection
			fmt.Println("Активные подключения:")
			for i, name := range running {
				fmt.Printf("  %d. %s\n", i+1, name)
			}
			fmt.Print("> ")
			var choice int
			if _, err := fmt.Scanf("%d", &choice); err != nil || choice < 1 || choice > len(running) {
				return errors.New("Неверный выбор")
			}
			profileName = running[choice-1]
		}
	}

	if !daemon.IsDaemonRunning(profileName) && profileName != "autoswitch" {
		return fmt.Errorf("профиль '%s' не запущен", profileName)
	}

	if !daemon.KillByPidFile(profileName) {
		fmt.Printf("[*] Pid файл не найден, fallback на pgrep...\n")
		daemon.KillByPgrep(profileName)
	}

	config.RemoveSplitCfg(profileName)

	if config.GetActiveProfile() == profileName {
		// Демон уже завершён — выполняем fallback kernel-cleanup для обоих
		// режимов (tun и raw). Каждая функция является no-op, если
		// соответствующего интерфейса нет, поэтому вызывать обе безопасно.
		if err := wireguard.TeardownWG(); err == nil {
			fmt.Fprintln(stdout, "[OK] WireGuard конфиг удалён")
		}
		coreraw.TeardownRawTUN()
		config.ClearActiveProfile()
	}

	// Уведомление об отключении отправляет сам демон при обработке stopCh
	// (NotifyDisconnectedSync, ограничение 1s) до своего завершения.
	fmt.Fprintln(stdout, "[OK] Отключено")
	return nil
}

func cmdSwitch(stdout, stderr io.Writer) error {
	if !daemon.IsDaemonRunning("autoswitch") {
		return errors.New("Авто-переключение не запущено. Используйте: qwdtt con -auto-switch")
	}

	pid, err := daemon.ReadPidForProfile("autoswitch")
	if err != nil || pid <= 0 {
		return errors.New("Не удалось определить PID autoswitch daemon")
	}

	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("Не удалось отправить сигнал autoswitch daemon: %w", err)
	}

	config.ClearAutoswitchCurrentProfile()
	fmt.Fprintln(stdout, "[OK] Переключение на следующий профиль...")
	return nil
}

func cmdDebug(args []string, stdout, stderr io.Writer) error {
	// Basic debug info
	fmt.Fprintf(stdout, "qWDTT-linux v1.5.1 debug info:\n")
	fmt.Fprintf(stdout, "  Config dir: %s\n", config.ConfigDir())
	fmt.Fprintf(stdout, "  Active profile: %s\n", config.GetActiveProfile())
	fmt.Fprintf(stdout, "  Autoswitch current: %s\n", config.GetAutoswitchCurrentProfile())

	// Check running daemons
	details := wireguard.GetRunningProfileDetails()
	if len(details) > 0 {
		fmt.Fprintln(stdout, "  Running daemons:")
		for name, d := range details {
			fmt.Fprintf(stdout, "    %s (PID: %d, mode: %s)\n", name, d.PID, d.Mode)
		}
	} else {
		fmt.Fprintln(stdout, "  No running daemons")
	}

	// Check interfaces
	if wireguard.IsKernelInterfaceActive() {
		fmt.Fprintln(stdout, "  WireGuard interface wg-qwdtt: active")
	} else {
		fmt.Fprintln(stdout, "  WireGuard interface wg-qwdtt: inactive")
	}
	if wireguard.RawIfaceActive() {
		fmt.Fprintln(stdout, "  Raw TUN interface raw-qwdtt: active")
	} else {
		fmt.Fprintln(stdout, "  Raw TUN interface raw-qwdtt: inactive")
	}

	return nil
}

func cmdLog(args []string, stdout, stderr io.Writer) error {
	numLines := 40
	follow := false

	var positional []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			switch strings.TrimLeft(a, "-") {
			case "f", "follow":
				follow = true
			case "n":
				// handled below
			}
		} else {
			positional = append(positional, a)
		}
	}

	// Parse -n value
	for i, a := range args {
		if strings.TrimLeft(a, "-") == "n" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			fmt.Sscanf(args[i+1], "%d", &numLines)
			break
		}
	}

	var name string
	if len(positional) > 0 {
		name = positional[0]
	} else {
		name = config.GetActiveProfile()
		if name == "" {
			name = "autoswitch"
		}
	}

	logFile := daemon.LogFilePath(name)

	data, err := os.ReadFile(logFile)
	if err != nil {
		return fmt.Errorf("не удалось прочитать лог '%s': %w", logFile, err)
	}

	content := string(data)

	if numLines > 0 {
		lines := strings.Split(content, "\n")
		if len(lines) > numLines {
			lines = lines[len(lines)-numLines:]
		}
		content = strings.Join(lines, "\n")
	}

	fmt.Print(content)

	if follow {
		if !strings.HasSuffix(content, "\n") {
			fmt.Println()
		}
		connect.TailLogFile(logFile)
	}

	return nil
}

func cmdTest(args []string, stdout, stderr io.Writer) error {
	return test.Test(args, stdout)
}

func cmdShare(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt share <name> [-qwdtt|-q]")
	}
	name := args[0]
	useQwdtt := false
	for _, a := range args[1:] {
		if strings.TrimLeft(a, "-") == "qwdtt" || strings.TrimLeft(a, "-") == "q" {
			useQwdtt = true
		}
	}
	prof, err := profile.LoadProfile(name)
	if err != nil {
		return fmt.Errorf("не удалось загрузить профиль '%s': %w", name, err)
	}
	if useQwdtt {
		link := &utils.WdttLink{
			IP:       strings.Split(prof.PeerAddr, ":")[0],
			DTLSPort: strings.Split(prof.PeerAddr, ":")[1],
			Password: prof.Password,
			Hashes:   prof.Hashes,
			Name:     name,
			Workers:  prof.Workers,
			Port:     strings.TrimPrefix(prof.Listen, "127.0.0.1:"),
		}
		fmt.Fprintln(stdout, utils.BuildQwdttConfigURL(link))
	} else {
		fmt.Fprintf(stdout, "wdtt://%s:%s:%s#%s\n", linkIP(prof.PeerAddr), linkPort(prof.PeerAddr), prof.Password, name)
	}
	return nil
}

func linkIP(peer string) string {
	parts := strings.Split(peer, ":")
	return parts[0]
}

func linkPort(peer string) string {
	parts := strings.Split(peer, ":")
	if len(parts) > 1 {
		return parts[1]
	}
	return ""
}

func cmdImport(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt import <file.json> [-dry-run]")
	}

	path := args[0]
	dryRun := false
	for _, a := range args[1:] {
		if strings.TrimLeft(a, "-") == "dry-run" {
			dryRun = true
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("не удалось загрузить файл: %w", err)
	}

	var entries []subscription.SubscriptionEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		// Try as subscription JSON
		var sub subscription.SubscriptionJSON
		if err2 := json.Unmarshal(data, &sub); err2 == nil {
			entries = sub.Profiles
			if len(entries) == 0 {
				entries = sub.Servers
			}
		} else {
			return fmt.Errorf("не удалось распарсить JSON: %w", err)
		}
	}

	if len(entries) == 0 {
		fmt.Println("[!] В файле нет профилей")
		return nil
	}

	var imported, skipped int
	for _, entry := range entries {
		name := utils.NormalizeImportName(entry.Name)
		if name == "" {
			fmt.Fprintf(os.Stderr, "[!] Пропущен профиль с пустым именем\n")
			skipped++
			continue
		}

		finalName := name
		counter := 1
		for {
			_, err := profile.LoadProfile(finalName)
			if err != nil {
				break
			}
			finalName = fmt.Sprintf("%s(%d)", name, counter)
			counter++
		}

		if finalName != name {
			fmt.Printf("[*] Конфликт имени: '%s' → '%s'\n", name, finalName)
		}

		password := entry.Password
		if password == "" {
			password = entry.Pass
		}

		hashesStr := entry.Hashes
		if hashesStr == "" {
			hashesStr = entry.VKHashes
		}
		var hashes []string
		for _, h := range strings.Split(hashesStr, ",") {
			h = strings.TrimSpace(h)
			if h != "" {
				hashes = append(hashes, h)
			}
		}

		workers := entry.Workers
		if workers <= 0 && entry.WorkersPerHash > 0 {
			workers = entry.WorkersPerHash * len(hashes)
		}
		if workers <= 0 {
			workers = utils.DefaultWorkers
		}

		listenPort := entry.ListenPort
		if listenPort <= 0 {
			listenPort = entry.Port
		}
		if listenPort <= 0 {
			listenPort = 9000
		}

		prof := profile.ProfileData{
			PeerAddr: entry.Peer,
			Password: password,
			Hashes:   hashes,
			Listen:   fmt.Sprintf("127.0.0.1:%d", listenPort),
			Workers:  workers,
			DeviceID: config.GetOrCreateDeviceID(),
		}

		if dryRun {
			fmt.Printf("[DRY-RUN] %s: peer=%s hashes=%d listen=%s groups=%v\n",
				finalName, prof.PeerAddr, len(prof.Hashes), prof.Listen, prof.Groups)
			imported++
			continue
		}

		if err := profile.SaveProfile(finalName, prof); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Не удалось сохранить профиль '%s': %v\n", finalName, err)
			skipped++
			continue
		}
		fmt.Printf("[OK] Профиль '%s' импортирован\n", finalName)
		imported++
	}

	fmt.Fprintf(stdout, "\nИмпортировано: %d, пропущено: %d\n", imported, skipped)
	return nil
}

func cmdBl(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt bl <list|add|remove|find|init|load|unload> ...")
	}

	// Separate flags from positional args (flags can appear after subcommand).
	flagArgs, positionals := splitFlagsAndArgsBl(args[1:])

	blFile := ""
	profile := ""
	reload := false
	assumeYes := false

	i := 0
	for i < len(flagArgs) {
		arg := flagArgs[i]
		// Match flags by trimmed name, so both -flag and --flag are accepted.
		switch strings.TrimLeft(arg, "-") {
		case "file", "f":
			i++
			if i >= len(flagArgs) {
				return errors.New("-file requires a value")
			}
			blFile = flagArgs[i]
		case "profile", "p":
			i++
			if i >= len(flagArgs) {
				return errors.New("-profile requires a value")
			}
			profile = flagArgs[i]
		case "reload", "r":
			reload = true
		case "y", "yes":
			assumeYes = true
		default:
			return fmt.Errorf("unknown bl flag: %s", arg)
		}
		i++
	}

	subcmd := args[0]
	switch args[0] {
	case "list":
		return blList(blFile, profile, stdout)
	case "add":
		return blAdd(positionals, blFile, profile, reload, assumeYes, stdout, stderr)
	case "remove", "rm":
		return blRemove(positionals, blFile, profile, reload, assumeYes, stdout, stderr)
	case "find":
		return blFind(positionals, blFile, profile, stdout)
	case "init":
		return blInit(positionals, blFile, stdout)
	case "load":
		return blLoad(positionals, blFile, profile, stdout, stderr)
	case "unload":
		return blUnload(profile, blFile, assumeYes, stdout, stderr)
	default:
		return fmt.Errorf("unknown bl command: %s", subcmd)
	}
}

// blFilePath returns the default bypass-routes file path.
func blDefaultFilePath() string {
	return filepath.Join(daemon.PidFilesDir(), "qwdtt_bl.json")
}

// blResolveFile resolves the bl-file path: -file flag, or default.
func blResolveFile(blFile string) string {
	if blFile != "" {
		expanded, err := utils.ExpandPath(blFile)
		if err == nil && expanded != "" {
			return expanded
		}
		return blFile
	}
	return blDefaultFilePath()
}

// blResolveProfile resolves the target profile: -profile flag, or auto-detect running.
func blResolveProfile(targetProfile string) (string, error) {
	if targetProfile != "" {
		return targetProfile, nil
	}
	for _, name := range profile.ListAllProfileNames() {
		if daemon.IsDaemonRunning(name) {
			return name, nil
		}
	}
	return "", errors.New("не удалось автоматически определить профиль; укажите -profile")
}

// blFileData represents the bypass-routes JSON file.
type blFileData struct {
	BypassRoutes []string `json:"bypassRoutes"`
}

// blReadDomains reads domains from the bl-file.
func blReadDomains(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var d blFileData
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	return d.BypassRoutes, nil
}

// blWriteDomains writes domains to the bl-file.
func blWriteDomains(path string, domains []string) error {
	data, err := json.MarshalIndent(blFileData{BypassRoutes: domains}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// blList prints domains from the bl-file or split-cfg.
func blList(blFile, profile string, stdout io.Writer) error {
	path := blResolveFile(blFile)
	domains, err := blReadDomains(path)
	if err != nil {
		return err
	}
	if len(domains) == 0 {
		if profile == "" {
			profile, _ = blResolveProfile("")
		}
		if profile != "" {
			_, blFileFromCfg, _, _, appliedDomains := config.ReadSplitCfgFull(profile)
			if blFileFromCfg != "" {
				domains2, err2 := blReadDomains(blFileFromCfg)
				if err2 == nil && len(domains2) > 0 {
					domains = domains2
					path = blFileFromCfg
				}
			}
			if len(domains) == 0 && len(appliedDomains) > 0 {
				domains = appliedDomains
			}
		}
	}
	if len(domains) == 0 {
		fmt.Println("Bypass-route домены не найдены")
		return nil
	}
	fmt.Printf("Bypass-route домены (%s):\n", path)
	for _, d := range domains {
		fmt.Println(d)
	}
	return nil
}

// blAdd adds domains to the bl-file.
func blAdd(domains []string, blFile, profile string, reload, assumeYes bool, stdout, stderr io.Writer) error {
	if len(domains) == 0 {
		return errors.New("bl add: укажите домены")
	}
	path := blResolveFile(blFile)
	existing, err := blReadDomains(path)
	if err != nil {
		return err
	}
	if existing == nil {
		existing = []string{}
	}
	existingSet := make(map[string]bool)
	for _, d := range existing {
		existingSet[d] = true
	}
	added := 0
	for _, d := range domains {
		if !existingSet[d] {
			existing = append(existing, d)
			existingSet[d] = true
			added++
		}
	}
	if err := blWriteDomains(path, existing); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[OK] Добавлено %d доменов в %s\n", added, path)
	if reload {
		prof, err := blResolveProfile(profile)
		if err != nil {
			return err
		}
		sockPath := daemon.SocketPath(prof)
		absPath, err := filepath.Abs(path)
		if err != nil {
			absPath = path
		}
		if err := captcha.WaitForSocket(sockPath, 5*time.Second); err != nil {
			return fmt.Errorf("сокет демона не доступен: %w", err)
		}
		reply, err := captcha.SendBlReload(sockPath, absPath)
		if err != nil {
			return fmt.Errorf("bl reload: %w", err)
		}
		fmt.Fprintln(stdout, reply)
	}
	return nil
}

// blRemove removes domains from the bl-file.
func blRemove(domains []string, blFile, profile string, reload, assumeYes bool, stdout, stderr io.Writer) error {
	if len(domains) == 0 {
		return errors.New("bl remove: укажите домены")
	}
	path := blResolveFile(blFile)
	existing, err := blReadDomains(path)
	if err != nil {
		return err
	}
	if existing == nil {
		fmt.Println("Bypass-route файл пуст")
		return nil
	}
	removeSet := make(map[string]bool)
	for _, d := range domains {
		removeSet[d] = true
	}
	var kept []string
	removed := 0
	for _, d := range existing {
		if removeSet[d] {
			removed++
		} else {
			kept = append(kept, d)
		}
	}
	if removed == 0 {
		fmt.Println("Домены не найдены в файле")
		return nil
	}
	if !assumeYes {
		fmt.Printf("Удалить %d доменов из %s? (y/N): ", removed, path)
		var resp string
		fmt.Scanln(&resp)
		if strings.ToLower(strings.TrimSpace(resp)) != "y" && strings.ToLower(strings.TrimSpace(resp)) != "yes" {
			fmt.Println("Отменено")
			return nil
		}
	}
	if err := blWriteDomains(path, kept); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[OK] Удалено %d доменов из %s\n", removed, path)
	if reload {
		prof, err := blResolveProfile(profile)
		if err != nil {
			return err
		}
		sockPath := daemon.SocketPath(prof)
		absPath, err := filepath.Abs(path)
		if err != nil {
			absPath = path
		}
		if err := captcha.WaitForSocket(sockPath, 5*time.Second); err != nil {
			return fmt.Errorf("сокет демона не доступен: %w", err)
		}
		reply, err := captcha.SendBlReload(sockPath, absPath)
		if err != nil {
			return fmt.Errorf("bl reload: %w", err)
		}
		fmt.Fprintln(stdout, reply)
	}
	return nil
}

// blFind checks if domains exist in the bl-file.
func blFind(domains []string, blFile, profile string, stdout io.Writer) error {
	if len(domains) == 0 {
		return errors.New("bl find: укажите домены")
	}
	path := blResolveFile(blFile)
	existing, err := blReadDomains(path)
	if err != nil {
		return err
	}
	if existing == nil {
		existing = []string{}
	}
	existingSet := make(map[string]bool)
	for _, d := range existing {
		existingSet[d] = true
	}
	found := false
	for _, d := range domains {
		if existingSet[d] {
			fmt.Printf("[OK] %s найден в %s\n", d, path)
			found = true
		} else {
			fmt.Printf("[ ] %s не найден в %s\n", d, path)
		}
	}
	if !found {
		fmt.Println("Ни один из запрошенных доменов не найден")
	}
	return nil
}

// blInit creates a new bypass-routes file.
func blInit(positionals []string, blFile string, stdout io.Writer) error {
	path := blResolveFile(blFile)
	if len(positionals) > 0 {
		path = positionals[0]
		expanded, err := utils.ExpandPath(path)
		if err == nil && expanded != "" {
			path = expanded
		}
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("файл %s уже существует", path)
	}
	if err := blWriteDomains(path, []string{}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[OK] Создан файл обхода: %s\n", path)
	return nil
}

// blLoad hot-reloads the bl-file for a running daemon.
func blLoad(positionals []string, blFile, profile string, stdout, stderr io.Writer) error {
	if len(positionals) < 1 {
		return errors.New("bl load: укажите путь к bl-file")
	}
	path := positionals[0]
	expanded, err := utils.ExpandPath(path)
	if err == nil && expanded != "" {
		path = expanded
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("файл %s не найден: %w", path, err)
	}
	prof, err := blResolveProfile(profile)
	if err != nil {
		return err
	}
	sockPath := daemon.SocketPath(prof)
	if err := captcha.WaitForSocket(sockPath, 5*time.Second); err != nil {
		return fmt.Errorf("сокет демона не доступен: %w", err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	reply, err := captcha.SendBlReload(sockPath, absPath)
	if err != nil {
		return fmt.Errorf("bl reload: %w", err)
	}
	fmt.Fprintln(stdout, reply)
	return nil
}

// blUnload drops file-based domains, keeping only inline -bl domains.
func blUnload(profile, blFile string, assumeYes bool, stdout, stderr io.Writer) error {
	prof, err := blResolveProfile(profile)
	if err != nil {
		return err
	}
	_, blFileFromCfg, _, _, _ := config.ReadSplitCfgFull(prof)
	if blFileFromCfg == "" && !assumeYes {
		fmt.Printf("Профиль '%s' не имеет bl-file. Продолжить? (y/N): ", prof)
		var resp string
		fmt.Scanln(&resp)
		if strings.ToLower(strings.TrimSpace(resp)) != "y" && strings.ToLower(strings.TrimSpace(resp)) != "yes" {
			fmt.Println("Отменено")
			return nil
		}
	}
	if err := config.WriteSplitCfg(prof, "", "", nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[OK] Разгрузка bl-file для профиля '%s'\n", prof)
	if blFile != "" {
		fmt.Fprintf(stdout, "Оставлены только inline домены: %s\n", blFile)
	}
	return nil
}

// splitFlagsAndArgsBl separates bl flags from positional arguments.
func splitFlagsAndArgsBl(args []string) ([]string, []string) {
	var flagArgs []string
	var positionals []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") && args[i] != "-" {
			flagArgs = append(flagArgs, args[i])
			name := strings.TrimLeft(args[i], "-")
			if name == "file" || name == "f" || name == "profile" || name == "p" {
				if i+1 < len(args) {
					flagArgs = append(flagArgs, args[i+1])
					i++
				}
			}
		} else {
			positionals = append(positionals, args[i])
		}
	}
	return flagArgs, positionals
}

func cmdSubscription(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt subscription <add|remove|show|move|update> ...")
	}

	switch args[0] {
	case "show", "sh":
		if len(args) >= 2 {
			name := args[1]
			sub, err := subscription.LoadSubscription(name)
			if err != nil {
				return fmt.Errorf("не удалось загрузить подписку '%s': %w", name, err)
			}
			profiles := subscription.ProfilesInSubscription(name)
			fmt.Printf("Подписка: %s\n", sub.SubscriptionName)
			fmt.Printf("  URL: %s\n", sub.URL)
			if sub.Description != "" {
				fmt.Printf("  Описание: %s\n", sub.Description)
			}
			fmt.Printf("  Профилей: %d\n", len(profiles))
			for _, p := range profiles {
				fmt.Printf("    - %s\n", p)
			}
			fmt.Printf("  Трафик: %.2f/%.2f МБ\n", sub.TrafficUsedMb, sub.TrafficLimitMb)
			if sub.UpdatedAt != "" {
				fmt.Printf("  Обновлён: %s\n", sub.UpdatedAt)
			}
			if sub.LastFetch != "" {
				fmt.Printf("  Последняя проверка: %s\n", sub.LastFetch)
			}
			if sub.Version > 0 {
				fmt.Printf("  Версия: %d\n", sub.Version)
			}
			return nil
		}
		subs := subscription.ListSubscriptions()
		if len(subs) == 0 {
			fmt.Println("Подписки не найдены")
			return nil
		}
		for _, s := range subs {
			sub, err := subscription.LoadSubscription(s)
			if err != nil {
				fmt.Printf("  %s (ошибка загрузки: %v)\n", s, err)
				continue
			}
			profiles := subscription.ProfilesInSubscription(s)
			fmt.Printf("  %s — %d профилей, URL: %s\n", s, len(profiles), sub.URL)
		}
		return nil
	case "add":
		yes := false
		args := args[1:]
		// Parse -y/--yes flag
		var cleanArgs []string
		for i := 0; i < len(args); i++ {
			if n := strings.TrimLeft(args[i], "-"); strings.HasPrefix(args[i], "-") && (n == "y" || n == "yes") {
				yes = true
			} else {
				cleanArgs = append(cleanArgs, args[i])
			}
		}
		args = cleanArgs

		if len(args) == 0 {
			return errors.New("usage: qwdtt sub add <url> [-y]\n       qwdtt sub add <name> <url> [-y]")
		}

		var name, url string
		if len(args) == 1 {
			url = args[0]
			// Name from JSON — fetch first to get the declared name
			n, err := subscription.SubscriptionNameFromURL(url)
			if err != nil {
				return fmt.Errorf("не удалось получить имя подписки из URL: %w", err)
			}
			name = n
			fmt.Fprintf(stdout, "[*] Подписка: %s\n", name)
			fmt.Fprintf(stdout, "[*] URL: %s\n", url)

			if existing, err := subscription.LoadSubscription(name); err == nil {
				fmt.Fprintf(stdout, "[*] Подписка '%s' уже существует (URL: %s)\n", name, existing.URL)
				if existing.URL == url {
					fmt.Fprintln(stdout, "[*] URL совпадает")
				} else {
					fmt.Fprintf(stdout, "[*] URL изменён: %s → %s\n", existing.URL, url)
				}
				if !yes {
					fmt.Fprintf(stdout, "Обновить подписку '%s'? [y/N]: ", name)
					var answer string
					fmt.Scanln(&answer)
					if strings.ToLower(strings.TrimSpace(answer)) != "y" &&
						strings.ToLower(strings.TrimSpace(answer)) != "yes" {
						fmt.Fprintln(stdout, "[OK] Отменено")
						return nil
					}
				}
			} else if !yes {
				fmt.Fprintf(stdout, "Добавить подписку '%s'? [y/N]: ", name)
				var answer string
				fmt.Scanln(&answer)
				if strings.ToLower(strings.TrimSpace(answer)) != "y" &&
					strings.ToLower(strings.TrimSpace(answer)) != "yes" {
					fmt.Fprintln(stdout, "[OK] Отменено")
					return nil
				}
			}
		} else {
			name = args[0]
			url = args[1]
			// Explicit name — check if subscription already exists
			if existing, err := subscription.LoadSubscription(name); err == nil {
				fmt.Fprintf(stdout, "[*] Подписка '%s' уже существует (URL: %s)\n", name, existing.URL)
				if existing.URL == url {
					fmt.Fprintln(stdout, "[*] URL совпадает")
				} else {
					fmt.Fprintf(stdout, "[*] URL изменён: %s → %s\n", existing.URL, url)
				}
				if !yes {
					fmt.Fprintf(stdout, "Обновить подписку '%s'? [y/N]: ", name)
					var answer string
					fmt.Scanln(&answer)
					if strings.ToLower(strings.TrimSpace(answer)) != "y" &&
						strings.ToLower(strings.TrimSpace(answer)) != "yes" {
						fmt.Fprintln(stdout, "[OK] Отменено")
						return nil
					}
				}
			}
		}

		created, removed, err := subscription.ApplySubscription(name, url)
		if err != nil {
			return fmt.Errorf("не удалось добавить подписку: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] Подписка '%s': создано %d профилей, удалено %d\n", name, len(created), len(removed))
		return nil
	case "remove", "rm":
		yes := false
		args := args[1:]
		var cleanArgs []string
		for i := 0; i < len(args); i++ {
			if n := strings.TrimLeft(args[i], "-"); strings.HasPrefix(args[i], "-") && (n == "y" || n == "yes") {
				yes = true
			} else {
				cleanArgs = append(cleanArgs, args[i])
			}
		}
		args = cleanArgs

		if len(args) < 1 {
			return errors.New("usage: qwdtt sub remove <name> [-y]")
		}
		name := args[0]
		if !subscription.IsSubscriptionName(name) {
			return fmt.Errorf("подписка '%s' не найдена", name)
		}
		if !yes {
			fmt.Fprintf(stdout, "Удалить подписку '%s' и все её профили? [y/N]: ", name)
			var answer string
			fmt.Scanln(&answer)
			if strings.ToLower(strings.TrimSpace(answer)) != "y" &&
				strings.ToLower(strings.TrimSpace(answer)) != "yes" {
				fmt.Fprintln(stdout, "[OK] Отменено")
				return nil
			}
		}
		subDir := filepath.Join(config.ConfigDir(), "subscriptions")
		if err := os.Remove(filepath.Join(subDir, name+".json")); err != nil {
			return fmt.Errorf("не удалось удалить подписку: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] Подписка '%s' удалена\n", name)
		return nil
	case "move", "mv":
		if len(args) < 3 {
			return errors.New("usage: qwdtt sub move <old> <new>")
		}
		oldName := args[1]
		newName := args[2]
		subDir := filepath.Join(config.ConfigDir(), "subscriptions")
		if err := os.Rename(filepath.Join(subDir, oldName+".json"), filepath.Join(subDir, newName+".json")); err != nil {
			return fmt.Errorf("не удалось переименовать подписку: %w", err)
		}
		fmt.Fprintf(stdout, "[OK] Подписка '%s' переименована в '%s'\n", oldName, newName)
		return nil
	case "update", "upd":
		yes := false
		args := args[1:]
		var cleanArgs []string
		for i := 0; i < len(args); i++ {
			if n := strings.TrimLeft(args[i], "-"); strings.HasPrefix(args[i], "-") && (n == "y" || n == "yes") {
				yes = true
			} else {
				cleanArgs = append(cleanArgs, args[i])
			}
		}
		args = cleanArgs

		var names []string
		if len(args) == 0 {
			names = subscription.ListSubscriptions()
			if len(names) == 0 {
				fmt.Println("Нет подписок для обновления")
				return nil
			}
		} else {
			names = args
		}

		for _, name := range names {
			sub, err := subscription.LoadSubscription(name)
			if err != nil {
				fmt.Fprintf(stderr, "[ERROR] Подписка '%s' не найдена\n", name)
				continue
			}

			if !yes {
				fmt.Fprintf(stdout, "Обновить подписку '%s' (URL: %s)? [y/N]: ", name, sub.URL)
				var answer string
				fmt.Scanln(&answer)
				if strings.ToLower(strings.TrimSpace(answer)) != "y" &&
					strings.ToLower(strings.TrimSpace(answer)) != "yes" {
					fmt.Fprintf(stdout, "[*] Пропущена: %s\n", name)
					continue
				}
			}

			fmt.Fprintf(stdout, "[*] Обновление подписки '%s'...\n", name)
			created, removed, err := subscription.ApplySubscription(name, sub.URL)
			if err != nil {
				fmt.Fprintf(stderr, "[ERROR] %s: %v\n", name, err)
				continue
			}
			fmt.Fprintf(stdout, "[OK] Подписка '%s' обновлена: создано %d профилей, удалено %d\n", name, len(created), len(removed))
		}
		return nil
	default:
		return fmt.Errorf("subscription %s: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса", args[0])
	}
}
