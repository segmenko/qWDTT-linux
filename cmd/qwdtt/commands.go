package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/subscription"
	"github.com/qwdtt/qwdtt/internal/utils"
)

var usageTail = `
Profile Management:
  add <name> <wdtt://... or "qwdtt://config?name=...">  Add or renew a profile
  edit <name1> [name2] ...    Edit existing profiles (alias: none)
  remove <name1> [name2] ...  Remove profiles (alias: rm)
  move <old_name> <new_name>  Rename a profile (alias: mv)
  list [<group1> ...] [flags] Show profiles (alias: ls)
  show <name1> [name2] ...    Show profile details (alias: sh)
  share <name> [-qwdtt|-q]    Show profile share link and QR code
  enable <name1> [name2] ...  Enable profiles (alias: en)
  disable <name1> [name2] ... Disable profiles (alias: dis)
  import <file>               Import profiles from JSON or ZIP file

Subscription:
  subscription <add|remove|show|move|update>  Manage subscriptions (alias: sub)

Connection:
  connect [profile] [flags]   Connect to VPN (alias: con)
  disconnect [profile] [--all]  Disconnect from VPN (alias: discon)
  switch                      Switch to next profile (alias: sw)
  log [profile] [-n N] [-f]   Show daemon log (alias: lg)
  debug                       Show debug information (alias: deb)
  test [profile...] [flags]   Test profile connectivity

Device ID:
  device-id [id]              Show or set Device ID (alias: id)
  regenerate-id               Generate a new Device ID

General:
  version                     Show version
  help                        Show this message
`

var fullUsage = `qWDTT-linux v%s - VPN client via VK TURN servers

Usage:  qwdtt [OPTIONS] COMMAND

Config commands:
  check <file>        Validate a YAML configuration file
  schema              Print the JSON Schema for configuration
  schema <kind> <type> Print the JSON Schema for a module (transport|inbound <type>)` + usageTail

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
		PeerAddr:  link.IP + ":" + link.DTLSPort,
		Password:  link.Password,
		Hashes:    link.Hashes,
		Listen:    listen,
		Workers:   workers,
		DeviceID:  devID,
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
		if a == "-y" || a == "--yes" {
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
		name      string
		peer      string
		hashes    int
		status    string
		priority  int
		groups    []string
		active    bool
		readOnly  bool
		subscription string
	}

	var regularProfiles []profileInfo
	var readOnlyProfiles []profileInfo
	var subscriptionProfiles []profileInfo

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
			enabled := profile.IsProfileEnabled(name)
			status := "enabled"
			if !enabled {
				status = "disabled"
			}
			info := profileInfo{
				name:         name,
				peer:         prof.PeerAddr,
				hashes:       len(prof.Hashes),
				status:       status,
				priority:     prof.Priority,
				groups:       prof.Groups,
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
		}
	}

	readProfilesFromDir(profilesDir, false)
	readProfilesFromDir(roProfilesDir, true)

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

	printProfiles := func(profiles []profileInfo, title string) {
		if len(profiles) == 0 {
			return
		}
		fmt.Fprintf(stdout, "\n%s:\n", title)
		for _, p := range profiles {
			activeMarker := " "
			if p.active {
				activeMarker = "*"
			}
			groupsStr := ""
			if len(p.groups) > 0 {
				groupsStr = fmt.Sprintf(" [%s]", strings.Join(p.groups, ", "))
			}
			fmt.Fprintf(stdout, " %s %s  %d хешей  [%s]  priority: %-3d%s\n",
				activeMarker, p.name, p.hashes, p.status, p.priority, groupsStr)
		}
	}

	printProfiles(regularProfiles, "Профили")
	printProfiles(subscriptionProfiles, "Подписки")
	printProfiles(readOnlyProfiles, "Read-only профили")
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

func cmdConnect(args []string, stdout, stderr io.Writer) error {
	return fmt.Errorf("connect: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdDisconnect(args []string, stdout, stderr io.Writer) error {
	return fmt.Errorf("disconnect: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdSwitch(stdout, stderr io.Writer) error {
	return fmt.Errorf("switch: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdDebug(args []string, stdout, stderr io.Writer) error {
	return fmt.Errorf("debug: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdLog(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		name := config.GetActiveProfile()
		if name == "" {
			name = "autoswitch"
		}
		logFile := daemon.LogFilePath(name)
		data, err := os.ReadFile(logFile)
		if err != nil {
			return fmt.Errorf("не удалось прочитать лог '%s': %w", logFile, err)
		}
		fmt.Print(string(data))
		return nil
	}
	name := args[0]
	logFile := daemon.LogFilePath(name)
	data, err := os.ReadFile(logFile)
	if err != nil {
		return fmt.Errorf("не удалось прочитать лог '%s': %w", logFile, err)
	}
	fmt.Print(string(data))
	return nil
}

func cmdTest(args []string, stdout, stderr io.Writer) error {
	return fmt.Errorf("test: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdShare(args []string, stdout io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt share <name> [-qwdtt|-q]")
	}
	name := args[0]
	useQwdtt := false
	for _, a := range args[1:] {
		if a == "-qwdtt" || a == "-q" {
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
		return errors.New("usage: qwdtt import <file>")
	}
	return fmt.Errorf("import: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdBl(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt bl <list|add|remove|find|init|load|unload> ...")
	}
	return fmt.Errorf("bl: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса")
}

func cmdSubscription(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: qwdtt subscription <add|remove|show|move|update> ...")
	}
	switch args[0] {
	case "show", "sh":
		subs := subscription.ListSubscriptions()
		if len(subs) == 0 {
			fmt.Println("Подписки не найдены")
			return nil
		}
		for _, s := range subs {
			fmt.Println(s)
		}
		return nil
	default:
		return fmt.Errorf("subscription %s: не реализован в новой структуре cmd/qwdtt. Используйте Legacy-бинарник (go build .) или дождитесь полного переноса", args[0])
	}
}
