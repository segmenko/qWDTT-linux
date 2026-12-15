package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/qwdtt/qwdtt/internal/captcha"
	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/utils"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// blStdin is the confirmation input for bl remove; swapped in tests.
var blStdin io.Reader = os.Stdin

const blUsage = "Usage: qwdtt bl <add|list|remove|find|init|load|unload> [options] [paths/domains...]\n" +
	"  list (ls), add, remove (rm), find (fd), init, load <path>, unload [-p PROFILE]\n" +
	"  -f, --file PATH   Path to bypass routes JSON file (required, except for init/load)\n" +
	"  -p, --profile PROFILE  Target a specific running profile's bl-file\n" +
	"  -r, --reload          Hot-reload bl-file to the running daemon after changes (tun/raw/socks)"

func cmdBl(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New(blUsage)
	}

	fs := flag.NewFlagSet("bl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var file string
	fs.StringVar(&file, "file", "", "Path to bypass routes JSON file (required)")
	fs.StringVar(&file, "f", "", "Alias for -file")
	yes := fs.Bool("y", false, "Skip confirmation prompt (remove only)")
	fs.BoolVar(yes, "yes", false, "Alias for -y")
	profile := fs.String("profile", "", "Target a specific running profile's bl-file (works for socks)")
	fs.StringVar(profile, "p", "", "Alias for -profile")
	reload := fs.Bool("reload", false, "Hot-reload bl-file to the running daemon after changes (tun/raw/socks)")
	fs.BoolVar(reload, "r", false, "Alias for --reload")

	flagArgs, positionals := splitFlagsAndArgsBl(fs, args)
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}

	sub := ""
	if len(positionals) > 0 {
		sub = positionals[0]
		positionals = positionals[1:]
	}

	switch sub {
	case "init":
		return blInit(positionals, file, stdout)
	case "load":
		rawPath := file
		if len(positionals) > 0 && positionals[0] != "" {
			rawPath = positionals[0]
		}
		if rawPath == "" {
			// No explicit path: reload the target profile's bl-file
			// (this is the form suggested by `bl list` pending hints).
			if *profile != "" {
				rawPath = getBlFileForProfile(*profile)
				if rawPath == "" {
					return fmt.Errorf("[ERROR] bl-file не найден для профиля %q: профиль не запущен или не использует -bl-file", *profile)
				}
			} else {
				rawPath = getCurrentBlFile()
			}
		}
		if rawPath == "" {
			return errors.New("[ERROR] Путь к bl-file не указан.\nИспользуйте: qwdtt bl load [-p PROFILE] <path>")
		}
		if *profile == "" {
			if _, _, _, err := resolveBlSocket(""); err != nil {
				return fmt.Errorf("[ERROR] Нет запущенного профиля TUN/RAW для hot-reload.\nУкажите -p/--profile PROFILE или запустите профиль в режиме TUN/RAW.\n%w", err)
			}
			fmt.Fprintln(stderr, "[*] Hot-reload для текущего профиля TUN/RAW")
		}
		return blLoad(rawPath, *profile, stdout, stderr)
	case "unload":
		if len(positionals) > 0 {
			return errors.New("Usage: qwdtt bl unload [-p|--profile PROFILE]")
		}
		if *profile == "" && getCurrentBlFile() == "" {
			return errors.New("[ERROR] Нет запущенного профиля TUN/RAW для unload.\nУкажите -p/--profile PROFILE или запустите профиль в режиме TUN/RAW.")
		}
		if *profile != "" {
			fmt.Fprintf(stderr, "[*] Hot-reload для профиля %q\n", *profile)
		}
		return sendBlReloadCommand(*profile, "", stdout, stderr)
	}

	// list/add/remove/find require a bl-file: -file, -p, or auto-detected.
	if *profile != "" {
		if file != "" {
			return errors.New("[ERROR] нельзя использовать -p/--profile и -f/--file одновременно")
		}
		file = getBlFileForProfile(*profile)
		if file == "" {
			return fmt.Errorf("[ERROR] bl-file не найден для профиля %q: профиль не запущен или не использует -bl-file", *profile)
		}
		fmt.Fprintf(stderr, "[*] Используется bl-file профиля %q: %s\n", *profile, file)
	} else if file == "" {
		file = getCurrentBlFile()
		if file != "" {
			fmt.Fprintf(stderr, "[*] Используется bl-file текущего профиля TUN/RAW: %s\n", file)
		}
	}
	if file == "" {
		return errors.New(blUsage)
	}

	switch sub {
	case "list", "ls":
		if len(positionals) > 0 {
			return fmt.Errorf("[ERROR] list не принимает позиционные аргументы: %v", positionals)
		}
		return blList(file, stdout)
	case "add":
		if len(positionals) == 0 {
			return errors.New("Usage: qwdtt bl add <domain1> [domain2...] -file/-f PATH [-r]")
		}
		return blAdd(positionals, file, *reload, *profile, stdout, stderr)
	case "remove", "rm":
		if len(positionals) == 0 {
			return errors.New("Usage: qwdtt bl remove <domain1> [domain2...] -file/-f PATH [-y] [-r]")
		}
		return blRemove(positionals, file, *yes, *reload, *profile, stdout, stderr)
	case "find", "fd":
		if len(positionals) == 0 {
			return errors.New("Usage: qwdtt bl find <domain1> [domain2...] -file/-f PATH")
		}
		return blFind(positionals, file, stdout)
	default:
		return fmt.Errorf("[ERROR] неизвестная подкоманда '%s'. Доступные: add, list, remove, find, init, load, unload", sub)
	}
}

// splitFlagsAndArgsBl separates flag arguments from positional arguments,
// handling interspersed ordering (flags may appear after positional args).
func splitFlagsAndArgsBl(fs *flag.FlagSet, args []string) (flagArgs []string, positionals []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") && arg != "-" {
			if strings.Contains(arg, "=") {
				flagArgs = append(flagArgs, arg)
				continue
			}
			name := strings.TrimLeft(arg, "-")
			isBool := false
			if f := fs.Lookup(name); f != nil {
				if bv, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bv.IsBoolFlag() {
					isBool = true
				}
			}
			if name == "h" || name == "help" {
				isBool = true
			}
			if isBool {
				flagArgs = append(flagArgs, arg)
			} else {
				if i+1 < len(args) {
					flagArgs = append(flagArgs, arg, args[i+1])
					i++
				} else {
					flagArgs = append(flagArgs, arg)
				}
			}
		} else {
			positionals = append(positionals, arg)
		}
	}
	return flagArgs, positionals
}

func blInit(positionals []string, file string, stdout io.Writer) error {
	path := file
	if len(positionals) > 0 {
		path = positionals[0]
	}
	if path == "" {
		path = "qwdtt_bl.json"
	}

	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("[ERROR] файл %q уже существует. Используйте 'qwdtt bl -f %s add <domains...>' для добавления доменов", path, path)
	}

	raw := map[string]json.RawMessage{}
	if err := wireguard.SaveBypassFile(path, raw, nil, false, true, version); err != nil {
		return fmt.Errorf("Ошибка создания %q: %w", path, err)
	}

	fmt.Fprintf(stdout, "[OK] Создан bl-file: %s (0 доменов)\n", path)
	return nil
}

// resolveBlSocket determines the daemon's control socket path for the target
// profile. If explicitProfile is non-empty it is used directly; otherwise the
// active profile (or the autoswitch sub-profile) is used. The returned mode is
// always one of tun/raw/socks. An error is returned when no suitable running
// daemon can be found.
func resolveBlSocket(explicitProfile string) (sock string, targetProfile, mode string, err error) {
	details := wireguard.GetRunningProfileDetails()
	ad, autoswitchRunning := details["autoswitch"]
	autoswitchCurrent := ""
	if autoswitchRunning {
		autoswitchCurrent = ad.CurrentProfile
	}

	var socketProfile string
	if explicitProfile != "" {
		targetProfile = explicitProfile
		if autoswitchRunning && autoswitchCurrent == targetProfile {
			socketProfile = "autoswitch"
		} else {
			socketProfile = targetProfile
		}
	} else {
		// bl without arguments works ONLY with tun/raw (kernel interface):
		// several socks profiles may run at once, so a single running
		// kernel daemon must be identified unambiguously.
		if autoswitchRunning && autoswitchCurrent != "" && (ad.Mode == "tun" || ad.Mode == "raw") {
			socketProfile, targetProfile = "autoswitch", autoswitchCurrent
		}
		if socketProfile == "" {
			names := make([]string, 0, len(details))
			for name := range details {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if name == "autoswitch" {
					continue
				}
				if d := details[name]; d.Mode == "tun" || d.Mode == "raw" {
					socketProfile, targetProfile = name, name
					break
				}
			}
		}
		if socketProfile == "" {
			return "", "", "", errors.New("нет активного подключения TUN/RAW. Укажите профиль отдельно: -p <profile>")
		}
	}

	// Режим берём у демона-сокета: для подпрофиля autoswitch детали живут
	// под ключом "autoswitch", а не под именем профиля.
	d, ok := details[socketProfile]
	if !ok {
		d, ok = details[targetProfile]
	}
	if !ok {
		return "", "", "", fmt.Errorf("не удалось определить параметры запущенного профиля %q", targetProfile)
	}
	mode = d.Mode
	if mode != "tun" && mode != "raw" && mode != "socks" {
		return "", "", "", fmt.Errorf("bl reload поддерживается для tun/raw/socks, текущий режим: %q", mode)
	}

	sock = daemon.SocketPath(socketProfile)
	if _, statErr := os.Stat(sock); statErr != nil {
		return "", "", "", fmt.Errorf("сокет демена не найден: %s (демон не запущен?)", sock)
	}
	return sock, targetProfile, mode, nil
}

// sendBlReloadCommand resolves the daemon's control socket for the target
// profile and sends a BL_RELOAD command so the bypass routes are re-applied.
// When fileAbspath is empty, the daemon re-applies only the raw -bl domains
// (effectively unloading the bl-file).
func sendBlReloadCommand(explicitProfile, fileAbspath string, stdout, stderr io.Writer) error {
	sock, targetProfile, mode, err := resolveBlSocket(explicitProfile)
	if err != nil {
		return err
	}

	if fileAbspath == "" {
		fmt.Fprintf(stdout, "[*] Сброс bl-file для профиля %q (режим %s)...\n", targetProfile, mode)
	} else {
		fmt.Fprintf(stdout, "[*] Перезагрузка bl-file %q для профиля %q (режим %s)...\n", fileAbspath, targetProfile, mode)
	}

	reply, err := captcha.SendBlReload(sock, fileAbspath)
	if err != nil {
		return err
	}

	if strings.HasPrefix(reply, "RELOAD_OK|") {
		fmt.Fprintf(stdout, "[OK] %s\n", strings.TrimPrefix(reply, "RELOAD_OK|"))
		return nil
	}
	if strings.HasPrefix(reply, "RELOAD_ERR|") {
		return errors.New(strings.TrimPrefix(reply, "RELOAD_ERR|"))
	}
	fmt.Fprintf(stdout, "[*] Ответ демена: %s\n", reply)
	return nil
}

// reloadBlFile expands/resolves the given file path and sends a BL_RELOAD
// command to the running daemon so that the bypass routes file is re-read
// without reconnecting.
func reloadBlFile(file string, explicitProfile string, stdout, stderr io.Writer) error {
	expanded, err := utils.ExpandPath(file)
	if err != nil {
		return err
	}
	abspath, err := filepath.Abs(expanded)
	if err != nil {
		abspath = expanded
	}
	return sendBlReloadCommand(explicitProfile, abspath, stdout, stderr)
}

func blLoad(rawPath string, explicitProfile string, stdout, stderr io.Writer) error {
	if rawPath == "" {
		return errors.New("Usage: qwdtt bl load [-p|--profile PROFILE] <path>  (JSON с полем bypassRoutes)")
	}
	// Validate up front, in the parent process, for friendly errors.
	if _, err := wireguard.LoadBypassRoutesFile(rawPath); err != nil {
		return err
	}
	return reloadBlFile(rawPath, explicitProfile, stdout, stderr)
}

func blList(file string, stdout io.Writer) error {
	_, domains, _, err := wireguard.LoadBypassForEdit(file)
	if err != nil {
		return fmt.Errorf("Ошибка чтения %q: %w", file, err)
	}
	if len(domains) == 0 {
		fmt.Fprintf(stdout, "[*] В файле %q нет доменов\n", file)
		return nil
	}
	sorted := append([]string(nil), domains...)
	sort.Slice(sorted, func(i, j int) bool {
		return strings.ToLower(utils.DisplayDomain(sorted[i])) < strings.ToLower(utils.DisplayDomain(sorted[j]))
	})
	fmt.Fprintf(stdout, "Всего: %d доменов в %q\n\n", len(sorted), file)

	prof, d, found := blProfileForFile(file)
	pending := found && wireguard.IsBlPendingForProfile(prof, d)
	appliedSet := map[string]bool{}
	pureFile := found && d.BlackList == ""
	if found && len(d.BlackListDomains) > 0 {
		for _, ad := range d.BlackListDomains {
			appliedSet[utils.DomainKey(ad)] = true
		}
	}

	var taggedSorted []blDomain
	var removed []string
	fileKeySet := map[string]bool{}
	hasPending := false
	for _, d2 := range sorted {
		k := utils.DomainKey(d2)
		fileKeySet[k] = true
		if _, applied := appliedSet[k]; applied {
			taggedSorted = append(taggedSorted, blDomain{Domain: utils.DisplayDomain(d2)})
		} else {
			taggedSorted = append(taggedSorted, blDomain{Prefix: "[!]", Domain: utils.DisplayDomain(d2)})
			hasPending = true
		}
	}
	if pureFile {
		for _, ad := range d.BlackListDomains {
			if !fileKeySet[utils.DomainKey(ad)] {
				removed = append(removed, ad)
				hasPending = true
			}
		}
	}

	if hasPending && len(appliedSet) > 0 {
		fmt.Fprint(stdout, formatTaggedDomains(taggedSorted, "", "  ", 3))
		if len(removed) > 0 {
			fmt.Fprintf(stdout, "\n  Удалены, но не применены (bl rm без -r):\n")
			rmTags := make([]blDomain, 0, len(removed))
			for _, d2 := range d.BlackListDomains {
				if !fileKeySet[utils.DomainKey(d2)] {
					rmTags = append(rmTags, blDomain{Prefix: "[-]", Domain: utils.DisplayDomain(d2)})
				}
			}
			fmt.Fprint(stdout, formatTaggedDomains(rmTags, "    ", "  ", 3))
		}
	} else {
		displayed := make([]string, len(sorted))
		for i, d2 := range sorted {
			displayed[i] = utils.DisplayDomain(d2)
		}
		fmt.Fprint(stdout, formatDomainsInColumns(displayed, "", "  ", 3))
	}

	if pending {
		fmt.Fprintf(stdout, "\n[!] %s: изменения в bl-file не применены "+
			"(bl add/bl rm без -r). \nПримените: qwdtt bl load -p %s\n",
			prof, prof)
	}
	return nil
}

func validateBlDomains(domains []string) error {
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if strings.Contains(d, ",") {
			return fmt.Errorf("[ERROR] домен не может содержать запятую: %q", d)
		}
	}
	return nil
}

func blAdd(domains []string, file string, reload bool, profile string, stdout, stderr io.Writer) error {
	if err := validateBlDomains(domains); err != nil {
		return err
	}
	raw, existing, isArray, err := wireguard.LoadBypassForEdit(file)
	createNew := false
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("Ошибка чтения %q: %w", file, err)
		}
		raw = map[string]json.RawMessage{}
		existing = []string{}
		isArray = false
		createNew = true
	}

	seen := make(map[string]bool, len(existing))
	for _, d := range existing {
		seen[strings.ToLower(d)] = true
	}

	added := 0
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		key := strings.ToLower(d)
		if seen[key] {
			fmt.Fprintf(stderr, "[INFO] уже есть: %s\n", d)
			continue
		}
		seen[key] = true
		existing = append(existing, d)
		added++
		fmt.Fprintf(stdout, "[+] добавлен: %s\n", d)
	}

	if added == 0 {
		fmt.Fprintln(stdout, "[*] Нечего добавлять — все домены уже присутствуют")
		return nil
	}

	if err := wireguard.SaveBypassFile(file, raw, existing, isArray, createNew, version); err != nil {
		return fmt.Errorf("Ошибка сохранения %q: %w", file, err)
	}
	fmt.Fprintf(stdout, "\n[OK] Файл обновлён: %q (всего %d доменов)\n", file, len(existing))
	if reload {
		return reloadBlFile(file, profile, stdout, stderr)
	}
	return nil
}

func blRemove(domains []string, file string, assumeYes bool, reload bool, profile string, stdout, stderr io.Writer) error {
	if err := validateBlDomains(domains); err != nil {
		return err
	}
	if !assumeYes {
		fmt.Fprintf(stdout, "Точно удалить %d домен(а/ов) из %q? [y/N] ", len(domains), file)
		reader := bufio.NewReader(blStdin)
		resp, _ := reader.ReadString('\n')
		resp = strings.ToLower(strings.TrimSpace(resp))
		if resp != "y" && resp != "yes" {
			fmt.Fprintln(stdout, "[*] Отмена")
			return nil
		}
	}

	raw, existing, isArray, err := wireguard.LoadBypassForEdit(file)
	if err != nil {
		return fmt.Errorf("Ошибка чтения %q: %w", file, err)
	}

	existingSet := make(map[string]bool, len(existing))
	for _, d := range existing {
		existingSet[strings.ToLower(d)] = true
	}

	removeSet := make(map[string]bool)
	var reported []string
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		kl := strings.ToLower(d)
		if existingSet[kl] {
			removeSet[kl] = true
			reported = append(reported, d)
		} else {
			fmt.Fprintf(stderr, "[INFO] не найден: %s\n", d)
		}
	}

	if len(removeSet) == 0 {
		fmt.Fprintln(stdout, "[*] Не удалено ни одного домена")
		return nil
	}

	var out []string
	for _, d := range existing {
		if removeSet[strings.ToLower(d)] {
			continue
		}
		out = append(out, d)
	}

	for _, d := range reported {
		fmt.Fprintf(stdout, "[-] удалён: %s\n", d)
	}

	if err := wireguard.SaveBypassFile(file, raw, out, isArray, false, version); err != nil {
		return fmt.Errorf("Ошибка сохранения %q: %w", file, err)
	}
	fmt.Fprintf(stdout, "\n[OK] Файл обновлён: %q (всего %d доменов)\n", file, len(out))
	if reload {
		return reloadBlFile(file, profile, stdout, stderr)
	}
	return nil
}

func blFind(queries []string, file string, stdout io.Writer) error {
	if err := validateBlDomains(queries); err != nil {
		return err
	}
	_, existing, _, err := wireguard.LoadBypassForEdit(file)
	if err != nil {
		return fmt.Errorf("Ошибка чтения %q: %w", file, err)
	}
	foundAny := false
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		ql := strings.ToLower(q)
		var exact, match []string
		for _, d := range existing {
			dl := strings.ToLower(d)
			du := strings.ToLower(utils.DisplayDomain(d))
			dr := strings.ToLower(utils.TransliterateCyrillic(du))
			if dl == ql || du == ql || dr == ql {
				exact = append(exact, d)
			} else if strings.Contains(dl, ql) || strings.Contains(du, ql) || strings.Contains(dr, ql) {
				match = append(match, d)
			}
		}
		if len(exact) == 0 && len(match) == 0 {
			fmt.Fprintf(stdout, "[NOTFOUND] %s\n", q)
			continue
		}
		foundAny = true
		for _, d := range exact {
			fmt.Fprintf(stdout, "[EXACT]   %s -> %s\n", q, utils.DisplayDomain(d))
		}
		for _, d := range match {
			fmt.Fprintf(stdout, "[MATCH]   %s -> %s\n", q, utils.DisplayDomain(d))
		}
	}
	if !foundAny {
		fmt.Fprintln(stdout, "[*] Ни одного совпадения не найдено")
	}
	return nil
}

// getBlFileForProfile returns the bl-file path for the given running profile,
// reading it from the profile's state file (qwdtt-<profile>.bl). It works
// for any running profile — including socks connections.
func getBlFileForProfile(profile string) string {
	if profile == "" {
		return getCurrentBlFile()
	}
	details := wireguard.GetRunningProfileDetails()
	if d, ok := details[profile]; ok && d.BlackListFile != "" {
		return d.BlackListFile
	}
	if bl, blFile, _, _, _ := config.ReadSplitCfgFull(profile); blFile != "" {
		return blFile
	} else if bl != "" {
		return ""
	}
	for _, d := range details {
		if d.BlackListFile != "" {
			return d.BlackListFile
		}
	}
	return ""
}

// getCurrentBlFile returns the bl-file path from the currently active tun/raw
// profile. Priority: autoswitch current (tun/raw) -> any running tun/raw.
// Socks profiles are NOT used.
func getCurrentBlFile() string {
	details := wireguard.GetRunningProfileDetails()

	if ad, ok := details["autoswitch"]; ok && ad.CurrentProfile != "" && (ad.Mode == "tun" || ad.Mode == "raw") {
		// Split-cfg демона пишется под именем подпрофиля, а не "autoswitch".
		if _, file, _, _, _ := config.ReadSplitCfgFull(ad.CurrentProfile); file != "" {
			return file
		}
	}
	names := make([]string, 0, len(details))
	for name := range details {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "autoswitch" {
			continue
		}
		if d := details[name]; (d.Mode == "tun" || d.Mode == "raw") && d.BlackListFile != "" {
			return d.BlackListFile
		}
	}
	return ""
}

// blProfileForFile finds the running profile whose applied bl-file matches the
// given file path. The autoswitch pseudo-profile is skipped.
func blProfileForFile(file string) (prof string, d *wireguard.ProfileDetail, ok bool) {
	if file == "" {
		return "", nil, false
	}
	target := utils.NormalizePath(file)
	if target == "" {
		return "", nil, false
	}
	for name, pd := range wireguard.GetRunningProfileDetails() {
		if name == "autoswitch" {
			continue
		}
		if utils.NormalizePath(pd.BlackListFile) != target {
			continue
		}
		return name, pd, true
	}
	return "", nil, false
}

// printBlackList outputs the blacklist configuration for a running profile.
// Reads domains from the raw -bl value and/or resolves domains from the
// -bl-file JSON. When the bl-file on disk has been edited (bl add/bl rm)
// since the daemon last applied it, a pending-changes marker is shown.
func printBlackList(d *wireguard.ProfileDetail, profile string, stdout io.Writer) {
	var blDomains []string
	if d.BlackList != "" {
		blDomains = wireguard.SplitDomains(d.BlackList)
	}
	if d.BlackListFile != "" {
		loaded, err := wireguard.LoadBypassRoutesFile(d.BlackListFile)
		if err != nil {
			fmt.Fprintf(stdout, "  Black list file: [ERROR] %v\n", err)
		} else {
			blDomains = append(blDomains, loaded...)
		}
	}

	pending, prof := wireguard.ProfileBlPending(profile, d)
	appliedSet := map[string]bool{}
	for _, ad := range d.BlackListDomains {
		appliedSet[utils.DomainKey(ad)] = true
	}

	if len(blDomains) > 0 {
		fmt.Fprintf(stdout, "  Black list (%d):\n", len(blDomains))
		if pending && len(appliedSet) > 0 {
			tags := make([]blDomain, len(blDomains))
			for i, dom := range blDomains {
				tags[i] = blDomain{Domain: utils.DisplayDomain(dom)}
				if _, applied := appliedSet[utils.DomainKey(dom)]; !applied {
					tags[i].Prefix = "[!]"
				}
			}
			fmt.Fprint(stdout, formatTaggedDomains(tags, "    ", "  ", 3))
		} else {
			displayed := make([]string, len(blDomains))
			for i, dom := range blDomains {
				displayed[i] = utils.DisplayDomain(dom)
			}
			fmt.Fprint(stdout, formatDomainsInColumns(displayed, "    ", "  ", 3))
		}
	} else {
		fmt.Fprintln(stdout, "  Black list: (не настроен)")
	}
	if pending {
		fmt.Fprintf(stdout, "  [!] %s: изменения в bl-file не применены (bl add/bl rm без -r). "+
			"Примените: qwdtt bl load -p %s\n",
			prof, prof)
	}
}

// formatDomainsInColumns lays domains out into a fixed number of columns
// (column-major, like `ls`), each column padded to the longest domain.
func formatDomainsInColumns(domains []string, indent, sep string, cols int) string {
	if len(domains) == 0 {
		return ""
	}
	if cols < 1 {
		cols = 1
	}
	maxLen := 0
	for _, d := range domains {
		if len(d) > maxLen {
			maxLen = len(d)
		}
	}
	rows := (len(domains) + cols - 1) / cols
	var sb strings.Builder
	for r := 0; r < rows; r++ {
		var line strings.Builder
		line.WriteString(indent)
		for c := 0; c < cols; c++ {
			idx := r + c*rows
			if idx >= len(domains) {
				break
			}
			line.WriteString(fmt.Sprintf("%-*s", maxLen, domains[idx]))
			if c < cols-1 {
				line.WriteString(sep)
			}
		}
		sb.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return sb.String()
}

// blDomain carries a per-domain status marker ("[!]" pending-add,
// "[-]" pending-remove, or "" for applied) and the domain text.
type blDomain struct {
	Prefix string
	Domain string
}

const blMarkerColW = 4

// formatTaggedDomains renders the domain grid with a per-row status marker in
// a fixed-width column to the left. The marker reflects the whole row: "[!]" if
// any cell in the row is a pending add, else "[-]" if any cell is a pending
// remove, else blank.
func formatTaggedDomains(tags []blDomain, indent, sep string, cols int) string {
	if len(tags) == 0 {
		return ""
	}
	if cols < 1 {
		cols = 1
	}
	maxLen := 0
	for _, t := range tags {
		if len(t.Domain) > maxLen {
			maxLen = len(t.Domain)
		}
	}
	rows := (len(tags) + cols - 1) / cols
	var sb strings.Builder
	for r := 0; r < rows; r++ {
		var line strings.Builder
		line.WriteString(indent)
		rowMarker := ""
		for c := 0; c < cols; c++ {
			if idx := r + c*rows; idx < len(tags) && tags[idx].Prefix == "[!]" {
				rowMarker = "[!]"
				break
			}
		}
		if rowMarker == "" {
			for c := 0; c < cols; c++ {
				if idx := r + c*rows; idx < len(tags) && tags[idx].Prefix == "[-]" {
					rowMarker = "[-]"
					break
				}
			}
		}
		line.WriteString(fmt.Sprintf("%-*s", blMarkerColW, rowMarker))
		for c := 0; c < cols; c++ {
			idx := r + c*rows
			if idx >= len(tags) {
				break
			}
			line.WriteString(fmt.Sprintf("%-*s", maxLen, tags[idx].Domain))
			if c < cols-1 {
				line.WriteString(sep)
			}
		}
		sb.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return sb.String()
}
