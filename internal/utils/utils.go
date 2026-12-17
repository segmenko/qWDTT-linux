package utils

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ExpandPath expands environment variables and ~ in a path.
func ExpandPath(path string) (string, error) {
	expanded := os.ExpandEnv(path)
	if strings.HasPrefix(path, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("не удалось определить домашнюю директорию для ~ в пути %q: %w", path, err)
		}
		expanded = filepath.Join(home, path[1:])
	}
	return expanded, nil
}

var translitTable = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d",
	'е': "e", 'ё': "e", 'ж': "zh", 'з': "z", 'и': "i",
	'й': "y", 'к': "k", 'л': "l", 'м': "m", 'н': "n",
	'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t",
	'у': "u", 'ф': "f", 'х': "kh", 'ц': "ts", 'ч': "ch",
	'ш': "sh", 'щ': "shch", 'ъ': "", 'ы': "y", 'ь': "",
	'э': "e", 'ю': "yu", 'я': "ya",

	'А': "A", 'Б': "B", 'В': "V", 'Г': "G", 'Д': "D",
	'Е': "E", 'Ё': "E", 'Ж': "Zh", 'З': "Z", 'И': "I",
	'Й': "Y", 'К': "K", 'Л': "L", 'М': "M", 'Н': "N",
	'О': "O", 'П': "P", 'Р': "R", 'С': "S", 'Т': "T",
	'У': "U", 'Ф': "F", 'Х': "Kh", 'Ц': "Ts", 'Ч': "Ch",
	'Ш': "Sh", 'Щ': "Shch", 'Ъ': "", 'Ы': "Y", 'Ь': "",
	'Э': "E", 'Ю': "Yu", 'Я': "Ya",
}

// NormalizePath expands ~/$VAR, resolves to an absolute path, and cleans it.
// Empty string stays empty.
func NormalizePath(p string) string {
	if p == "" {
		return ""
	}
	expanded, err := ExpandPath(p)
	if err != nil || expanded == "" {
		expanded = p
	}
	if abs, err := filepath.Abs(expanded); err == nil {
		expanded = abs
	}
	return filepath.Clean(expanded)
}

// DisplayDomain returns the Unicode form of an IDN domain (xn--...) for
// human-readable output. Non-IDN domains are returned unchanged; on error
// the original domain is returned so listings never break. Files keep their
// punycode form, since DNS resolvers require the ascii (xn--) variant.
func DisplayDomain(d string) string {
	if !strings.Contains(d, "xn--") {
		return d
	}
	if u, err := idna.ToUnicode(d); err == nil && u != "" {
		return u
	}
	return d
}

// DomainKey returns a normalized, case-insensitive key for comparing domains:
// punycode is decoded, Cyrillic is transliterated, and the result is lowercased.
func DomainKey(d string) string {
	return strings.ToLower(TransliterateCyrillic(DisplayDomain(d)))
}

func TransliterateCyrillic(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if repl, ok := translitTable[r]; ok {
			b.WriteString(repl)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type WdttLink struct {
	IP       string
	DTLSPort string
	Password string
	Hashes   []string
	Name     string
	Workers  int
	Port     string
}

// DefaultWorkers is the default number of workers (must be multiple of 9).
const DefaultWorkers = 9

const (
	defaultListenPort = "9000"
)

func ValidateWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("не может быть 0 или отрицательным")
	}
	if n%DefaultWorkers != 0 {
		return fmt.Errorf("должно быть кратно %d", DefaultWorkers)
	}
	return nil
}

func parseWdttURL(raw string) (*WdttLink, error) {
	stripped := strings.TrimPrefix(strings.TrimSpace(raw), "wdtt://")
	parts := strings.Split(stripped, ":")
	if len(parts) < 3 {
		return nil, fmt.Errorf("неверный формат URL (нужно минимум 3 поля)")
	}

	ip := parts[0]
	dtlsPort := parts[1]
	// Полная форма: ip:port:port2:port3:password[:hashes]#Name (>=5 полей,
	// поля 2-3 игнорируются). Короткая форма share: ip:port:password#Name.
	var tail string
	if len(parts) >= 5 {
		tail = strings.Join(parts[4:], ":")
	} else {
		tail = strings.Join(parts[2:], ":")
	}

	name := "Server"
	hashIdx := strings.LastIndex(tail, "#")
	passwordAndHashes := tail

	if hashIdx != -1 {
		candidate := strings.TrimSpace(tail[hashIdx+1:])
		if candidate != "" {
			name = candidate
		}
		passwordAndHashes = tail[:hashIdx]
	}

	colonIdx := strings.LastIndex(passwordAndHashes, ":")
	var password string
	var hashes []string
	if colonIdx != -1 {
		password = passwordAndHashes[:colonIdx]
		hashStr := passwordAndHashes[colonIdx+1:]
		for _, h := range strings.Split(hashStr, ",") {
			h = strings.TrimSpace(h)
			if h != "" {
				hashes = append(hashes, h)
			}
		}
	} else {
		password = passwordAndHashes
	}

	if ip == "" || dtlsPort == "" || password == "" {
		return nil, fmt.Errorf("не указаны обязательные поля")
	}

	return &WdttLink{
		IP:       ip,
		DTLSPort: dtlsPort,
		Password: password,
		Hashes:   hashes,
		Name:     name,
		Workers:  DefaultWorkers,
		Port:     defaultListenPort,
	}, nil
}

func parseQwdttConfigURL(raw string) (*WdttLink, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("не удалось распарсить URL: %w", err)
	}

	q := u.Query()

	name := q.Get("name")
	if strings.TrimSpace(name) == "" {
		name = "Server"
	}

	peer := strings.TrimSpace(q.Get("peer"))
	if peer == "" {
		return nil, fmt.Errorf("параметр peer обязателен")
	}

	ip := ""
	dtlsPort := ""
	if idx := strings.LastIndex(peer, ":"); idx != -1 {
		ip = peer[:idx]
		dtlsPort = peer[idx+1:]
	} else {
		ip = peer
	}

	password := q.Get("pass")
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("параметр pass обязателен")
	}

	var hashes []string
	if hashesStr := q.Get("hashes"); hashesStr != "" {
		for _, h := range strings.Split(hashesStr, ",") {
			h = strings.TrimSpace(h)
			if h != "" {
				hashes = append(hashes, h)
			}
		}
	}

	workers := DefaultWorkers
	if w := q.Get("workers"); w != "" {
		n, err := strconv.Atoi(w)
		if err != nil {
			return nil, fmt.Errorf("параметр workers должен быть числом, получено: %s", w)
		}
		if err := ValidateWorkers(n); err != nil {
			return nil, fmt.Errorf("параметр workers: %w", err)
		}
		workers = n
	}

	port := strings.TrimSpace(q.Get("port"))
	if port == "" {
		port = defaultListenPort
	}

	if ip == "" || dtlsPort == "" {
		return nil, fmt.Errorf("не указаны обязательные поля (ip или port в peer)")
	}

	return &WdttLink{
		IP:       ip,
		DTLSPort: dtlsPort,
		Password: password,
		Hashes:   hashes,
		Name:     name,
		Workers:  workers,
		Port:     port,
	}, nil
}

// ParseLink determines the URL scheme and delegates to the appropriate parser.
// Supports wdtt:// and qwdtt://config?...
func ParseLink(raw string) (*WdttLink, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "wdtt://") {
		return parseWdttURL(trimmed)
	}
	if strings.HasPrefix(trimmed, "qwdtt://") {
		return parseQwdttConfigURL(trimmed)
	}
	return nil, fmt.Errorf("неизвестный формат ссылки: поддерживаются wdtt:// и qwdtt://config")
}

// BuildQwdttConfigURL reverse-encodes WdttLink into qwdtt://config?... format.
// All values are URL-encoded via url.Values.Encode().
func BuildQwdttConfigURL(link *WdttLink) string {
	q := url.Values{}
	q.Set("name", link.Name)
	q.Set("peer", fmt.Sprintf("%s:%s", link.IP, link.DTLSPort))
	q.Set("pass", link.Password)
	if len(link.Hashes) > 0 {
		q.Set("hashes", strings.Join(link.Hashes, ","))
	}
	if link.Workers > 0 {
		q.Set("workers", strconv.Itoa(link.Workers))
	}
	if link.Port != "" {
		q.Set("port", link.Port)
	}
	return "qwdtt://config?" + q.Encode()
}

func FormatBytes(b int64) string {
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

// NormalizeImportName normalizes an import name for use as a profile name:
// transliterates Cyrillic, keeps only [a-z0-9-_.], collapses repeated
// separators into a single dash and lowercases the result
// ("Germaniya--1" -> "germaniya-1").
func NormalizeImportName(name string) string {
	name = strings.TrimSpace(name)
	name = TransliterateCyrillic(name)
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(name, "-")
	// Collapse runs of dashes/underscores into a single dash.
	var b strings.Builder
	prevSep := false
	for _, r := range name {
		if r == '-' || r == '_' {
			if !prevSep {
				b.WriteRune('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(r)
	}
	name = strings.Trim(b.String(), "-")
	return strings.ToLower(name)
}
