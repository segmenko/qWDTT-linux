//go:build linux

package wireguard

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/utils"
)

// readBypassFile reads a bypass routes file, expanding '~'/'$VAR' in path.
// Accepts a plain JSON file or a ZIP archive containing a JSON file with a
// "bypassRoutes" field. Returns the raw JSON bytes and the resolved location
// (file path, or "archive/entry.json" for zipped entries).
func readBypassFile(path string) (data []byte, expanded string, err error) {
	expanded, err = utils.ExpandPath(path)
	if err != nil {
		return nil, "", err
	}
	lower := strings.ToLower(expanded)
	if strings.HasSuffix(lower, ".zip") {
		return loadBypassFromZip(expanded)
	}
	data, err = os.ReadFile(expanded)
	if err != nil {
		return nil, expanded, fmt.Errorf("не удалось прочитать файл %q: %w", expanded, err)
	}
	if len(data) >= 2 && data[0] == 'P' && data[1] == 'K' {
		return loadBypassFromZip(expanded)
	}
	return data, expanded, nil
}

// loadBypassFromZip opens a ZIP archive and returns the raw JSON of the first
// entry whose parsed object contains a "bypassRoutes" field.
func loadBypassFromZip(path string) ([]byte, string, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return nil, path, fmt.Errorf("ошибка открытия ZIP %q: %w", path, err)
	}
	defer reader.Close()
	for _, f := range reader.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(filepath.Base(f.Name)), ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			continue
		}
		var probe map[string]json.RawMessage
		if json.Unmarshal(data, &probe) == nil {
			if _, ok := probe["bypassRoutes"]; ok {
				return data, path + "/" + f.Name, nil
			}
		}
	}
	return nil, path, fmt.Errorf("в ZIP %q не найдено JSON с полем bypassRoutes; "+
		"если это export профилей — используйте: qwdtt import %q", path, path)
}

// parseBypassRawRoutes extracts domains from the raw JSON value of the
// "bypassRoutes" field. Supports both a JSON array of strings and a JSON
// string of newline-separated values.
func parseBypassRawRoutes(raw json.RawMessage) (domains []string, wasArray bool) {
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		for _, d := range strings.Split(s, "\n") {
			if d = strings.TrimSpace(d); d != "" {
				domains = append(domains, d)
			}
		}
		return domains, false
	}
	return nil, false
}

// LoadBypassRoutesFile reads a JSON file (or a ZIP containing such a JSON) and
// extracts the bypassRoutes field. All other fields in the JSON are ignored.
// bypassRoutes can be either a newline-separated string or an array of strings.
// Returns a deduplicated list of domain/IP/CIDR strings.
func LoadBypassRoutesFile(path string) ([]string, error) {
	data, expanded, err := readBypassFile(path)
	if err != nil {
		return nil, err
	}

	var raw struct {
		BypassRoutes json.RawMessage `json:"bypassRoutes"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("не удалось распарсить JSON из %q: %w", expanded, err)
	}
	if len(raw.BypassRoutes) == 0 {
		return nil, fmt.Errorf("поле bypassRoutes не найдено или пустое в файле %q", expanded)
	}

	domains, _ := parseBypassRawRoutes(raw.BypassRoutes)

	seen := make(map[string]bool)
	var out []string
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}

// LoadBypassForEdit reads a bypass routes JSON file, returning the full raw
// document (to preserve other fields), the list of domains parsed from the
// "bypassRoutes" field, and whether the field was a JSON array.
func LoadBypassForEdit(path string) (raw map[string]json.RawMessage, domains []string, isArray bool, err error) {
	data, expanded, err := readBypassFile(path)
	if err != nil {
		return nil, nil, false, err
	}
	var r map[string]json.RawMessage
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, nil, false, fmt.Errorf("не удалось распарсить JSON из %q: %w", expanded, err)
	}
	if br, ok := r["bypassRoutes"]; ok && len(br) > 0 {
		domains, isArray = parseBypassRawRoutes(br)
	}
	return r, domains, isArray, nil
}

// SaveBypassFile writes the bypass routes JSON file, preserving any existing
// top-level fields (format, formatVersion, appVersion, etc.) and keeping the
// bypassRoutes field in the same JSON type it had (string vs array). When
// createNew is true and the document is empty, a default qwdtt-bypass header
// is seeded with the given appVersion.
func SaveBypassFile(path string, raw map[string]json.RawMessage, domains []string, isArray bool, createNew bool, appVersion string) error {
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	if createNew && len(raw) == 0 {
		raw["format"] = json.RawMessage(`"qwdtt-bypass"`)
		raw["formatVersion"] = json.RawMessage(`1`)
		raw["appVersion"] = json.RawMessage(`"` + appVersion + `"`)
	}

	if isArray {
		b, err := json.Marshal(domains)
		if err != nil {
			return err
		}
		raw["bypassRoutes"] = b
	} else {
		b, err := json.Marshal(strings.Join(domains, "\n"))
		if err != nil {
			return err
		}
		raw["bypassRoutes"] = b
	}

	expanded, err := utils.ExpandPath(path)
	if err != nil {
		return err
	}
	if strings.HasSuffix(strings.ToLower(expanded), ".zip") {
		return fmt.Errorf("нельзя сохранять изменения в ZIP %q; распакуйте JSON с bypassRoutes в файл и редактируйте его", path)
	}
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(expanded, data, 0o644)
}

// IsBlFilePending reports whether the bl-file on disk has been modified since
// the daemon last applied it (recorded as appliedMtime in the state file).
func IsBlFilePending(blFile string, appliedMtime int64) bool {
	if blFile == "" || appliedMtime <= 0 {
		return false
	}
	path := utils.NormalizePath(blFile)
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return fi.ModTime().UnixNano() > appliedMtime
}

// IsBlPendingForProfile reports whether the profile still running has a bl-file
// with unapplied changes. It prefers the recorded BlackListMtime; for state
// files written by older binaries (mtime == 0) it falls back to comparing the
// bl-file's mtime against the state file's own mtime.
func IsBlPendingForProfile(profile string, d *ProfileDetail) bool {
	if d == nil || d.BlackListFile == "" {
		return false
	}
	if d.BlackListMtime > 0 {
		return IsBlFilePending(d.BlackListFile, d.BlackListMtime)
	}
	return IsBlFilePending(d.BlackListFile, config.StateFileMtime(profile))
}

// ProfileBlPending reports whether the running profile described by d has a
// bl-file with unapplied changes. Returns the pending flag and the profile name.
func ProfileBlPending(profile string, d *ProfileDetail) (bool, string) {
	if d == nil {
		return false, ""
	}
	prof := profile
	if prof == "" {
		prof = "autoswitch"
	}
	return IsBlPendingForProfile(prof, d), prof
}
