package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/utils"
)

// ConfigDir returns the qwdtt configuration directory.
func ConfigDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.Getenv("HOME")
	}
	dir := filepath.Join(base, "qwdtt")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// DeviceIDPath returns the path to the device ID file.
func DeviceIDPath() string {
	return filepath.Join(ConfigDir(), "device_id")
}

func GetOrCreateDeviceID() string {
	path := DeviceIDPath()

	if data, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(data))
		if len(id) == 16 {
			return id
		}
	}

	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t := time.Now().UnixNano()
		for i := 0; i < 8; i++ {
			b[i] = byte(t >> (i * 8))
		}
	}
	id := hex.EncodeToString(b)

	_ = os.WriteFile(path, []byte(id), 0o600)

	return id
}

func activeProfilePath() string {
	return filepath.Join(ConfigDir(), "active_profile")
}

func SetActiveProfile(name string) error {
	return os.WriteFile(activeProfilePath(), []byte(name), 0o644)
}

func GetActiveProfile() string {
	data, err := os.ReadFile(activeProfilePath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func ClearActiveProfile() {
	_ = os.Remove(activeProfilePath())
}

func autoswitchProfilePath() string {
	return filepath.Join(daemon.PidFilesDir(), "autoswitch_current_profile")
}

func SetAutoswitchCurrentProfile(name string) error {
	return os.WriteFile(autoswitchProfilePath(), []byte(name), 0o644)
}

func GetAutoswitchCurrentProfile() string {
	data, err := os.ReadFile(autoswitchProfilePath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func ClearAutoswitchCurrentProfile() {
	_ = os.Remove(autoswitchProfilePath())
}

func splitCfgPath(profile string) string {
	return filepath.Join(daemon.PidFilesDir(), "qwdtt-"+profile+".bl")
}

func writeSplitCfg(profile string, bl, blFile string, appliedDomains []string, splitRoutes []string, mtimeOverride int64) error {
	mtime := mtimeOverride
	if mtime == 0 {
		mtime = blFileMtime(blFile)
	}
	data, err := json.Marshal(struct {
		BlackList        string   `json:"black_list"`
		BlackListFile    string   `json:"black_list_file"`
		BlackListMtime   int64    `json:"black_list_mtime"`
		BlackListDomains []string `json:"black_list_domains,omitempty"`
		SplitRoutes      []string `json:"split_routes"`
	}{bl, blFile, mtime, appliedDomains, splitRoutes})
	if err != nil {
		return err
	}
	return os.WriteFile(splitCfgPath(profile), data, 0o644)
}

// WriteSplitCfg is the exported version of writeSplitCfg.
func WriteSplitCfg(profile string, bl, blFile string, appliedDomains []string, splitRoutes []string) error {
	return writeSplitCfg(profile, bl, blFile, appliedDomains, splitRoutes, 0)
}

// WriteSplitCfgPreserveMtime is like WriteSplitCfg but records the given
// black_list_mtime instead of the bl-file's current mtime. Used when
// rewriting split_routes (e.g. dynamic DNS routes) without claiming that
// bl-file edits have been applied — pending-change detection compares the
// file mtime against this recorded value.
func WriteSplitCfgPreserveMtime(profile string, bl, blFile string, appliedDomains []string, splitRoutes []string, mtime int64) error {
	return writeSplitCfg(profile, bl, blFile, appliedDomains, splitRoutes, mtime)
}

func blFileMtime(path string) int64 {
	if path == "" {
		return 0
	}
	expanded, err := utils.ExpandPath(path)
	if err != nil || expanded == "" {
		expanded = path
	}
	if fi, err := os.Stat(expanded); err == nil {
		return fi.ModTime().UnixNano()
	}
	return 0
}

func readSplitCfg(profile string) (bl, blFile string) {
	bl, blFile, _, _, _ = readSplitCfgFull(profile)
	return bl, blFile
}

func readSplitCfgFull(profile string) (bl, blFile string, splitRoutes []string, blMtime int64, appliedDomains []string) {
	data, err := os.ReadFile(splitCfgPath(profile))
	if err != nil {
		return "", "", nil, 0, nil
	}
	var cfg struct {
		BlackList        string   `json:"black_list"`
		BlackListFile    string   `json:"black_list_file"`
		BlackListMtime   int64    `json:"black_list_mtime"`
		BlackListDomains []string `json:"black_list_domains"`
		SplitRoutes      []string `json:"split_routes"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", "", nil, 0, nil
	}
	return cfg.BlackList, cfg.BlackListFile, cfg.SplitRoutes, cfg.BlackListMtime, cfg.BlackListDomains
}

// ReadSplitCfgFull is the exported version of readSplitCfgFull.
func ReadSplitCfgFull(profile string) (bl, blFile string, splitRoutes []string, blMtime int64, appliedDomains []string) {
	return readSplitCfgFull(profile)
}

func removeSplitCfg(profile string) {
	_ = os.Remove(splitCfgPath(profile))
}

// RemoveSplitCfg removes the per-profile state file.
func RemoveSplitCfg(profile string) {
	removeSplitCfg(profile)
}

func stateFileMtime(profile string) int64 {
	if fi, err := os.Stat(splitCfgPath(profile)); err == nil {
		return fi.ModTime().UnixNano()
	}
	return 0
}

// StateFileMtime returns the modification time (UnixNano) of the state file
// qwdtt-<profile>.bl, or 0 if it cannot be stat'd. Used as a fallback for
// state files written by older binaries that did not record black_list_mtime.
func StateFileMtime(profile string) int64 {
	return stateFileMtime(profile)
}
