package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/utils"
)

type ProfileData struct {
	PeerAddr       string   `json:"peer"`
	Password       string   `json:"password"`
	Hashes         []string `json:"hashes"`
	Listen         string   `json:"listen,omitempty"`
	TurnHosts      []string `json:"turn,omitempty"`
	TurnPort       string   `json:"turnPort,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	DeviceID       string   `json:"device_id,omitempty"`
	Priority       int      `json:"priority,omitempty"`
	LinkFile       string   `json:"link_file,omitempty"`
	Groups         []string `json:"groups,omitempty"`
	Subscription   string   `json:"subscription,omitempty"`
	VkAuthMode     string   `json:"vk_auth_mode,omitempty"`
	TeamsCacheFile string   `json:"teams_cache_file,omitempty"`
}

func profilePath(name string) string {
	if strings.HasPrefix(name, "ro-") {
		return filepath.Join(config.ConfigDir(), "ro-profiles", name+".json")
	}
	return filepath.Join(config.ConfigDir(), "profiles", name+".json")
}

func statusFilePath() string {
	return filepath.Join(config.ConfigDir(), "status.json")
}

func loadStatuses() (map[string]bool, error) {
	data, err := os.ReadFile(statusFilePath())
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]bool), nil
		}
		return nil, err
	}
	var statuses map[string]bool
	if err := json.Unmarshal(data, &statuses); err != nil {
		return nil, err
	}
	return statuses, nil
}

func saveStatuses(statuses map[string]bool) error {
	data, err := json.MarshalIndent(statuses, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statusFilePath(), data, 0o600)
}

func IsProfileEnabled(name string) bool {
	statuses, err := loadStatuses()
	if err != nil {
		return true
	}
	if enabled, exists := statuses[name]; exists {
		return enabled
	}
	return true
}

func SetProfileEnabled(name string, enabled bool) error {
	statuses, err := loadStatuses()
	if err != nil {
		statuses = make(map[string]bool)
	}
	statuses[name] = enabled
	return saveStatuses(statuses)
}

func LoadProfile(name string) (*ProfileData, error) {
	data, err := os.ReadFile(profilePath(name))
	if err != nil {
		return nil, fmt.Errorf("профиль %q: %w", name, err)
	}
	var p ProfileData
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("профиль %q parse: %w", name, err)
	}

	p.Password = strings.TrimSpace(p.Password)
	p.Password = strings.ReplaceAll(p.Password, "\\n", "")
	p.Password = strings.ReplaceAll(p.Password, "\n", "")
	p.Password = strings.ReplaceAll(p.Password, "\r", "")

	if (p.PeerAddr == "" || p.Password == "") && p.LinkFile != "" {
		linkData, err := os.ReadFile(p.LinkFile)
		if err != nil {
			return nil, fmt.Errorf("профиль %q: не удалось прочитать link_file %q: %w", name, p.LinkFile, err)
		}

		link, err := utils.ParseLink(strings.TrimSpace(string(linkData)))
		if err != nil {
			return nil, fmt.Errorf("профиль %q: не удалось распарсить link_file %q: %w", name, p.LinkFile, err)
		}

		p.PeerAddr = link.IP + ":" + link.DTLSPort
		p.Password = link.Password
		p.Hashes = link.Hashes
		if link.Workers > 0 {
			p.Workers = link.Workers
		}
		if link.Port != "" {
			p.Listen = "127.0.0.1:" + link.Port
		}
	}

	return &p, nil
}

func SaveProfile(name string, p ProfileData) error {
	if strings.HasPrefix(name, "ro-") {
		return fmt.Errorf("cannot modify read-only profile")
	}

	dir := filepath.Join(config.ConfigDir(), "profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	if p.DeviceID == "" {
		p.DeviceID = config.GetOrCreateDeviceID()
	}

	if p.Subscription != "" {
		found := false
		for _, g := range p.Groups {
			if g == p.Subscription {
				found = true
				break
			}
		}
		if !found {
			p.Groups = append(p.Groups, p.Subscription)
		}
	}

	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(profilePath(name), data, 0o600)
}

func MaskPassword(pwd string) string {
	if len(pwd) <= 6 {
		return "****"
	}
	return pwd[:3] + "****" + pwd[len(pwd)-3:]
}

func RenameProfile(oldName, newName string) error {
	if strings.HasPrefix(oldName, "ro-") || strings.HasPrefix(newName, "ro-") {
		return fmt.Errorf("cannot rename read-only profiles")
	}

	prof, err := LoadProfile(oldName)
	if err != nil {
		return err
	}

	if _, err := os.Stat(profilePath(newName)); err == nil {
		return fmt.Errorf("profile %q already exists", newName)
	}

	if err := SaveProfile(newName, *prof); err != nil {
		return fmt.Errorf("failed to save profile %q: %w", newName, err)
	}

	if err := os.Remove(profilePath(oldName)); err != nil {
		_ = os.Remove(profilePath(newName))
		return fmt.Errorf("failed to remove old profile %q: %w", oldName, err)
	}

	statuses, err := loadStatuses()
	if err == nil {
		if enabled, exists := statuses[oldName]; exists {
			statuses[newName] = enabled
			delete(statuses, oldName)
			_ = saveStatuses(statuses)
		}
	}

	return nil
}

func ProfilePath(name string) string {
	return profilePath(name)
}

// listProfilesDir returns profile names from a directory.
func listProfilesDir(dir string) []string {
	entries, err := os.ReadDir(dir)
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

// ListProfileNames returns names of enabled profiles (regular + read-only).
func ListProfileNames() []string {
	var names []string
	names = append(names, listProfilesDir(filepath.Join(config.ConfigDir(), "profiles"))...)
	names = append(names, listProfilesDir(filepath.Join(config.ConfigDir(), "ro-profiles"))...)

	var enabled []string
	for _, name := range names {
		if IsProfileEnabled(name) {
			enabled = append(enabled, name)
		}
	}
	return enabled
}

// ListEnabledByPriority returns names of enabled profiles (regular +
// read-only) sorted by priority (highest first), then by name. Profiles
// that fail to load (e.g. unreadable link_file) or have no peer/password
// are excluded: ls does not show them either, and autoswitch must queue
// exactly the loadable set.
func ListEnabledByPriority() []string {
	names := ListProfileNames()
	priorities := make(map[string]int, len(names))
	usable := names[:0]
	for _, name := range names {
		prof, err := LoadProfile(name)
		if err != nil || prof.PeerAddr == "" || prof.Password == "" {
			continue
		}
		priorities[name] = prof.Priority
		usable = append(usable, name)
	}
	sort.Slice(usable, func(i, j int) bool {
		if priorities[usable[i]] != priorities[usable[j]] {
			return priorities[usable[i]] > priorities[usable[j]]
		}
		return usable[i] < usable[j]
	})
	return usable
}

// ListAllProfileNames returns names of all profiles (enabled and disabled).
func ListAllProfileNames() []string {
	var names []string
	names = append(names, listProfilesDir(filepath.Join(config.ConfigDir(), "profiles"))...)
	names = append(names, listProfilesDir(filepath.Join(config.ConfigDir(), "ro-profiles"))...)
	return names
}

// ListDisabledProfileNames returns names of disabled profiles.
func ListDisabledProfileNames() []string {
	var names []string
	all := ListAllProfileNames()
	for _, name := range all {
		if !IsProfileEnabled(name) {
			names = append(names, name)
		}
	}
	return names
}

// ListReadOnlyProfileNames returns names of read-only profiles.
func ListReadOnlyProfileNames() []string {
	dir := filepath.Join(config.ConfigDir(), "ro-profiles")
	return listProfilesDir(dir)
}

// ListNonReadOnlyProfileNames returns names of non-read-only (user-managed) profiles.
func ListNonReadOnlyProfileNames() []string {
	return listProfilesDir(filepath.Join(config.ConfigDir(), "profiles"))
}
