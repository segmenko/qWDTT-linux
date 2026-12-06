package vkteams

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	teamsStoreMu   sync.Mutex
	teamsCacheFile string // пусто — используем стандартный путь teamsCacheFilePath
)

// teamsCacheFilePath возвращает путь к файлу кэша кредов VK Teams.
func teamsCacheFilePath(cacheID int) string {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	if teamsCacheFile != "" {
		return fmt.Sprintf("%s_%d.json", teamsCacheFile, cacheID)
	}
	dir := os.Getenv("QWDTT_CONFIG_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			dir = filepath.Join(".config", "qwdtt")
		} else {
			dir = filepath.Join(home, ".config", "qwdtt")
		}
	}
	return filepath.Join(dir, fmt.Sprintf("teams_creds_%d.json", cacheID))
}

func setTeamsCacheFile(path string) {
	teamsStoreMu.Lock()
	defer teamsStoreMu.Unlock()
	teamsCacheFile = path
}

func SetTeamsCacheFile(path string) {
	setTeamsCacheFile(path)
}

// loadTeamsStored загружает кэшированные креды, если они не старше TEAMS_REUSE_MAX_AGE
// и не истекают в ближайшую минуту (чтобы не отдавать мёртвые креды при переподключении).
func loadTeamsStored(cacheID int, now time.Time) (TurnCredentials, bool) {
	path := teamsCacheFilePath(cacheID)
	data, err := os.ReadFile(path)
	if err != nil {
		return TurnCredentials{}, false
	}
	var c TurnCredentials
	if err := json.Unmarshal(data, &c); err != nil {
		return TurnCredentials{}, false
	}
	if now.Sub(c.ExpiresAt) > TEAMS_REUSE_MAX_AGE {
		return TurnCredentials{}, false
	}
	if time.Now().After(c.ExpiresAt) {
		return TurnCredentials{}, false
	}
	// Не отдаём креды, которые истекают в ближайшую минуту:
	// при переподключении клиент получит истёкшие учётные данные.
	if now.Add(time.Minute).After(c.ExpiresAt) {
		return TurnCredentials{}, false
	}
	if c.Username == "" || c.Password == "" || len(c.ServerAddrs) == 0 {
		return TurnCredentials{}, false
	}
	return c, true
}

// saveTeamsStored сохраняет креды в кэш на диске (0600).
func saveTeamsStored(cacheID int, c TurnCredentials) {
	path := teamsCacheFilePath(cacheID)
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		log.Printf("[ВК-TEAMS] Ошибка маршалинга кэша: %v", err)
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		log.Printf("[ВК-TEAMS] Ошибка записи кэша: %v", err)
	}
}

// dropTeamsStored удаляет кэшированные креды (при ошибке авторизации).
func dropTeamsStored(cacheID int) {
	path := teamsCacheFilePath(cacheID)
	_ = os.Remove(path)
}

// DropTeamsStored экспортированная версия dropTeamsStored для вызова из creds пакета.
func DropTeamsStored(cacheID int) {
	dropTeamsStored(cacheID)
}
