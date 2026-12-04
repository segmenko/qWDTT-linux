package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ─── TURNPLUS credentials source (shared subscription pool) ───

const (
	turnplusConfigFile = "turnplus.json"
	turnplusTokenFile  = "turnplus-token"
	turnplusPoolFile   = "turnplus-pool.json"

	// usableMargin: credential may still be handed to the tunnel
	// (60 s margin for the pool to bring up the first connection).
	turnplusUsableMargin = 60 * time.Second
	// refreshMargin: past this remaining lifetime it is time to fetch a new set.
	turnplusRefreshMargin = 30 * time.Minute
	// fetchCooldown: after a failed fetch, wait this long before retrying
	// (only while the cache still holds usable credentials).
	turnplusFetchCooldown = 60 * time.Second
)

// TurnplusCreds is a single set of TURN credentials from the TURNPLUS pool.
type TurnplusCreds struct {
	Username string   `json:"username"`
	Password string   `json:"password"`
	URLs     []string `json:"urls"`
}

// TurnplusPool is the on-disk credential cache for TURNPLUS.
type TurnplusPool struct {
	Credentials []TurnplusCreds `json:"credentials"`
	UpdatedAt   string          `json:"updated_at"`
	ExpiresAt   string          `json:"expires_at,omitempty"`
}

// TurnplusConfig is the persistent TURNPLUS configuration.
type TurnplusConfig struct {
	CredsURL string `json:"creds_url"`
}

// turnplusState holds the in-memory TURNPLUS state.
type turnplusState struct {
	mu            sync.Mutex
	config        *TurnplusConfig
	token         string
	pool          *TurnplusPool
	lastFetch     time.Time
	cooldownUntil time.Time
	fetching      bool
}

var turnplus = &turnplusState{}

func init() {
	loadTurnplusState()
}

// TurnplusPaths returns filesystem paths for TURNPLUS state files (exported for CLI).
func TurnplusPaths() (configPath, tokenPath, poolPath string) {
	return turnplusPaths()
}

// turnplusPaths returns filesystem paths for TURNPLUS state files.
func turnplusPaths() (configPath, tokenPath, poolPath string) {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.Getenv("HOME")
	}
	dir := filepath.Join(base, "qwdtt")
	return filepath.Join(dir, turnplusConfigFile),
		filepath.Join(dir, turnplusTokenFile),
		filepath.Join(dir, turnplusPoolFile)
}

// SetTurnplusConfig persists the TURNPLUS creds URL.
func SetTurnplusConfig(credsURL string) error {
	configPath, _, _ := turnplusPaths()
	cfg := &TurnplusConfig{CredsURL: credsURL}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		return err
	}
	turnplus.mu.Lock()
	turnplus.config = cfg
	turnplus.mu.Unlock()
	log.Printf("[TURNPLUS] Config saved: creds_url=%s", credsURL)
	return nil
}

// SetTurnplusToken persists the TURNPLUS bearer token (0600).
func SetTurnplusToken(token string) error {
	_, tokenPath, _ := turnplusPaths()
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		return err
	}
	turnplus.mu.Lock()
	turnplus.token = token
	turnplus.mu.Unlock()
	log.Printf("[TURNPLUS] Token saved (%d chars)", len(token))
	return nil
}

// loadTurnplusState loads config and token from disk into memory.
func loadTurnplusState() {
	configPath, tokenPath, _ := turnplusPaths()

	if data, err := os.ReadFile(configPath); err == nil {
		var cfg TurnplusConfig
		if err := json.Unmarshal(data, &cfg); err == nil && cfg.CredsURL != "" {
			turnplus.mu.Lock()
			turnplus.config = &cfg
			turnplus.mu.Unlock()
		}
	}

	if data, err := os.ReadFile(tokenPath); err == nil {
		turnplus.mu.Lock()
		turnplus.token = strings.TrimSpace(string(data))
		turnplus.mu.Unlock()
	}
}

// readTurnplusPool loads the credential pool from disk.
func readTurnplusPool() *TurnplusPool {
	_, _, poolPath := turnplusPaths()
	data, err := os.ReadFile(poolPath)
	if err != nil {
		return nil
	}
	var pool TurnplusPool
	if err := json.Unmarshal(data, &pool); err != nil {
		return nil
	}
	return &pool
}

// writeTurnplusPool persists the credential pool to disk.
func writeTurnplusPool(pool *TurnplusPool) error {
	_, _, poolPath := turnplusPaths()
	data, err := json.MarshalIndent(pool, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(poolPath, data, 0o600)
}

// poolExpiredAt returns the expiry time from the pool, or zero if not set.
func poolExpiredAt(pool *TurnplusPool) time.Time {
	if pool == nil || pool.ExpiresAt == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, pool.ExpiresAt)
	if err != nil {
		return time.Time{}
	}
	return t
}

// isPoolUsable reports whether the cached pool still holds usable credentials.
// Usable means: at least one credential with at least one URL, and not expired
// beyond the usable margin.
func isPoolUsable(pool *TurnplusPool) bool {
	if pool == nil || len(pool.Credentials) == 0 {
		return false
	}
	for _, c := range pool.Credentials {
		if c.Username == "" || c.Password == "" || len(c.URLs) == 0 {
			continue
		}
		return true
	}
	if exp := poolExpiredAt(pool); !exp.IsZero() && time.Now().Before(exp.Add(-turnplusUsableMargin)) {
		return true
	}
	return false
}

// needsRefresh reports whether the pool should be refreshed now.
func needsRefresh(pool *TurnplusPool) bool {
	if pool == nil || len(pool.Credentials) == 0 {
		return true
	}
	exp := poolExpiredAt(pool)
	if exp.IsZero() {
		return true
	}
	return time.Now().After(exp.Add(-turnplusRefreshMargin))
}

// inCooldown reports whether a fetch cooldown is currently active.
func (s *turnplusState) inCooldown() bool {
	return !s.cooldownUntil.IsZero() && time.Now().Before(s.cooldownUntil)
}

// setCooldown starts a fetch cooldown window.
func (s *turnplusState) setCooldown() {
	s.cooldownUntil = time.Now().Add(turnplusFetchCooldown)
}

// clearCooldown removes any active cooldown.
func (s *turnplusState) clearCooldown() {
	s.cooldownUntil = time.Time{}
}

// fetchTurnplusCreds performs a single HTTP fetch of TURNPLUS credentials.
func (s *turnplusState) fetchTurnplusCreds(ctx context.Context) ([]TurnplusCreds, error) {
	s.mu.Lock()
	if s.config == nil || s.config.CredsURL == "" {
		s.mu.Unlock()
		return nil, fmt.Errorf("TURNPLUS creds_url not configured")
	}
	if s.token == "" {
		s.mu.Unlock()
		return nil, fmt.Errorf("TURNPLUS token not configured")
	}
	if s.fetching {
		s.mu.Unlock()
		return nil, fmt.Errorf("TURNPLUS fetch already in progress")
	}
	s.fetching = true
	credsURL := s.config.CredsURL
	token := s.token
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.fetching = false
		s.mu.Unlock()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, credsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "qwdtt-turnplus/1.0")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	// Try array format first: [{"username":...,"password":...,"urls":[...]}, ...]
	var credsArray []TurnplusCreds
	if err := json.Unmarshal(body, &credsArray); err == nil && len(credsArray) > 0 {
		return credsArray, nil
	}

	// Try object format: {"credentials": [...], "expires_at": "..."}
	var poolResp struct {
		Credentials []TurnplusCreds `json:"credentials"`
		ExpiresAt   string          `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &poolResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	if len(poolResp.Credentials) > 0 {
		return poolResp.Credentials, nil
	}

	return nil, fmt.Errorf("no credentials in response")
}

// GetTurnplusCreds returns usable TURNPLUS credentials, fetching from the
// creds URL if the cache is stale or empty. Calls are serialized by the
// refresh gate so concurrent callers (app entry, Connect, update) do not
// trigger duplicate fetches.
func GetTurnplusCreds(ctx context.Context) (user, pass string, urls []string, err error) {
	turnplus.mu.Lock()
	// Fast path: usable cached pool.
	if turnplus.pool != nil && isPoolUsable(turnplus.pool) && !needsRefresh(turnplus.pool) {
		c := turnplus.pool.Credentials[0]
		turnplus.mu.Unlock()
		log.Printf("[TURNPLUS] Using cached credentials (urls=%d)", len(c.URLs))
		return c.Username, c.Password, cloneStringSlice(c.URLs), nil
	}
	// If a fetch is already in progress, wait for it.
	if turnplus.fetching {
		turnplus.mu.Unlock()
		return "", "", nil, fmt.Errorf("TURNPLUS fetch already in progress")
	}
	turnplus.mu.Unlock()

	// Serialize: only one goroutine performs the actual fetch.
	turnplus.mu.Lock()
	if turnplus.fetching {
		turnplus.mu.Unlock()
		return "", "", nil, fmt.Errorf("TURNPLUS fetch already in progress")
	}
	turnplus.fetching = true
	turnplus.mu.Unlock()

	defer func() {
		turnplus.mu.Lock()
		turnplus.fetching = false
		turnplus.mu.Unlock()
	}()

	// Re-check cache after acquiring the serialising lock (another goroutine
	// may have refreshed while we waited).
	turnplus.mu.Lock()
	pool := turnplus.pool
	turnplus.mu.Unlock()
	if pool != nil && isPoolUsable(pool) && !needsRefresh(pool) {
		c := pool.Credentials[0]
		log.Printf("[TURNPLUS] Cache populated by concurrent fetch (urls=%d)", len(c.URLs))
		return c.Username, c.Password, cloneStringSlice(c.URLs), nil
	}

	// Cooldown check: only apply when cache still holds usable creds.
	if pool != nil && isPoolUsable(pool) && turnplus.inCooldown() {
		log.Printf("[TURNPLUS] Fetch cooldown active, keeping usable cache")
		c := pool.Credentials[0]
		return c.Username, c.Password, cloneStringSlice(c.URLs), nil
	}

	creds, fetchErr := turnplus.fetchTurnplusCreds(ctx)
	if fetchErr != nil {
		log.Printf("[TURNPLUS] Fetch failed: %v", fetchErr)
		turnplus.mu.Lock()
		turnplus.setCooldown()
		turnplus.mu.Unlock()
		// Fall back to usable cache if available.
		turnplus.mu.Lock()
		pool = turnplus.pool
		turnplus.mu.Unlock()
		if pool != nil && isPoolUsable(pool) {
			c := pool.Credentials[0]
			log.Printf("[TURNPLUS] Using cache after fetch failure (urls=%d)", len(c.URLs))
			return c.Username, c.Password, cloneStringSlice(c.URLs), nil
		}
		return "", "", nil, fetchErr
	}

	// Build and persist the new pool.
	now := time.Now()
	var exp time.Time
	// If the response included an expires_at we'd parse it here; without it
	// we derive an expiry from the usable margin.
	exp = now.Add(turnplusRefreshMargin)

	newPool := &TurnplusPool{
		Credentials: creds,
		UpdatedAt:   now.Format(time.RFC3339),
		ExpiresAt:   exp.Format(time.RFC3339),
	}
	if err := writeTurnplusPool(newPool); err != nil {
		log.Printf("[TURNPLUS] Failed to write pool: %v", err)
	}

	turnplus.mu.Lock()
	turnplus.pool = newPool
	turnplus.lastFetch = now
	turnplus.clearCooldown()
	turnplus.mu.Unlock()

	log.Printf("[TURNPLUS] Fetched %d credential(s), pool written to disk", len(creds))
	c := newPool.Credentials[0]
	return c.Username, c.Password, cloneStringSlice(c.URLs), nil
}

// GetTurnplusPoolStatus returns human-readable status for CLI introspection.
func GetTurnplusPoolStatus() (configured bool, tokenSet bool, poolUsable bool, urls int, expiresIn string) {
	turnplus.mu.Lock()
	cfg := turnplus.config
	tok := turnplus.token
	pool := turnplus.pool
	turnplus.mu.Unlock()

	configured = cfg != nil && cfg.CredsURL != ""
	tokenSet = tok != ""
	if pool != nil && len(pool.Credentials) > 0 {
		urls = len(pool.Credentials[0].URLs)
		poolUsable = isPoolUsable(pool)
		if exp := poolExpiredAt(pool); !exp.IsZero() {
			expiresIn = time.Until(exp).String()
		}
	}
	return
}
