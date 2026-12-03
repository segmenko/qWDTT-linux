package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	tlsclient "github.com/bogdanfinn/tls-client"
)

// ─── VK account (WebView-less OAuth implicit flow → long-lived access token) ───

const (
	// VK OAuth implicit flow (matches Android VkOAuthClient.buildAuthorizeUrl()).
	// redirect_uri must be pre-registered in VK app settings; we use the
	// VK-pre-registered blank.html endpoint.
	vkOAuthClientID     = "6287487" // Embedded app ID (must match VK app settings)
	vkOAuthScopes       = "messages"
	vkOAuthAPIVersion   = "5.199"
	vkOAuthRedirectURI  = "https://oauth.vk.ru/blank.html"
)

// hashRe matches a bare VK call hash (alphanumeric, underscore, dash).
var hashRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// hashURLRe extracts the hash from a VK call join URL
// (https://vk.com/call/join/<hash> or https://vk.ru/call/join/<hash>).
var hashURLRe = regexp.MustCompile(`vk\.(?:com|ru)/call/join/([a-zA-Z0-9_-]+)`)

// vkAccount persists a VK user access token obtained via OAuth implicit flow.
type vkAccount struct {
	AccessToken string `json:"access_token"`
	UserID      string `json:"user_id"`
	ExpiresIn   int    `json:"expires_in"`
	UpdatedAt   int64  `json:"updated_at"`
	TokenType   string `json:"token_type,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

// VkAccount is the exported alias of vkAccount for CLI introspection.
type VkAccount = vkAccount

// vkAuthState persists the global VK auth mode + anon path.
type vkAuthState struct {
	Mode     string `json:"mode"`
	AnonPath string `json:"anon_path"`
}

// vkAuthStatePath is the persistent VK auth state file path (set by main CLI).
var vkAuthStatePath string

// SetVkAuthStatePath sets the VK auth state file path (<configDir>/vk_auth_state.json).
func SetVkAuthStatePath(p string) {
	vkAuthStatePath = strings.TrimSpace(p)
}

// vkAccountPath returns the VK account token state file path.
func vkAccountPath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.Getenv("HOME")
	}
	return filepath.Join(base, "qwdtt", "vk_account.json")
}

// VkAccountPath is the exported alias of vkAccountPath for CLI introspection.
func VkAccountPath() string {
	return vkAccountPath()
}

// loadVkAccount loads the stored VK account token, if any.
func loadVkAccount() (*vkAccount, error) {
	raw, err := os.ReadFile(vkAccountPath())
	if err != nil {
		return nil, err
	}
	var a vkAccount
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// saveVkAccount persists the VK account token.
func saveVkAccount(a *vkAccount) error {
	a.UpdatedAt = time.Now().Unix()
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(vkAccountPath(), raw, 0o600)
}

// clearVkAccount removes the stored VK account token.
func clearVkAccount() error {
	return os.Remove(vkAccountPath())
}

// loadVkAuthState loads the persisted VK auth mode/anon path.
func loadVkAuthState() (string, string) {
	if vkAuthStatePath == "" {
		return "anonymous", "vkcalls"
	}
	raw, err := os.ReadFile(vkAuthStatePath)
	if err != nil {
		return "anonymous", "vkcalls"
	}
	var st vkAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return "anonymous", "vkcalls"
	}
	if st.Mode == "" {
		st.Mode = "anonymous"
	}
	if st.AnonPath == "" {
		st.AnonPath = "vkcalls"
	}
	return st.Mode, st.AnonPath
}

// saveVkAuthState persists the VK auth mode/anon path.
func saveVkAuthState(mode, anonPath string) error {
	if vkAuthStatePath == "" {
		return nil
	}
	st := vkAuthState{Mode: mode, AnonPath: anonPath}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(vkAuthStatePath, raw, 0o644)
}

// SetPersistentVkAuthMode stores the VK auth mode persistently and applies it
// to the process global (defined in creds.go).
func SetPersistentVkAuthMode(mode string) error {
	SetVkAuthMode(mode)
	return saveVkAuthState(mode, getVkAnonPath())
}

// SetPersistentVkAnonPath stores the anon path persistently and applies it.
func SetPersistentVkAnonPath(path string) error {
	SetVkAnonPath(path)
	return saveVkAuthState(getVkAuthMode(), path)
}

// GetPersistentVkAuthState returns the persistently stored VK auth mode and anon path.
func GetPersistentVkAuthState() (string, string) {
	return loadVkAuthState()
}

// HasVkAccount reports whether a VK account access token is stored.
func HasVkAccount() bool {
	_, err := loadVkAccount()
	return err == nil
}

// GetVkAccountToken returns the stored VK account access token.
// No refresh is performed (implicit flow issues no refresh token);
// re-authentication is required when the token expires.
func GetVkAccountToken() string {
	a, err := loadVkAccount()
	if err != nil || a.AccessToken == "" {
		return ""
	}
	return a.AccessToken
}

// ClearVkAccount removes the stored VK account token.
func ClearVkAccount() error {
	return clearVkAccount()
}

// ─── VK OAuth implicit flow (matches Android VkAuthActivity + VkOAuthClient) ───

// oauthCallbackServer handles the OAuth implicit-flow callback.
// extractTokenFromRedirect parses access_token and user_id from the VK
// OAuth redirect URL fragment (e.g. https://oauth.vk.ru/blank.html#access_token=...&user_id=...).
func extractTokenFromRedirect(redirectURL string) (accessToken, userID string, err error) {
	fragment := redirectURL
	if idx := strings.Index(fragment, "#"); idx >= 0 {
		fragment = fragment[idx+1:]
	}
	params := strings.Split(fragment, "&")
	for _, p := range params {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key, val := kv[0], kv[1]
		switch key {
		case "access_token":
			accessToken = val
		case "user_id":
			userID = val
		}
	}
	if accessToken == "" {
		return "", "", fmt.Errorf("access_token not found in redirect URL")
	}
	return accessToken, userID, nil
}

// openBrowser attempts to open the given URL in the default browser.
func openBrowser(url string) error {
	return exec.Command("xdg-open", url).Start()
}

// buildAuthorizeUrl builds the VK OAuth implicit-flow authorize URL
// (same shape as Android VkOAuthClient.buildAuthorizeUrl()).
func buildAuthorizeUrl() string {
	return "https://oauth.vk.ru/authorize?" + neturl.Values{
		"client_id":     {vkOAuthClientID},
		"display":       {"mobile"},
		"redirect_uri":  {vkOAuthRedirectURI},
		"response_type": {"token"},
		"scope":         {vkOAuthScopes},
		"v":             {vkOAuthAPIVersion},
	}.Encode()
}

// fetchUserProfile calls VK users.get with the access token to get user info
// (mirrors Android VkOAuthClient.fetchUserProfile()).
func fetchUserProfile(accessToken string) (userID string, displayName string, err error) {
	u := neturl.URL{
		Scheme: "https",
		Host:   "api.vk.ru",
		Path:   "/method/users.get",
	}
	q := u.Query()
	q.Set("access_token", accessToken)
	q.Set("v", vkOAuthAPIVersion)
	u.RawQuery = q.Encode()

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", "", err
	}
	arr, _ := obj["response"].([]interface{})
	if len(arr) == 0 {
		return "", "", fmt.Errorf("empty users.get response")
	}
	user, _ := arr[0].(map[string]interface{})
	if id, ok := user["id"]; ok {
		switch v := id.(type) {
		case float64:
			userID = fmt.Sprintf("%.0f", v)
		case string:
			userID = v
		}
	}
	first, _ := user["first_name"].(string)
	last, _ := user["last_name"].(string)
	name := strings.TrimSpace(strings.Join([]string{first, last}, " "))
	if name == "" {
		name = "Аккаунт"
	}
	return userID, name, nil
}

// LoginVkAccountOAuth performs VK OAuth implicit flow (no phone required).
// It prints the authorize URL, opens the default browser when possible, then
// reads the full redirect URL from stdin (user copies it from the browser's
// address bar after VK redirects to oauth.vk.ru/blank.html).
// The access_token in the fragment is used to fetch a user profile and is
// persisted as the VK account token.
func LoginVkAccountOAuth(ctx context.Context) (*vkAccount, error) {
	log.Printf("[VK OAuth] Starting VK OAuth implicit flow")

	authURL := buildAuthorizeUrl()
	log.Printf("[VK OAuth] Authorize URL: %s", authURL)
	fmt.Printf("\nОткройте в браузере:\n%s\n", authURL)

	// Try to open the browser automatically (best effort).
	_ = openBrowser(authURL)

	fmt.Println("После авторизации скопируйте полную страницу перенаправления из адресной строки браузера")
	fmt.Println("(должна начинаться с https://oauth.vk.ru/blank.html#access_token=...)")
	fmt.Print("Вставьте URL здесь: ")

	// Read the redirect URL from stdin.
	var redirectURL string
	if _, err := fmt.Scanln(&redirectURL); err != nil {
		return nil, fmt.Errorf("failed to read redirect URL: %w", err)
	}
	redirectURL = strings.TrimSpace(redirectURL)

	accessToken, userIDFromFragment, err := extractTokenFromRedirect(redirectURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse redirect URL: %w", err)
	}

	log.Printf("[VK OAuth] Received access token, fetching user profile")

	userID, displayName, err := fetchUserProfile(accessToken)
	if err != nil {
		// Fall back to the user_id returned by VK if profile fetch fails.
		userID = userIDFromFragment
		if userID == "" {
			return nil, fmt.Errorf("failed to fetch VK user profile: %w", err)
		}
		displayName = "ID " + userID
	}

	acct := &vkAccount{
		AccessToken: accessToken,
		UserID:      userID,
		ExpiresIn:   0,
		TokenType:   "Bearer",
		Scope:       vkOAuthScopes,
		UpdatedAt:   time.Now().Unix(),
	}

	if err := saveVkAccount(acct); err != nil {
		log.Printf("[VK OAuth] Warning: failed to persist token: %v", err)
	}
	SetVkAuthMode("account")
	_ = saveVkAuthState("account", getVkAnonPath())

	log.Printf("[VK OAuth] Authorization successful, user_id=%s (%s)", acct.UserID, displayName)
	return acct, nil
}

// ─── Turn creds injection (backwards compat for TURN_CREDS| protocol) ───

type turnCredsPayload struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
}

type vkCredsFile struct {
	Hashes map[string]turnCredsPayload `json:"hashes"`
}

const accountCredsLifetime = 9 * time.Minute

type injectedTurnCreds struct {
	Username  string
	Password  string
	URLs      []string
	ExpiresAt time.Time
}

var (
	injectedCredsMu     sync.RWMutex
	injectedCredsByLink map[string]injectedTurnCreds

	// TurnCredsResultChan receives TURN credentials from an external source
	// (stdin / control socket / Android app) for VK account auth.
	TurnCredsResultChan = make(chan turnCredsPayload, 1)
)

func init() {
	injectedCredsByLink = make(map[string]injectedTurnCreds)
}

func injectTurnCreds(link, user, pass string, urls []string) {
	link = strings.TrimSpace(link)
	addresses := turnURLsToAddresses(urls)
	if link == "" || user == "" || pass == "" || len(addresses) == 0 {
		return
	}
	injectedCredsMu.Lock()
	defer injectedCredsMu.Unlock()
	injectedCredsByLink[link] = injectedTurnCreds{
		Username:  user,
		Password:  pass,
		URLs:      cloneStringSlice(addresses),
		ExpiresAt: time.Now().Add(accountCredsLifetime),
	}
}

func getInjectedTurnCreds(link string) (user, pass string, urls []string, ok bool) {
	link = strings.TrimSpace(link)
	injectedCredsMu.RLock()
	creds, exists := injectedCredsByLink[link]
	injectedCredsMu.RUnlock()
	if !exists {
		return "", "", nil, false
	}
	if time.Now().After(creds.ExpiresAt) {
		injectedCredsMu.Lock()
		delete(injectedCredsByLink, link)
		injectedCredsMu.Unlock()
		return "", "", nil, false
	}
	return creds.Username, creds.Password, cloneStringSlice(creds.URLs), true
}

// GetInjectedTurnCreds is the exported alias for CLI introspection.
func GetInjectedTurnCreds(link string) (user, pass string, urls []string, ok bool) {
	return getInjectedTurnCreds(link)
}

func invalidateInjectedTurnCreds(link string) {
	link = strings.TrimSpace(link)
	injectedCredsMu.Lock()
	delete(injectedCredsByLink, link)
	injectedCredsMu.Unlock()
}

// LoadVkCredsFile loads account TURN credentials from a JSON file
// ({"hashes": {"<link>": {"u":..,"p":..,"urls":[..]}}}) into the injected map.
func LoadVkCredsFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var file vkCredsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return err
	}
	count := 0
	for link, payload := range file.Hashes {
		injectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
		count++
	}
	log.Printf("[VK Auth] Loaded %d account TURN credential set(s) from file %s", count, path)
	return nil
}

func drainTurnCredsResult() {
	select {
	case <-TurnCredsResultChan:
	default:
	}
}

// HandleTurnCredsStdinLine processes a TURN_CREDS| line received from stdin
// or the control socket.
// Format: TURN_CREDS|<link>|<base64 JSON: {"u":"user","p":"pass","urls":[...]} >
func HandleTurnCredsStdinLine(line string) {
	line = strings.TrimPrefix(line, "TURN_CREDS|")
	if strings.HasPrefix(line, "error:") {
		drainTurnCredsResult()
		TurnCredsResultChan <- turnCredsPayload{}
		return
	}

	parts := strings.SplitN(line, "|", 2)
	if len(parts) != 2 {
		return
	}
	link := strings.TrimSpace(parts[0])
	payloadRaw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		log.Printf("[VK Auth] TURN_CREDS decode error: %v", err)
		return
	}
	var payload turnCredsPayload
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		log.Printf("[VK Auth] TURN_CREDS JSON error: %v", err)
		return
	}
	if payload.User == "" || payload.Pass == "" || len(payload.URLs) == 0 {
		log.Printf("[VK Auth] TURN_CREDS rejected: empty fields for link %s", link)
		return
	}
	injectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
	normalized := turnURLsToAddresses(payload.URLs)
	payload.URLs = cloneStringSlice(normalized)
	drainTurnCredsResult()
	TurnCredsResultChan <- payload
	log.Printf("[VK Auth] Account TURN creds received for link %s (urls=%d)", link, len(payload.URLs))
}

// requestAccountTurnCreds waits for account TURN credentials to be supplied
// externally (via TURN_CREDS| on stdin/socket). Returns creds or an error
// on cancellation/timeout.
func requestAccountTurnCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	link = strings.TrimSpace(link)
	if u, p, urls, ok := getInjectedTurnCreds(link); ok {
		return u, p, urls, nil
	}

	drainTurnCredsResult()
	log.Printf("[STREAM %d] [VK Auth] Waiting for account TURN creds (link=%s...)", streamID, shortLink(link))

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	select {
	case payload := <-TurnCredsResultChan:
		if payload.User == "" {
			return "", "", nil, fmt.Errorf("VK account auth cancelled")
		}
		injectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
		if u, p, urls, ok := getInjectedTurnCreds(link); ok {
			return u, p, urls, nil
		}
		return payload.User, payload.Pass, turnURLsToAddresses(payload.URLs), nil
	case <-waitCtx.Done():
		return "", "", nil, fmt.Errorf("VK account auth timeout: %w", waitCtx.Err())
	}
}

// fetchAccountVkCreds obtains TURN credentials in VK account mode using the
// stored VK account access token. It creates a real VK call via calls.start
// (mirroring Android VkOAuthClient.createCalls()), extracts the call hash,
// then runs the account-authenticated token chain (getTokenChain) on that hash.
func fetchAccountVkCreds(ctx context.Context, link string, streamID int, vkAccountToken string) (string, string, []string, error) {
	// Step 1: Create a real VK call using the account token, extract its hash.
	callHash, err := createVkCall(ctx, vkAccountToken)
	if err != nil {
		return "", "", nil, err
	}
	log.Printf("[STREAM %d] [VK Account] Created call hash=%s", streamID, callHash)

	// Step 2: Run the account-authenticated token chain on the created call hash.
	creds := vkCredentialsList[0]
	jar := tlsclient.NewCookieJar()
	captchaResult := make(chan string, 1)

	return getTokenChain(ctx, callHash, streamID, "", creds, jar, vkAccountToken, captchaResult, func() string { return "auto" }, func(mode, redirectURI, sessionToken string) {})
}

// createVkCall creates a VK conference via calls.start using the account access
// token and returns the normalized invite hash (mirrors Android
// VkOAuthClient.createCalls() → calls.start).
func createVkCall(ctx context.Context, accessToken string) (string, error) {
	u := neturl.URL{
		Scheme: "https",
		Host:   "api.vk.ru",
		Path:   "/method/calls.start",
	}
	q := u.Query()
	q.Set("access_token", accessToken)
	q.Set("v", vkOAuthAPIVersion)
	u.RawQuery = q.Encode()

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return "", fmt.Errorf("calls.start request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("calls.start read failed: %w", err)
	}

	var obj map[string]interface{}
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", fmt.Errorf("calls.start parse failed: %w (body: %s)", err, string(body))
	}

	if errObj, hasErr := obj["error"].(map[string]interface{}); hasErr {
		code := 0
		if c, ok := errObj["error_code"].(float64); ok {
			code = int(c)
		}
		msg, _ := errObj["error_msg"].(string)
		return "", fmt.Errorf("calls.start error_code=%d: %s", code, msg)
	}

	respMap, ok := obj["response"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("unexpected calls.start response: %s", string(body))
	}
	joinLink, _ := respMap["join_link"].(string)
	if joinLink == "" {
		return "", fmt.Errorf("missing join_link in calls.start response: %s", string(body))
	}

	hash := normalizeInviteHash(joinLink)
	if hash == "" {
		return "", fmt.Errorf("failed to normalize invite hash from: %s", joinLink)
	}
	return hash, nil
}

// normalizeInviteHash extracts the call hash from a VK call join link
// (https://vk.com/call/join/<hash>) or returns the input if it is already a
// bare hash (mirrors Android VkCallPoolLogic.normalizeInviteHash).
func normalizeInviteHash(joinLink string) string {
	joinLink = strings.TrimSpace(joinLink)
	if joinLink == "" {
		return ""
	}
	// Already a bare hash.
	if hashRe.MatchString(joinLink) {
		return joinLink
	}
	// Extract from https://vk.com/call/join/<hash> or similar.
	m := hashURLRe.FindStringSubmatch(joinLink)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func shortLink(link string) string {
	if len(link) <= 8 {
		return link
	}
	return link[:8]
}

// normalizeVkPhone normalizes a phone number to VK's expected international
// format (+7XXXXXXXXXX). It accepts +7..., 7..., 8..., or local formats.
func normalizeVkPhone(phone string) string {
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return ""
	}
	// Strip common separators.
	stripped := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r == '+' {
			return r
		}
		return -1
	}, phone)

	if strings.HasPrefix(stripped, "+7") {
		return stripped
	}
	if strings.HasPrefix(stripped, "7") && len(stripped) == 11 {
		return "+" + stripped
	}
	if strings.HasPrefix(stripped, "8") && len(stripped) == 11 {
		return "+7" + stripped[1:]
	}
	return stripped
}

// NormalizeVkPhone is the exported alias of normalizeVkPhone for CLI introspection.
func NormalizeVkPhone(phone string) string {
	return normalizeVkPhone(phone)
}

// HasInjectedCredsForAny reports whether account TURN creds are stored for
// any of the given links.
func HasInjectedCredsForAny(links []string) bool {
	for _, link := range links {
		if _, _, _, ok := getInjectedTurnCreds(link); ok {
			return true
		}
	}
	return false
}

// ensureNet checks that the host resolves (used to validate VK OAuth endpoint reachability).
func ensureNet(host string) bool {
	_, err := net.LookupHost(host)
	return err == nil
}
