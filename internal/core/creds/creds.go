package creds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	neturl "net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"

	"github.com/qwdtt/qwdtt/internal/core/captcha"
	"github.com/qwdtt/qwdtt/internal/core/profile"
	"github.com/qwdtt/qwdtt/internal/core/vkteams"
)

// TurnParams — конфигурация TURN.
type TurnParams struct {
	Hosts     []string
	Port      string
	Hashes    []string
	WrapKey   []byte
	ObfsMode  string
	NoDTLS    bool
	RawMode   bool
	Transport string
	VkAuthMode string
	TeamsCacheFile string
	VkAnonPath string
	VkCredsFile string
}

// Credentials — учетные данные TURN.
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}

// TurnCredentials — кэшируемые TURN-креды.
type TurnCredentials struct {
	User          string
	Password    string
	ServerAddrs []string
	ExpiresAt   time.Time
	Link        string
	CacheStreamID int
}

// StreamCredentialsCache — кэш кредов на поток.
type StreamCredentialsCache struct {
	creds         TurnCredentials
	mu            sync.RWMutex
	errorCount    int32
	lastErrorTime int64
}

type credentialsStore struct {
	mu     sync.RWMutex
	caches map[int]*StreamCredentialsCache
}

var store = credentialsStore{
	caches: make(map[int]*StreamCredentialsCache),
}

const (
	streamsPerCache   = 10
	credentialLifetime = 10 * time.Minute
	cacheSafetyMargin  = 60 * time.Second
	errorWindow        = 10 * time.Second
	maxCacheErrors     = 3
)

func getCacheID(streamID int) int {
	return streamID / streamsPerCache
}

func GetStreamCache(streamID int) *StreamCredentialsCache {
	return getStreamCache(streamID)
}

func getStreamCache(streamID int) *StreamCredentialsCache {
	cacheID := getCacheID(streamID)

	store.mu.RLock()
	cache, exists := store.caches[cacheID]
	store.mu.RUnlock()
	if exists {
		return cache
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if cache, exists = store.caches[cacheID]; exists {
		return cache
	}
	cache = &StreamCredentialsCache{}
	store.caches[cacheID] = cache
	return cache
}

func (c *StreamCredentialsCache) Invalidate(streamID int) {
	c.mu.Lock()
	c.creds = TurnCredentials{}
	c.errorCount = 0
	c.lastErrorTime = 0
	c.mu.Unlock()

	if GetVkAuthMode() == "teams" {
		vkteams.DropTeamsStored(getCacheID(streamID))
	}

	log.Printf("[STREAM %d] [VK Auth] Credentials cache invalidated", streamID)
}

func (c *StreamCredentialsCache) RecordAuthError(now int64) (count int32, invalidated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now-c.lastErrorTime > int64(errorWindow.Seconds()) {
		c.errorCount = 0
	}
	c.errorCount++
	c.lastErrorTime = now
	count = c.errorCount
	if count >= maxCacheErrors {
		c.creds = TurnCredentials{}
		c.errorCount = 0
		c.lastErrorTime = 0
		return count, true
	}
	return count, false
}

func (c *StreamCredentialsCache) ResetAuthError() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errorCount = 0
	c.lastErrorTime = 0
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// ─── VK Auth Mode globals ───

var (
	vkAuthMode     string
	vkAnonPath     string
	vkCredsFile    string
	teamsCacheFile string

	vkAnonDisabled   bool
	vkAnonDisabledMu sync.Mutex
)

func SetVkAuthMode(mode string) { vkAuthMode = mode }
func GetVkAuthMode() string {
	if vkAuthMode == "" {
		return "teams"
	}
	return vkAuthMode
}
func SetVkAnonPath(path string) { vkAnonPath = path }
func GetVkAnonPath() string {
	if vkAnonPath == "" {
		return "vkcalls"
	}
	return vkAnonPath
}
func SetVkCredsFile(path string) { vkCredsFile = path }
func GetVkCredsFile() string { return vkCredsFile }
func SetTeamsCacheFile(path string) { teamsCacheFile = path }
func GetTeamsCacheFile() string { return teamsCacheFile }
func SetVkAnonDisabled(disabled bool) {
	vkAnonDisabledMu.Lock()
	vkAnonDisabled = disabled
	vkAnonDisabledMu.Unlock()
}
func IsVkAnonDisabled() bool {
	vkAnonDisabledMu.Lock()
	defer vkAnonDisabledMu.Unlock()
	return vkAnonDisabled
}

// ─── GetCreds — универсальная точка входа ───

func GetCreds(ctx context.Context, hash string, streamID int, tp *TurnParams, deviceID string) (string, string, []string, error) {
	if tp == nil {
		return "", "", nil, errors.New("creds: nil TurnParams")
	}

	mode := tp.VkAuthMode
	if mode == "" {
		mode = GetVkAuthMode()
	}

	switch mode {
	case "anonymous":
		return getVkCredsAnon(ctx, hash, streamID)
	case "teams":
		return getVkCredsTeams(ctx, hash, streamID, tp)
	default:
		return "", "", nil, fmt.Errorf("creds: unknown VK auth mode %q (use anonymous/teams)", mode)
	}
}

// ─── Teams mode (delegates to vkteams package) ───

func getVkCredsTeams(ctx context.Context, hash string, streamID int, tp *TurnParams) (string, string, []string, error) {
	tc, err := vkteams.FetchTeamsCredentials(ctx, hash, streamID)
	if err != nil {
		return "", "", nil, err
	}
	return tc.Username, tc.Password, cloneStringSlice(tc.ServerAddrs), nil
}

// ─── Anonymous mode ───

func getVkCredsAnon(ctx context.Context, hash string, streamID int) (string, string, []string, error) {
	cache := getStreamCache(streamID)
	cache.mu.Lock()
	defer cache.mu.Unlock()

	if cache.creds.Link == hash && time.Now().Before(cache.creds.ExpiresAt) && len(cache.creds.ServerAddrs) > 0 {
		return cache.creds.User, cache.creds.Password, cloneStringSlice(cache.creds.ServerAddrs), nil
	}

	user, pass, addrs, err := fetchVkCredsAnon(ctx, hash, streamID)
	if err != nil {
		return "", "", nil, err
	}

	cache.creds = TurnCredentials{
		User:          user,
		Password:      pass,
		ServerAddrs:   addrs,
		ExpiresAt:     time.Now().Add(credentialLifetime),
		Link:          hash,
		CacheStreamID: streamID,
	}
	return user, pass, addrs, nil
}

// ─── Anonymous VK Calls + Legacy credential fetcher ───

var (
	vkRequestMu           sync.Mutex
	globalLastVkFetchTime time.Time
	globalCaptchaLockout  int64
)

var errCaptchaSessionExpired = errors.New("captcha session expired, need fresh challenge")

const (
	captchaAutoWebViewTimeout  = 10 * time.Second
	captchaManualWebViewTimeout = 60 * time.Second
	captchaSelectedWebViewTimeout = 120 * time.Second
)

type VKCredentials struct {
	ClientID     string
	ClientSecret string
}

var vkCredentialsList = []VKCredentials{
	{ClientID: "6287487", ClientSecret: "MuAxFaKDYDOICzGnEOhp"},
	{ClientID: "8202606", ClientSecret: "lMRsTiMCyPnp5vfoldmn"},
}

const vkCredentialAttemptLimit = 4

type CallUnavailableError struct {
	Code    int
	Message string
}

func (e *CallUnavailableError) Error() string {
	if e == nil {
		return "VK call is unavailable"
	}
	if e.Message != "" {
		return fmt.Sprintf("VK returns error: %s (error_code=%d)", e.Message, e.Code)
	}
	return fmt.Sprintf("VK call is unavailable (error_code=%d)", e.Code)
}

func asCallUnavailableError(err error) (*CallUnavailableError, bool) {
	var callErr *CallUnavailableError
	if errors.As(err, &callErr) {
		return callErr, true
	}
	return nil, false
}

func vkErrorCode(raw interface{}) int {
	switch v := raw.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

func fatalCallError(resp map[string]interface{}) *CallUnavailableError {
	errObj, ok := resp["error"].(map[string]interface{})
	if !ok {
		return nil
	}
	code := vkErrorCode(errObj["error_code"])
	switch {
	case code == 951, code == 954:
	case code >= 9000 && code <= 9999:
	default:
		return nil
	}
	msg, _ := errObj["error_msg"].(string)
	return &CallUnavailableError{Code: code, Message: msg}
}

func vkDelayRandom(minMs, maxMs int) {
	ms := minMs + rand.Intn(maxMs-minMs+1)
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

func applyBrowserProfileFhttp(req *fhttp.Request, prof profile.Profile) {
	req.Header.Set("User-Agent", prof.UserAgent)
	req.Header.Set("sec-ch-ua", prof.SecChUa)
	req.Header.Set("sec-ch-ua-mobile", prof.SecChUaMobile)
	req.Header.Set("sec-ch-ua-platform", prof.SecChUaPlatform)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("DNT", "1")
}

func fetchVkCredsAnon(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if time.Now().Unix() < globalCaptchaLockout {
		return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED: global lockout active")
	}

	anonPath := GetVkAnonPath()
	if anonPath == "vkcalls" {
		if user, pass, addrs, err := getVKCredsViaVKCallsPath(ctx, link, streamID); err == nil {
			log.Printf("[STREAM %d] [VK Auth] Success via VK Calls path", streamID)
			return user, pass, addrs, nil
		} else {
			if callErr, ok := asCallUnavailableError(err); ok {
				return "", "", nil, callErr
			}
			if isVkAnonDisabledError(err) {
				return "", "", nil, err
			}
			log.Printf("[STREAM %d] [VK Auth] VK Calls path failed (%s), falling back to legacy", streamID, describeVKCallsFailure(err))
		}
	}

	var lastErr error
	jar := tlsclient.NewCookieJar()

	for attempt := 0; attempt < vkCredentialAttemptLimit; attempt++ {
		creds := vkCredentialsList[attempt%len(vkCredentialsList)]
		log.Printf("[STREAM %d] [VK Auth] Trying credentials: client_id=%s (attempt %d/%d)", streamID, creds.ClientID, attempt+1, vkCredentialAttemptLimit)

		user, pass, addrs, err := getTokenChainAnon(ctx, link, streamID, creds, jar)
		if err == nil {
			log.Printf("[STREAM %d] [VK Auth] Success with client_id=%s", streamID, creds.ClientID)
			return user, pass, addrs, nil
		}

		lastErr = err
		log.Printf("[STREAM %d] [VK Auth] Failed with client_id=%s: %v", streamID, creds.ClientID, err)

		if callErr, ok := asCallUnavailableError(err); ok {
			return "", "", nil, callErr
		}
		if strings.Contains(err.Error(), "CAPTCHA_WAIT_REQUIRED") || strings.Contains(err.Error(), "FATAL_CAPTCHA") {
			return "", "", nil, err
		}

		if attempt%len(vkCredentialsList) == len(vkCredentialsList)-1 && attempt+1 < vkCredentialAttemptLimit {
			wait := time.Duration(900+rand.Intn(900)) * time.Millisecond
			select {
			case <-ctx.Done():
				return "", "", nil, ctx.Err()
			case <-time.After(wait):
			}
		}
	}

	return "", "", nil, fmt.Errorf("all VK credentials failed: %w", lastErr)
}

func getTokenChainAnon(ctx context.Context, link string, streamID int, creds VKCredentials, jar tlsclient.CookieJar) (string, string, []string, error) {
	prof := profile.GetRandomProfile()
	if saved, err := profile.LoadProfileFromDisk(); err == nil && saved != nil && strings.TrimSpace(saved.UserAgent) != "" {
		prof = saved.Profile
	}

	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(jar),
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to initialize tls_client: %w", err)
	}

	name := generateCaptchaName()
	escapedName := neturl.QueryEscape(name)

	log.Printf("[STREAM %d] [VK Auth] Identity - Name: %s | UA: %s", streamID, name, prof.UserAgent)

	doRequest := func(data string, url string) (resp map[string]interface{}, err error) {
		parsedURL, err := neturl.Parse(url)
		if err != nil {
			return nil, fmt.Errorf("parse request URL: %w", err)
		}
		domain := parsedURL.Hostname()

		req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodPost, url, bytes.NewBuffer([]byte(data)))
		if err != nil {
			return nil, err
		}

		req.Host = domain
		applyBrowserProfileFhttp(req, prof)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Origin", "https://vk.ru")
		req.Header.Set("Referer", "https://vk.ru/")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Priority", "u=1, i")

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer httpResp.Body.Close()

		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			return nil, err
		}

		err = json.Unmarshal(body, &resp)
		if err != nil {
			return nil, err
		}
		return resp, nil
	}

	// Step 1: get_anonym_token
	data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s", creds.ClientID, creds.ClientSecret, creds.ClientID)
	resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
	if err != nil {
		return "", "", nil, err
	}
	dataMap, ok := resp["data"].(map[string]interface{})
	if !ok {
		return "", "", nil, fmt.Errorf("unexpected anon token response: %v", resp)
	}
	token1, ok := dataMap["access_token"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing access_token in response: %v", resp)
	}

	vkDelayRandom(100, 150)

	// Step 2: getCallPreview
	data = fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&fields=photo_200&access_token=%s", link, token1)
	resp, err = doRequest(data, "https://api.vk.ru/method/calls.getCallPreview?v=5.275&client_id="+creds.ClientID)
	if err != nil {
		log.Printf("[STREAM %d] [VK Auth] Warning: getCallPreview failed: %v", streamID, err)
	} else if callErr := fatalCallError(resp); callErr != nil {
		log.Printf("[STREAM %d] [VK Auth] getCallPreview returned non-retryable call error: %v", streamID, callErr)
		return "", "", nil, callErr
	}

	vkDelayRandom(200, 400)

	// Step 3: getAnonymousToken
	originalData := fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&name=%s&access_token=%s", link, escapedName, token1)
	data = originalData
	urlAddr := fmt.Sprintf("https://api.vk.ru/method/calls.getAnonymousToken?v=5.275&client_id=%s", creds.ClientID)

	var token2 string
	var savedProfile *profile.SavedProfile
	savedProfile, _ = profile.LoadProfileFromDisk()

	for attempt := 0; ; attempt++ {
		resp, err = doRequest(data, urlAddr)
		if err != nil {
			return "", "", nil, err
		}

		if errObj, hasErr := resp["error"].(map[string]interface{}); hasErr {
			if callErr := fatalCallError(resp); callErr != nil {
				log.Printf("[STREAM %d] [VK Auth] getAnonymousToken returned non-retryable call error: %v", streamID, callErr)
				return "", "", nil, callErr
			}

			captchaErr := parseVkCaptchaError(errObj)
			if captchaErr != nil && captchaErr.RedirectURI != "" && captchaErr.SessionToken != "" {
				if attempt >= 3 {
					globalCaptchaLockout = time.Now().Add(60 * time.Second).Unix()
					return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED")
				}

				successToken, solveErr := solveCaptchaBySelectedMode(ctx, streamID, attempt+1, captchaErr, client, prof, savedProfile)
				if solveErr != nil {
					if errors.Is(solveErr, errCaptchaSessionExpired) {
						savedProfile, _ = profile.LoadProfileFromDisk()
						data = originalData
						vkDelayRandom(800, 1500)
						continue
					}
					globalCaptchaLockout = time.Now().Add(60 * time.Second).Unix()
					return "", "", nil, fmt.Errorf("CAPTCHA_WAIT_REQUIRED")
				}

				captchaAttempt := captchaErr.CaptchaAttempt
				if captchaAttempt == "0" || captchaAttempt == "" {
					captchaAttempt = "1"
				}

				data = fmt.Sprintf("vk_join_link=https://vk.com/call/join/%s&name=%s&captcha_key=&captcha_sid=%s&is_sound_captcha=0&success_token=%s&captcha_ts=%s&captcha_attempt=%s&access_token=%s",
					link, escapedName, captchaErr.CaptchaSid, neturl.QueryEscape(successToken), captchaErr.CaptchaTs, captchaAttempt, token1)
				continue
			}
			return "", "", nil, fmt.Errorf("VK API error: %v", errObj)
		}

		respMap, okLoop := resp["response"].(map[string]interface{})
		if !okLoop {
			return "", "", nil, fmt.Errorf("unexpected getAnonymousToken response: %v", resp)
		}
		token2, okLoop = respMap["token"].(string)
		if !okLoop {
			return "", "", nil, fmt.Errorf("missing token in response: %v", resp)
		}
		break
	}

	vkDelayRandom(100, 150)

	// Step 4: OK.ru anonymLogin
	sessionData := fmt.Sprintf(`{"version":2,"device_id":"%s","client_version":1.1,"client_type":"SDK_JS"}`, uuid.New())
	data = fmt.Sprintf("session_data=%s&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA", neturl.QueryEscape(sessionData))
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, err
	}
	token3, ok := resp["session_key"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing session_key in response: %v", resp)
	}

	vkDelayRandom(100, 150)

	// Step 5: joinConversationByLink → TURN creds
	data = fmt.Sprintf("joinLink=%s&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s", link, token2, token3)
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", nil, err
	}

	tsRaw, ok := resp["turn_server"].(map[string]interface{})
	if !ok {
		return "", "", nil, fmt.Errorf("missing turn_server in response: %v", resp)
	}
	user, ok := tsRaw["username"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing username in turn_server")
	}
	pass, ok := tsRaw["credential"].(string)
	if !ok {
		return "", "", nil, fmt.Errorf("missing credential in turn_server")
	}
	urlsRaw, ok := tsRaw["urls"].([]interface{})
	if !ok || len(urlsRaw) == 0 {
		return "", "", nil, fmt.Errorf("missing or empty urls in turn_server")
	}

	var addresses []string
	for _, u := range urlsRaw {
		urlStr, ok := u.(string)
		if !ok {
			continue
		}
		addresses = append(addresses, turnURLsToAddresses([]string{urlStr})...)
	}

	if len(addresses) == 0 {
		return "", "", nil, fmt.Errorf("no valid TURN addresses found")
	}

	return user, pass, addresses, nil
}

func generateCaptchaName() string {
	adjectives := []string{"bright", "calm", "swift", "gentle", "bold", "cool", "warm", "pure"}
	nouns := []string{"bird", "cat", "star", "moon", "wind", "leaf", "wave", "cloud"}
	return adjectives[rand.Intn(len(adjectives))] + nouns[rand.Intn(len(nouns))] + strconv.Itoa(rand.Intn(1000))
}

func getVKCredsViaVKCallsPath(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if os.Getenv("VK_SKIP_VKCALLS") == "1" {
		return "", "", nil, newVKCallsFailure(vkCallsFailureSkipped, fmt.Errorf("disabled by VK_SKIP_VKCALLS=1"))
	}
	return "", "", nil, newVKCallsFailure(vkCallsFailureUnavailable, fmt.Errorf("VK Calls path not yet implemented, using legacy"))
}

type vkCallsFailureKind int

const (
	vkCallsFailureUnknown vkCallsFailureKind = iota
	vkCallsFailureSkipped
	vkCallsFailureSetup
	vkCallsFailureCall
	vkCallsFailureAuth
	vkCallsFailureNetwork
	vkCallsFailureCaptcha
	vkCallsFailureUnavailable
)

type VKCallsFailure struct {
	kind vkCallsFailureKind
	err  error
}

func newVKCallsFailure(kind vkCallsFailureKind, err error) *VKCallsFailure {
	return &VKCallsFailure{kind: kind, err: err}
}

func (e *VKCallsFailure) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("vk calls failure: %d", e.kind)
}

func describeVKCallsFailure(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func isVkAnonDisabledError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "9005") || strings.Contains(msg, "anon") || strings.Contains(msg, "disabled")
}

// ─── Captcha support ───

var captchaResultChan = make(chan string, 1)

func requestWebViewCaptcha(streamID int, captchaErr *captcha.VkCaptchaError, mode string, timeout time.Duration) (string, error) {
	if captchaResultChan == nil || captchaErr == nil || captchaErr.RedirectURI == "" || captchaErr.SessionToken == "" {
		return "", fmt.Errorf("webview captcha data is incomplete")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "manual" && mode != "selected" {
		mode = "auto"
	}
	if timeout <= 0 {
		timeout = captchaAutoWebViewTimeout
	}

	select {
	case <-captchaResultChan:
	default:
	}

	fmt.Printf("CAPTCHA_SOLVE|%s|%s|%s\n", mode, captchaErr.RedirectURI, captchaErr.SessionToken)

	waitCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	select {
	case result := <-captchaResultChan:
		result = strings.TrimSpace(result)
		if result == "" {
			return "", fmt.Errorf("webview captcha returned empty result")
		}
		lowerResult := strings.ToLower(result)
		if lowerResult == "error:timeout" {
			return "", fmt.Errorf("webview captcha timed out")
		}
		if strings.HasPrefix(lowerResult, "error:") {
			return "", fmt.Errorf("webview captcha failed: %s", result)
		}
		return result, nil
	case <-waitCtx.Done():
		return "", fmt.Errorf("webview captcha timed out")
	}
}

func isCaptchaSessionDead(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "getcontent status:") ||
		strings.Contains(msg, "error_limit")
}

// ─── DNS helpers ───

func goDNSServersForPreset(preset string) []string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "cloudflare":
		return []string{"1.1.1.1:53", "1.0.0.1:53"}
	case "google":
		return []string{"8.8.8.8:53", "8.8.4.4:53"}
	default:
		return []string{"77.88.8.8:53", "77.88.8.1:53"}
	}
}

func goDNSServersForArg(arg string) []string {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "custom:") {
		raw := strings.TrimPrefix(arg, "custom:")
		var out []string
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !strings.Contains(part, ":") {
				part += ":53"
			}
			out = append(out, part)
		}
		if len(out) > 0 {
			return out
		}
		return goDNSServersForPreset("yandex")
	}
	return goDNSServersForPreset(arg)
}

func turnURLsToAddresses(urls []string) []string {
	var addresses []string
	for _, urlStr := range urls {
		clean := strings.Split(strings.TrimSpace(urlStr), "?")[0]
		address := strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
		if address != "" {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// parseVkCaptchaError parses VK captcha error from API response.
func parseVkCaptchaError(errData map[string]interface{}) *captcha.VkCaptchaError {
	codeFloat, _ := errData["error_code"].(float64)
	redirectUri, _ := errData["redirect_uri"].(string)
	errorMsg, _ := errData["error_msg"].(string)
	captchaImg, _ := errData["captcha_img"].(string)

	captchaSid, _ := errData["captcha_sid"].(string)
	if captchaSid == "" {
		if sidNum, ok := errData["captcha_sid"].(float64); ok {
			captchaSid = fmt.Sprintf("%.0f", sidNum)
		}
	}

	var sessionToken string
	if redirectUri != "" {
		if parsed, err := neturl.Parse(redirectUri); err == nil {
			sessionToken = parsed.Query().Get("session_token")
		}
	}

	var captchaTs string
	if tsFloat, ok := errData["captcha_ts"].(float64); ok {
		captchaTs = fmt.Sprintf("%.0f", tsFloat)
	} else if tsStr, ok := errData["captcha_ts"].(string); ok {
		captchaTs = tsStr
	}

	var captchaAttempt string
	if attFloat, ok := errData["captcha_attempt"].(float64); ok {
		captchaAttempt = fmt.Sprintf("%.0f", attFloat)
	} else if attStr, ok := errData["captcha_attempt"].(string); ok {
		captchaAttempt = attStr
	}

	return &captcha.VkCaptchaError{
		ErrorCode:      int(codeFloat),
		ErrorMsg:       errorMsg,
		CaptchaSid:     captchaSid,
		CaptchaImg:     captchaImg,
		RedirectURI:    redirectUri,
		SessionToken:   sessionToken,
		CaptchaTs:      captchaTs,
		CaptchaAttempt: captchaAttempt,
	}
}

// solveCaptchaBySelectedMode attempts to solve VK captcha using the selected mode.
func solveCaptchaBySelectedMode(
	ctx context.Context,
	streamID int,
	attempt int,
	captchaErr *captcha.VkCaptchaError,
	client tlsclient.HttpClient,
	prof profile.Profile,
	savedProfile *profile.SavedProfile,
) (string, error) {
	if captchaErr == nil || captchaErr.SessionToken == "" {
		return "", fmt.Errorf("no session_token in redirect_uri")
	}

	// Simplified: just request WebView captcha, automatic solving not implemented
	return requestWebViewCaptcha(streamID, captchaErr, "auto", captchaAutoWebViewTimeout)
}
