package vkteams

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"
	"github.com/qwdtt/qwdtt/internal/core/name"
)

// consts — протокол VK Teams (обратный инжиниринг из libwdtt.so, см. docs/vk-teams-turn/).
const (
	teamsBaseURL    = "https://u.myteam.vmailru.net/api/v149"
	teamsOKURL      = "https://calls.okcdn.ru/fb.do"
	teamsAppKey     = "CIAPPDKGDIHBABABA"
	teamsWimKey     = "ic1zmlWFTdkiTnkL" // после "zm" — буква l, не цифра 1
	teamsUserAgent  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	teamsLinkPrefix = "turn:"

	// TEAMS_LINK_PLACEHOLDER подставляется вместо хеша звонка там, где клиент требует строку.
	TEAMS_LINK_PLACEHOLDER = "vkteams"

	// TEAMS_MAX_WORKERS — потолок потоков в режиме teams (каждые 9 = свой гость и звонок).
	TEAMS_MAX_WORKERS = 54

	// TEAMS_REUSE_MAX_AGE — старше этого не переиспользуем кэш, даже если креды ещё живы.
	TEAMS_REUSE_MAX_AGE = 2 * time.Hour

	teamsMinInterval      = time.Second
	teamsRateLimitLockout = time.Minute
	teamsAttempts         = 3
	teamsBudgetWindow     = 10 * time.Minute
	teamsBudget           = 20
	teamsExpiryMargin     = 10 * time.Minute
	teamsExpiryFallback   = 9 * time.Minute
)

var (
	teamsMu          sync.Mutex
	teamsLastFetch   time.Time
	teamsLockedUntil time.Time
	teamsRecent      []time.Time

	teamsRetryDelay = time.Second
)

// TurnCredentials — результат получения TURN-кредов.
type TurnCredentials struct {
	Username   string
	Password   string
	ServerAddrs []string
	ExpiresAt  time.Time
}

// teamsPost — абстракция над HTTP POST для подмены в тестах.
type teamsPost func(ctx context.Context, url, contentType, body string, headers map[string]string) (map[string]interface{}, string, error)

var teamsNewPost = newTeamsPost

// FetchTeamsCredentials — credential source для режима teams.
// Сначала пытается взять креды из кэша на диске; иначе регистрирует гостя,
// создаёт звонок и извлекает turn_server из ответа.
func FetchTeamsCredentials(ctx context.Context, _ string, streamID int) (TurnCredentials, error) {
	cacheID := getCacheID(streamID)

	teamsMu.Lock()
	defer teamsMu.Unlock()

	if creds, ok := loadTeamsStored(cacheID, time.Now()); ok {
		log.Printf("[ВК-TEAMS] Креды из кэша: TURN %s", strings.Join(creds.ServerAddrs, ", "))
		return creds, nil
	}

	var lastErr error
	for attempt := 1; attempt <= teamsAttempts; attempt++ {
		if err := teamsWait(ctx, attempt); err != nil {
			return TurnCredentials{}, err
		}
		post, err := teamsNewPost()
		if err != nil {
			return TurnCredentials{}, err
		}
		log.Printf("[ВК-TEAMS] Регистрирую гостя и создаю звонок (попытка %d/%d)...", attempt, teamsAttempts)
		creds, err := mintTeamsCredentials(ctx, post, time.Now)
		teamsLastFetch = time.Now()
		teamsRecent = append(teamsRecent, teamsLastFetch)
		if err == nil {
			log.Printf("[ВК-TEAMS] Креды получены: TURN %s, живут ещё %v",
				strings.Join(creds.ServerAddrs, ", "), time.Until(creds.ExpiresAt).Truncate(time.Minute))
			saveTeamsStored(cacheID, creds)
			return creds, nil
		}
		lastErr = err
		log.Printf("[ВК-TEAMS] Ошибка: %v", err)
		if ctx.Err() != nil {
			return TurnCredentials{}, ctx.Err()
		}
		if strings.Contains(strings.ToLower(err.Error()), "rate limit") {
			teamsLockedUntil = time.Now().Add(teamsRateLimitLockout)
			break
		}
		if isNetworkError(err) {
			break
		}
	}
	if isNetworkError(lastErr) {
		return TurnCredentials{}, fmt.Errorf("%w: не удалось подключиться к VK Teams после %d попыток", ErrVKTeamsServiceUnavailable, teamsAttempts)
	}
	return TurnCredentials{}, lastErr
}

// teamsWait выдерживает паузы и проверяет ограничения на регистрацию гостей.
// Вызывается под teamsMu.
func teamsWait(ctx context.Context, attempt int) error {
	if left := time.Until(teamsLockedUntil); left > 0 {
		return fmt.Errorf("VK Teams: пауза после rate limit ещё %v", left.Truncate(time.Second))
	}

	recent := teamsRecent[:0]
	now := time.Now()
	for _, t := range teamsRecent {
		if now.Sub(t) < teamsBudgetWindow {
			recent = append(recent, t)
		}
	}
	teamsRecent = recent
	if len(teamsRecent) >= teamsBudget {
		return fmt.Errorf("VK Teams: слишком много регистраций (%d за %v)", len(teamsRecent), teamsBudgetWindow)
	}

	wait := teamsMinInterval - now.Sub(teamsLastFetch)
	if attempt > 1 {
		wait = time.Duration(attempt-1) * teamsRetryDelay
	}
	if wait <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// newTeamsPost создаёт HTTP клиент с профилем Chrome через tls-client + fhttp.
func newTeamsPost() (teamsPost, error) {
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
	)
	if err != nil {
		return nil, fmt.Errorf("VK Teams: create tls client: %w", err)
	}

	return func(ctx context.Context, url, contentType, body string, headers map[string]string) (map[string]interface{}, string, error) {
		req, err := fhttp.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", teamsUserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", "https://myteam.mail.ru")
		req.Header.Set("Referer", "https://myteam.mail.ru/")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()

		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, "", err
		}
		var out map[string]interface{}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, "", fmt.Errorf("HTTP %d, ответ не JSON", resp.StatusCode)
		}
		return out, resp.Header.Get("Date"), nil
	}, nil
}

// mintTeamsCredentials проходит всю цепочку: гость → сессия → токен звонков →
// анонимный вход в OK → новый звонок.
func mintTeamsCredentials(ctx context.Context, post teamsPost, now func() time.Time) (TurnCredentials, error) {
	deviceID := uuid.NewString()

	var serverDate string

	call := func(step, url, contentType, body string, headers map[string]string) (map[string]interface{}, error) {
		resp, date, err := post(ctx, url, contentType, body, headers)
		if err != nil {
			if isNetworkError(err) {
				return nil, fmt.Errorf("VK Teams %s: %w: %w", step, ErrVKTeamsServiceUnavailable, err)
			}
			return nil, fmt.Errorf("VK Teams %s: %w", step, err)
		}
		if date != "" {
			serverDate = date
		}
		return resp, nil
	}
	postJSON := func(step, path string, payload interface{}, headers map[string]string) (map[string]interface{}, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("VK Teams %s: %w", step, err)
		}
		return call(step, teamsBaseURL+path, "application/json", string(body), headers)
	}
	postForm := func(step, url string, form neturl.Values, headers map[string]string) (map[string]interface{}, error) {
		return call(step, url, "application/x-www-form-urlencoded", form.Encode(), headers)
	}

	// 1. Гость
	r, err := call("guest", teamsBaseURL+"/rapi/auth/guest", "application/json",
		fmt.Sprintf(`{"reqId":"78200-%d","params":{"name":"%s","scopes":["calls/probe"]}}`, now().Unix(), name.GenerateName()),
		map[string]string{})
	if err != nil {
		return TurnCredentials{}, err
	}
	token := findStr(r, "token")
	sn := findStr(r, "sn")
	if token == "" || sn == "" {
		return TurnCredentials{}, fmt.Errorf("VK Teams guest: no token or sn")
	}

	// 2. Сессия
	form := neturl.Values{}
	form.Set("ts", strconv.FormatInt(now().Unix(), 10))
	form.Set("a", token)
	form.Set("userSn", sn)
	form.Set("k", teamsWimKey)
	form.Set("view", "online")
	form.Set("clientName", "webVKTeams")
	form.Set("language", "en-US")
	form.Set("deviceId", deviceID)
	form.Set("sessionTimeout", "2592000")
	form.Set("assertCaps", "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000")
	form.Set("events", "myInfo,presence,webrtcMsg")

	r, err = postForm("startSession", teamsBaseURL+"/wim/aim/startSession", form, nil)
	if err != nil {
		return TurnCredentials{}, err
	}
	aimsid := findStr(r, "aimsid")
	if aimsid == "" {
		return TurnCredentials{}, fmt.Errorf("VK Teams startSession: no aimsid")
	}

	// 3. Токен звонков
	r, err = postJSON("getAuthToken", "/rapi/okcalls/getAuthToken",
		map[string]interface{}{"reqId": fmt.Sprintf("10711-%d", now().Unix()), "aimsid": aimsid},
		map[string]string{"X-Teams-Aimsid": aimsid})
	if err != nil {
		return TurnCredentials{}, err
	}
	authToken := findStr(r, "token")
	if authToken == "" {
		return TurnCredentials{}, fmt.Errorf("VK Teams getAuthToken: no token")
	}

	// 4. Анонимный вход в OK
	form = neturl.Values{}
	form.Set("method", "auth.anonymLogin")
	form.Set("application_key", teamsAppKey)
	form.Set("format", "JSON")
	sessionData := map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	}
	sessionDataJSON, _ := json.Marshal(sessionData)
	form.Set("session_data", string(sessionDataJSON))

	r, err = postForm("anonymLogin", teamsOKURL, form, nil)
	if err != nil {
		return TurnCredentials{}, err
	}
	sessionKey := findStr(r, "session_key")
	if sessionKey == "" {
		return TurnCredentials{}, fmt.Errorf("VK Teams anonymLogin: no session_key")
	}

	// 5. Звонок
	form = neturl.Values{}
	form.Set("method", "vchat.startConversation")
	form.Set("application_key", teamsAppKey)
	form.Set("format", "JSON")
	form.Set("session_key", sessionKey)
	form.Set("anonymToken", authToken)
	form.Set("conversationId", uuid.NewString())
	form.Set("isVideo", "false")
	form.Set("protocolVersion", "6")
	form.Set("createJoinLink", "true")

	r, err = postForm("startConversation", teamsOKURL, form, nil)
	if err != nil {
		return TurnCredentials{}, err
	}
	turn := teamsFind(r, "turn_server").(map[string]interface{})
	if turn == nil {
		return TurnCredentials{}, fmt.Errorf("VK Teams startConversation: no turn_server (%s)", teamsErrorSummary(r))
	}

	urls := teamsFind(turn, "urls")
	username := teamsFind(turn, "username")
	password := teamsFind(turn, "credential")

	var urlList []string
	switch u := urls.(type) {
	case []interface{}:
		for _, item := range u {
			if s, ok := item.(string); ok {
				urlList = append(urlList, s)
			}
		}
	case string:
		if u != "" {
			urlList = []string{u}
		}
	}
	userStr, _ := username.(string)
	passStr, _ := password.(string)
	if len(urlList) == 0 || userStr == "" || passStr == "" {
		return TurnCredentials{}, fmt.Errorf("VK Teams: incomplete turn_server (urls=%d user=%q pass=%q)", len(urlList), userStr, passStr)
	}

	addresses := turnURLsToAddresses(urlList)

	expiresAt := teamsExpiry(userStr, serverDate, now())

	return TurnCredentials{
		Username:   userStr,
		Password:   passStr,
		ServerAddrs: addresses,
		ExpiresAt:  expiresAt,
	}, nil
}

func findStr(m map[string]interface{}, key string) string {
	v := findAny(m, key)
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func findAny(m map[string]interface{}, key string) interface{} {
	if v, ok := m[key]; ok {
		return v
	}
	for _, v := range m {
		if mm, ok := v.(map[string]interface{}); ok {
			if found := findAny(mm, key); found != nil {
				return found
			}
		}
	}
	return nil
}

func findMap(m map[string]interface{}, key string) map[string]interface{} {
	v := findAny(m, key)
	if mm, ok := v.(map[string]interface{}); ok {
		return mm
	}
	return nil
}

func findSlice(m map[string]interface{}, key string) []string {
	v := findAny(m, key)
	switch vv := v.(type) {
	case []interface{}:
		var out []string
		for _, item := range vv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if vv == "" {
			return nil
		}
		return []string{vv}
	}
	return nil
}

func parseExpiry(username string, now func() time.Time) time.Time {
	head := username
	if idx := strings.Index(head, ":"); idx >= 0 {
		head = head[:idx]
	}
	if t, err := strconv.ParseInt(head, 10, 64); err == nil {
		return time.Unix(t, 0)
	}
	return now().Add(8 * time.Hour)
}

func getCacheID(streamID int) int {
	return streamID / 100
}

// teamsWorkers округляет запрошенное число потоков до группы по 9,
// ограничивая диапазон [9, TEAMS_MAX_WORKERS].
func teamsWorkers(requested int) int {
	if requested < 9 {
		requested = 9
	}
	if requested > TEAMS_MAX_WORKERS {
		requested = TEAMS_MAX_WORKERS
	}
	return (requested / 9) * 9
}

// turnURLsToAddresses converts turn_server.urls from VK response to host:port.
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

// ErrVKTeamsServiceUnavailable возвращается когда сервис VK Teams
// недоступен (сетевые ошибки, connection refused, DNS failure).
var ErrVKTeamsServiceUnavailable = fmt.Errorf("сервис VK Teams недоступен")

// isNetworkError определяет сетевую ошибку (отказ соединения, таймаут, DNS).
func isNetworkError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "host is unreachable") ||
		strings.Contains(msg, "dial tcp") ||
		strings.Contains(msg, "tls: handshake") ||
		strings.Contains(msg, "use of closed network connection")
}

// teamsExpiry computes credential expiry using the server's Date header
// (from HTTP responses) to avoid premature cache expiry when device clock
// is off. Falls back to a fixed duration if parsing fails.
// now is passed explicitly for testability.
func teamsExpiry(username, serverDate string, now time.Time) time.Time {
	fallback := now.Add(teamsExpiryFallback)
	head := username
	if idx := strings.Index(head, ":"); idx >= 0 {
		head = head[:idx]
	}
	unix, err := strconv.ParseInt(head, 10, 64)
	if err != nil {
		return fallback
	}
	serverNow := now
	if len(serverDate) > 0 {
		if t, err := fhttp.ParseTime(serverDate); err == nil {
			serverNow = t
		}
	}
	left := time.Unix(unix, 0).Sub(serverNow) - teamsExpiryMargin
	if left <= 0 || left > 48*time.Hour {
		return fallback
	}
	return now.Add(left)
}

// teamsFind ищет первое непустое значение ключа на любой глубине,
// включая вложенные map и массивы (аналог Android-реализации).
func teamsFind(node interface{}, key string) interface{} {
	switch v := node.(type) {
	case map[string]interface{}:
		if found, ok := v[key]; ok && found != nil && found != "" {
			return found
		}
		for _, child := range v {
			if found := teamsFind(child, key); found != nil {
				return found
			}
		}
	case []interface{}:
		for _, child := range v {
			if found := teamsFind(child, key); found != nil {
				return found
			}
		}
	}
	return nil
}

// teamsErrorSummary берёт из ответа только коды и тексты ошибок:
// остальное может содержать токены, которые не должны попадать в логи.
func teamsErrorSummary(resp map[string]interface{}) string {
	var parts []string
	for _, key := range []string{"error_code", "error_msg", "code", "statusCode", "statusText", "reason"} {
		switch v := teamsFind(resp, key).(type) {
		case string:
			if len(v) > 120 {
				v = v[:120]
			}
			parts = append(parts, key+"="+v)
		case float64:
			parts = append(parts, key+"="+strconv.FormatInt(int64(v), 10))
		}
	}
	if len(parts) == 0 {
		return "без кода ошибки"
	}
	return strings.Join(parts, ", ")
}
