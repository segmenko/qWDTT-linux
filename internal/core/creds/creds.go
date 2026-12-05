package creds

import (
	"context"
	"errors"
	"sync"
	"time"
)

// TurnParams — конфигурация TURN.
type TurnParams struct {
	Hosts    []string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
	// NoDTLS: пропустить DTLS и идти RTP-obfs AEAD напрямую поверх TURN relay.
	NoDTLS bool
	// RawMode: raw-IP без WireGuard.
	RawMode bool
	// Transport: транспорт до TURN-relay — "udp" (по умолчанию) или "tcp".
	Transport string
}

// Credentials — учетные данные TURN.
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}

// VKCredentials — учетные данные VK приложения.
type VKCredentials struct {
	ClientID     string
	ClientSecret string
}

// GetCreds — универсальная точка входа для получения TURN-кредов.
func GetCreds(ctx context.Context, hash string, streamID int, tp *TurnParams, deviceID string) (string, string, []string, error) {
	if tp == nil {
		return "", "", nil, errors.New("creds: nil TurnParams")
	}

	cache := getStreamCache(streamID)
	cache.mu.RLock()
	if cache.creds.Link == hash && time.Now().Before(cache.creds.ExpiresAt) && len(cache.creds.ServerAddrs) > 0 {
		c := cache.creds
		cache.mu.RUnlock()
		return c.User, c.Pass, cloneStringSlice(c.ServerAddrs), nil
	}
	cache.mu.RUnlock()

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if cache.creds.Link == hash && time.Now().Before(cache.creds.ExpiresAt) && len(cache.creds.ServerAddrs) > 0 {
		c := cache.creds
		return c.User, c.Pass, cloneStringSlice(c.ServerAddrs), nil
	}

	user, pass, urls, err := fetchCreds(ctx, hash, streamID, tp, deviceID)
	if err != nil {
		return "", "", nil, err
	}

	cache.creds = TurnCredentials{
		User:          user,
		Pass:          pass,
		ServerAddrs:   urls,
		ExpiresAt:     time.Now().Add(credentialLifetime - cacheSafetyMargin),
		Link:          hash,
		CacheStreamID: streamID,
	}
	return user, pass, cloneStringSlice(urls), nil
}

// fetchCreds маршрутизирует запрос кредов. В текущей реализации просто возвращает
// пустые креды — реальная авторизация через VK анонимный путь не реализована.
func fetchCreds(ctx context.Context, hash string, streamID int, tp *TurnParams, deviceID string) (string, string, []string, error) {
	return "", "", nil, errors.New("creds: VK creds not implemented without VK auth module")
}

// TurnCredentials — кэшируемые TURN-креды с временем истечения и ссылкой на хеш.
type TurnCredentials struct {
	User          string
	Pass          string
	ServerAddrs   []string
	ExpiresAt     time.Time
	Link          string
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

// GetStreamCache возвращает StreamCredentialsCache для потока.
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

func (c *StreamCredentialsCache) Invalidate() {
	c.mu.Lock()
	c.creds = TurnCredentials{}
	c.errorCount = 0
	c.lastErrorTime = 0
	c.mu.Unlock()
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

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
