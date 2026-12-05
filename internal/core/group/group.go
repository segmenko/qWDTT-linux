package group

import (
	"context"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qwdtt/qwdtt/internal/core/creds"
	"github.com/qwdtt/qwdtt/internal/core/dispatcher"
	"github.com/qwdtt/qwdtt/internal/core/session"
	"github.com/qwdtt/qwdtt/internal/core/stats"
)

const workersPerGroup = 9

const WorkersPerGroup = workersPerGroup

const allocateGateInterval = 100 * time.Millisecond

// ParseHashes парсит строку хешей.
func ParseHashes(raw string) []string {
	var result []string
	seen := make(map[string]struct{})
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		h = normalizeVKJoinHash(h)
		if h != "" {
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			result = append(result, h)
		}
	}
	return result
}

func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}
	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}

// WorkerGroup запускает 9 воркеров с одними кредами.
func WorkerGroup(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *creds.TurnParams,
	peer *net.UDPAddr,
	d *dispatcher.Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *stats.Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
) {
	// Каскадный запуск: ждем свой сигнал от предыдущей группы
	if waitReady != nil {
		log.Printf("[ГРУППА #%d] Ожидание сигнала от предыдущей группы...", groupID)
		select {
		case <-waitReady:
		case <-ctx.Done():
			return
		}
	}

	var signalOnce sync.Once
	signalNext := func() {
		if signalReady != nil {
			signalOnce.Do(func() { close(signalReady) })
		}
	}
	defer signalNext()

	var configSent int32
	if !getConfig {
		configSent = 1
	}

	// Пауза doze-режима
	for atomic.LoadInt32(pauseFlag) != 0 {
		if ctx.Err() != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}

	hash := tp.Hashes[hashIndex%len(tp.Hashes)]
	shortHash := hash
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	log.Printf("[ГРУППА #%d] Запрос кредов (хеш: %s...)", groupID, shortHash)

	credStreamID := groupID * 100
	user, pass, turnURLs, err := creds.GetCreds(ctx, hash, credStreamID, tp, deviceID)
	if err != nil {
		log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
		return
	}
	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, turnURLs, len(workerIDs))

	var configRequestInFlight int32
	var wg sync.WaitGroup
	var credsMu sync.RWMutex

	credsSnapshot := creds.Credentials{
		User:          user,
		Pass:          pass,
		TurnURLs:      turnURLs,
		CacheStreamID: credStreamID,
	}

	// Общий rate-limit на TURN Allocate по всей группе
	allocateTicker := time.NewTicker(allocateGateInterval)
	defer allocateTicker.Stop()

	for i, wid := range workerIDs {
		wg.Add(1)

		workerDelay := time.Duration(i) * 75 * time.Millisecond

		go func(wid int, delay time.Duration) {
			defer wg.Done()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0

			for {
				if ctx.Err() != nil {
					return
				}

				getConf := false
				if shouldGetConfig && atomic.LoadInt32(&configSent) == 0 {
					getConf = atomic.CompareAndSwapInt32(&configRequestInFlight, 0, 1)
				}
				var cc chan<- string
				if getConf {
					cc = configCh
				}

				credsMu.RLock()
				cs := credsSnapshot
				credsMu.RUnlock()

				sessStarted := time.Now()
				configDelivered, sessErr := session.RunSession(
					ctx, tp, peer, d, localPort,
					getConf, cc, wid, &cs, deviceID, password, stats, allocateTicker.C,
				)

				if getConf {
					if configDelivered {
						atomic.StoreInt32(&configSent, 1)
					} else {
						atomic.StoreInt32(&configRequestInFlight, 0)
					}
				}

				var errStr, errStrLower string
				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					errStr = sessErr.Error()
					errStrLower = strings.ToLower(errStr)

					if strings.Contains(errStr, "хеш мёрдв") ||
						strings.Contains(errStr, "FATAL_AUTH") {
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка: %s", wid, errStr)
						return
					}

					attempt++
					if strings.Contains(errStrLower, "quota") || strings.Contains(errStr, "486") {
						log.Printf("[ВОРКЕР #%d] [TURN] Квота relay исчерпана: %s", wid, errStr)
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}

					if strings.Contains(errStrLower, "error 29") ||
						strings.Contains(errStrLower, "cannot create socket") {
						log.Printf("[ВОРКЕР #%d] Невосстановимая TURN/STUN ошибка: %s", wid, errStr)
						return
					}
				}

				if ctx.Err() != nil {
					return
				}

				if time.Since(sessStarted) > 60*time.Second {
					attempt = 1
				}

				retryDelay := time.Duration(5+rand.Intn(11)) * time.Second
				if strings.Contains(errStrLower, "quota") || strings.Contains(errStr, "486") {
					retryDelay = time.Duration(30+rand.Intn(31)) * time.Second
				} else if strings.Contains(errStrLower, "broken pipe") ||
					strings.Contains(errStrLower, "connection reset by peer") ||
					strings.Contains(errStrLower, "unexpected eof") {
					retryDelay = time.Duration(1+rand.Intn(3)) * time.Second
				}
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(wid, workerDelay)
	}

	wg.Wait()
	log.Printf("[ГРУППА #%d] Все воркеры группы завершились.", groupID)
}
