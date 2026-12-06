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

// cloneStringSlice копирует срез строк.
func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// quotaRetryDelay — пауза после «Allocation Quota Reached» (486).
// 2 → 4 → 8 → 16 → 30 с плюс разброс, чтобы после обновления кредов
// потоки не ломились разом.
func quotaRetryDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := 2 * time.Second
	for i := 1; i < streak && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d + time.Duration(rand.Intn(1000))*time.Millisecond
}

// workerRetryDelay — пауза перед повтором упавшего потока: 0,5 с с
// удвоением до 8 с плюс разброс, чтобы потоки не ломились разом.
func workerRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 500 * time.Millisecond
	for i := 1; i < attempt && d < 8*time.Second; i++ {
		d *= 2
	}
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d + time.Duration(rand.Intn(500))*time.Millisecond
}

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
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64

	var credsSnapshot creds.Credentials

	refreshCreds := func(reason string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		now := time.Now().Unix()
		// При исчерпании квоты TURN (486) старые креды уже мертвы — обновляем их
		// принудительно, игнорируя общий cooldown, чтобы не крутиться с мёртвыми кредами.
		force := strings.Contains(reason, "quota")
		if !force {
			last := lastCredRefresh.Load()
			if last > 0 && now-last < 15 {
				log.Printf("[TURN] Креды уже обновлялись %d сек назад, ждём следующий retry (%s)", now-last, reason)
				return false
			}
		}

		creds.GetStreamCache(credStreamID).Invalidate(credStreamID)
		u, p, urls, refreshErr := creds.GetCreds(ctx, hash, credStreamID, tp, deviceID)
		if refreshErr != nil {
			log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, refreshErr)
			return false
		}

		credsMu.Lock()
		credsSnapshot = creds.Credentials{
			User:          u,
			Pass:          p,
			TurnURLs:      urls,
			CacheStreamID: credStreamID,
		}
		credsMu.Unlock()
		lastCredRefresh.Store(time.Now().Unix())
		log.Printf("[TURN] Креды обновлены после %s, TURN urls=%d", reason, len(urls))
		return true
	}

	credsSnapshot = creds.Credentials{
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
			quotaStreak := 0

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
				cs.TurnURLs = cloneStringSlice(credsSnapshot.TurnURLs)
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
				var isTurnQuota bool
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
					isTurnQuota = strings.Contains(errStrLower, "quota") || strings.Contains(errStr, "486")
					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					turnCredRefreshNeeded := !isTurnQuota && (turnAllocAttrMissing ||
						strings.Contains(errStrLower, "turn allocate auth") ||
						strings.Contains(errStrLower, "invalid credential") ||
						strings.Contains(errStrLower, "stale nonce") ||
						strings.Contains(errStrLower, "allocation mismatch") ||
						strings.Contains(errStrLower, "error 508"))
					if isTurnQuota {
						quotaStreak++
						log.Printf("[ВОРКЕР #%d] [TURN] Квота relay исчерпана (%d-й раз подряд), повтор через %v: %s", wid, quotaStreak, quotaRetryDelay(quotaStreak).Truncate(time.Second), errStr)
						if quotaStreak >= 2 && tp.VkAuthMode != "account" {
							refreshCreds("TURN quota")
						}
						select {
						case <-time.After(quotaRetryDelay(quotaStreak)):
						case <-ctx.Done():
							return
						}
						continue
					} else if turnAllocAttrMissing {
						log.Printf("[ВОРКЕР #%d] [TURN] Allocate вернул неполный ответ, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN Allocate attribute-not-found")
						quotaStreak = 0
						continue
					} else if turnCredRefreshNeeded {
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN allocation error")
						quotaStreak = 0
						continue
					} else {
						quotaStreak = 0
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
				if !isTurnQuota {
					quotaStreak = 0
				}
				retryDelay := workerRetryDelay(attempt)
				if isTurnQuota {
					retryDelay = quotaRetryDelay(quotaStreak)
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
