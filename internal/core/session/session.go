package session

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	pionturn "github.com/pion/turn/v5"

	"github.com/qwdtt/qwdtt/internal/core/buf"
	credsPkg "github.com/qwdtt/qwdtt/internal/core/creds"
	"github.com/qwdtt/qwdtt/internal/core/dispatcher"
	"github.com/qwdtt/qwdtt/internal/core/obfs"
	"github.com/qwdtt/qwdtt/internal/core/protocol"
	"github.com/qwdtt/qwdtt/internal/core/stats"
	"github.com/qwdtt/qwdtt/internal/core/turn"
	"github.com/qwdtt/qwdtt/internal/core/wrap"
)

const (
	workerSendBuf      = 128
	sessionReadTimeout = 30 * time.Minute
	keepaliveByte      = 0xFF
	keepaliveInterval  = 10 * time.Second
	keepaliveMinSize   = 25
	keepaliveMaxSize   = 20
	dtlsHandshakeTimeout = 20 * time.Second
	dtlsFlightInterval   = 500 * time.Millisecond
)

// HandshakeSem limits concurrent DTLS handshakes.
var HandshakeSem = make(chan struct{}, 16)

// NullLoggerFactory suppresses pion logs.
type NullLoggerFactory struct{}

func (n *NullLoggerFactory) NewLogger(_ string) logging.LeveledLogger { return &NullLogger{} }

type NullLogger struct{}

func (n *NullLogger) Trace(_ string)                    {}
func (n *NullLogger) Tracef(_ string, _ ...interface{}) {}
func (n *NullLogger) Debug(_ string)                    {}
func (n *NullLogger) Debugf(_ string, _ ...interface{}) {}
func (n *NullLogger) Info(_ string)                     {}
func (n *NullLogger) Infof(_ string, _ ...interface{})  {}
func (n *NullLogger) Warn(_ string)                     {}
func (n *NullLogger) Warnf(_ string, _ ...interface{})  {}
func (n *NullLogger) Error(_ string)                    {}
func (n *NullLogger) Errorf(_ string, _ ...interface{}) {}

// obfsDirectConn is net.Conn over TURN relay without DTLS.
type obfsDirectConn struct {
	relay      net.PacketConn
	peer       net.Addr
	wrapKey    []byte
	cfg        *obfs.ObfsConfig
	writeState *obfs.ObfsState
	replay     *obfs.ReplayWindow
}

func (c *obfsDirectConn) Read(b []byte) (int, error) {
	wire := make([]byte, len(b)+80)
	for {
		n, _, err := c.relay.ReadFrom(wire)
		if err != nil {
			return 0, err
		}
		if !obfs.IsRTPPacket(wire[:n]) {
			continue
		}
		m, unwrapErr := obfs.UnwrapPacket(c.wrapKey, wire[:n], b)
		if unwrapErr != nil {
			continue
		}
		if !c.replay.Accept(wire[:n]) {
			continue
		}
		return m, nil
	}
}

func (c *obfsDirectConn) Write(b []byte) (int, error) {
	wrapped, err := obfs.WrapPacket(c.wrapKey, b, c.cfg, c.writeState)
	if err != nil {
		return 0, err
	}
	if _, err := c.relay.WriteTo(wrapped, c.peer); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *obfsDirectConn) Close() error                       { return nil }
func (c *obfsDirectConn) LocalAddr() net.Addr                { return c.relay.LocalAddr() }
func (c *obfsDirectConn) RemoteAddr() net.Addr               { return c.peer }
func (c *obfsDirectConn) SetDeadline(t time.Time) error      { return c.relay.SetDeadline(t) }
func (c *obfsDirectConn) SetReadDeadline(t time.Time) error  { return c.relay.SetReadDeadline(t) }
func (c *obfsDirectConn) SetWriteDeadline(t time.Time) error { return c.relay.SetWriteDeadline(t) }

// RunSession establishes a DTLS/TURN session and proxies packets between the
// dispatcher and the TURN relay.
func RunSession(
	ctx context.Context,
	tp *credsPkg.TurnParams,
	peer *net.UDPAddr,
	d *dispatcher.Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	sessionID int,
	creds *credsPkg.Credentials,
	deviceID, password string,
	stats *stats.Stats,
	allocateGate <-chan time.Time,
) (bool, error) {
	configDelivered := false
	var firstWrapUp uint32
	var firstWrapDown uint32
	var firstWireWrite uint32
	var firstWireRead uint32

	target, err := turn.SelectTurnTarget(tp, creds.TurnURLs, sessionID)
	if err != nil {
		return false, err
	}
	turnAddr := target.Addr

	turnConn, turnConnCloser, err := turn.DialTURNConn(ctx, target)
	if err != nil {
		return false, err
	}
	defer turnConnCloser.Close()

	log.Printf("[СЕССИЯ #%d] TURN %s (%s)", sessionID, strings.ToUpper(target.Transport), turnAddr)

	var addrFamily pionturn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = pionturn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = pionturn.RequestedAddressFamilyIPv6
	}

	tc, err := pionturn.NewClient(&pionturn.ClientConfig{
		STUNServerAddr:         turnAddr,
		TURNServerAddr:         turnAddr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return false, fmt.Errorf("TURN клиент: %w", err)
	}
	defer tc.Close()

	if err = tc.Listen(); err != nil {
		return false, fmt.Errorf("TURN Listen: %w", err)
	}

	if allocateGate != nil {
		select {
		case <-allocateGate:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}

	relay, err := tc.Allocate()
	if err != nil {
		if isAuthError(err) {
			log.Printf("[СЕССИЯ #%d] Auth error on Allocate: %v", sessionID, err)
			credsPkg.GetStreamCache(creds.CacheStreamID).RecordAuthError(time.Now().Unix())
		}
		errStr := err.Error()
		if strings.Contains(errStr, "Quota") || strings.Contains(errStr, "486") {
			return false, fmt.Errorf("TURN квота: %w", err)
		}
		return false, fmt.Errorf("TURN Allocate: %w", err)
	}

	// Сбрасываем счетчик ошибок кредов при успешном выделении релея
	credsPkg.GetStreamCache(creds.CacheStreamID).ResetAuthError()

	log.Printf("[СЕССИЯ #%d] Relay: %s", sessionID, relay.LocalAddr())

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	var sessionWg sync.WaitGroup
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				tc.SendBindingRequest()
			}
		}
	}()

	useWrap := len(tp.WrapKey) == wrap.WrapKeyLen

	var activeConn net.Conn
	var relayWg sync.WaitGroup

	if useWrap && (tp.NoDTLS || tp.RawMode) {
		obfsCfg, obfsErr := obfs.NewObfsConfig(tp.ObfsMode)
		if obfsErr != nil {
			return false, fmt.Errorf("RTP-obfs config: %w", obfsErr)
		}
		obfsWriteState, obfsErr := obfs.NewObfsState()
		if obfsErr != nil {
			return false, fmt.Errorf("RTP-obfs state: %w", obfsErr)
		}
		activeConn = &obfsDirectConn{
			relay:      relay,
			peer:       peer,
			wrapKey:    tp.WrapKey,
			cfg:        obfsCfg,
			writeState: obfsWriteState,
			replay:     &obfs.ReplayWindow{},
		}
		log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ] Без DTLS, только RTP-obfs AEAD ✓", sessionID)
	} else {
		pipeA, pipeB := connutil.AsyncPacketPipe()
		defer pipeA.Close()
		defer pipeB.Close()

		relayWg.Add(2)
		stopRelay := context.AfterFunc(sessCtx, func() {
			_ = relay.SetDeadline(time.Now())
			_ = pipeA.SetDeadline(time.Now())
		})
		defer stopRelay()

		var dtlsObfsCfg *obfs.ObfsConfig
		var obfsWriteState *obfs.ObfsState
		if useWrap {
			var obfsErr error
			dtlsObfsCfg, obfsErr = obfs.NewObfsConfig(tp.ObfsMode)
			if obfsErr != nil {
				return false, fmt.Errorf("RTP-obfs config: %w", obfsErr)
			}
			obfsWriteState, obfsErr = obfs.NewObfsState()
			if obfsErr != nil {
				return false, fmt.Errorf("RTP-obfs state: %w", obfsErr)
			}
		}

		go func() {
			defer relayWg.Done()
			defer sessCancel()
			readBufLen := buf.ReadBufSize + 80
			bufArr := make([]byte, readBufLen)
			plain := make([]byte, buf.ReadBufSize)
			var replay obfs.ReplayWindow
			for {
				n, _, readErr := relay.ReadFrom(bufArr)
				if readErr != nil {
					return
				}
				payload := bufArr[:n]
				if useWrap {
					if !obfs.IsRTPPacket(payload) {
						log.Printf("[СЕССИЯ #%d] OBFS unwrap: unexpected packet (n=%d)", sessionID, n)
						continue
					}
					m, wrapErr := obfs.UnwrapPacket(tp.WrapKey, payload, plain)
					if wrapErr != nil {
						log.Printf("[СЕССИЯ #%d] OBFS unwrap: %v (n=%d)", sessionID, wrapErr, n)
						continue
					}
					if !replay.Accept(payload) {
						continue
					}
					payload = plain[:m]
				}
				if atomic.CompareAndSwapUint32(&firstWrapUp, 0, 1) {
					log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно расшифрован/получен ПЕРВЫЙ пакет от TURN Relay (%d байт)", sessionID, len(payload))
				}
				if _, writeErr := pipeA.WriteTo(payload, peer); writeErr != nil {
					return
				}
			}
		}()

		go func() {
			defer relayWg.Done()
			defer sessCancel()
			b := make([]byte, buf.ReadBufSize)
			for {
				n, _, readErr := pipeA.ReadFrom(b)
				if readErr != nil {
					return
				}
				out := b[:n]
				if useWrap {
					if dtlsObfsCfg != nil && obfsWriteState != nil {
						wrapped, wrapErr := obfs.WrapPacket(tp.WrapKey, out, dtlsObfsCfg, obfsWriteState)
						if wrapErr != nil {
							log.Printf("[СЕССИЯ #%d] OBFS wrap: %v", sessionID, wrapErr)
							return
						}
						out = wrapped
					}
				}
				if atomic.CompareAndSwapUint32(&firstWrapDown, 0, 1) {
					log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно зашифрован/отправлен ПЕРВЫЙ пакет на TURN Relay (%d байт)", sessionID, len(out))
				}
				if _, writeErr := relay.WriteTo(out, peer); writeErr != nil {
					return
				}
			}
		}()

		cert, err := selfsign.GenerateSelfSigned()
		if err != nil {
			return false, fmt.Errorf("генерация сертификата: %w", err)
		}

		select {
		case HandshakeSem <- struct{}{}:
		case <-sessCtx.Done():
			return false, sessCtx.Err()
		}

		dtlsCfg := &dtls.Config{
			Certificates:          []tls.Certificate{cert},
			InsecureSkipVerify:    true,
			ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
			CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
			MTU:                   1100,
			FlightInterval:        dtlsFlightInterval,
		}

		dtlsConn, err := dtls.Client(pipeB, peer, dtlsCfg)
		if err != nil {
			<-HandshakeSem
			return false, fmt.Errorf("DTLS клиент: %w", err)
		}

		hctx, hcancel := context.WithTimeout(sessCtx, dtlsHandshakeTimeout)
		log.Printf("[ВОРКЕР #%d] [DTLS] Рукопожатие (Handshake)...", sessionID)
		err = dtlsConn.HandshakeContext(hctx)
		hcancel()
		<-HandshakeSem

		if err != nil {
			if useWrap {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "deadline") || strings.Contains(errStr, "timeout") {
					dtlsConn.Close()
					return false, fmt.Errorf("WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён")
				}
			}
			dtlsConn.Close()
			return false, fmt.Errorf("DTLS хендшейк: %w", err)
		}
		defer dtlsConn.Close()
		log.Printf("[ВОРКЕР #%d] [DTLS] Соединение установлено ✓", sessionID)
		activeConn = dtlsConn
	}
	defer activeConn.Close()

	stats.ActiveConnections.Add(1)
	defer stats.ActiveConnections.Add(-1)

	if getConfig && configCh != nil && tp.RawMode {
		for {
			ip, dnsCSV, mtu, confErr := protocol.RequestRawConfig(activeConn, deviceID, password)
			if confErr != nil {
				errStr := confErr.Error()
				if strings.Contains(errStr, "FATAL_AUTH") {
					return false, confErr
				}
				log.Printf("[ВОРКЕР #%d] Ошибка RAW-конфига: %v", sessionID, confErr)
				return false, fmt.Errorf("raw config request failed: %w", confErr)
			}
			if ip != "" {
				conf := fmt.Sprintf("RAWCONF:%s|%s|%d", ip, dnsCSV, mtu)
				select {
				case configCh <- conf:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] RAW-конфиг получен (ip=%s)", sessionID, ip)
				default:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] RAW-конфиг уже был доставлен другим воркером", sessionID)
				}
				break
			}
			log.Printf("[ВОРКЕР #%d] Сервер ещё не назначил raw IP, ждём...", sessionID)
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	} else if getConfig && configCh != nil {
		for {
			conf, confErr := protocol.RequestConfig(activeConn, localPort, deviceID, password)
			if confErr != nil {
				errStr := confErr.Error()
				if strings.Contains(errStr, "FATAL_AUTH") {
					return false, confErr
				}
				log.Printf("[ВОРКЕР #%d] Ошибка конфига: %v", sessionID, confErr)
				return false, fmt.Errorf("config request failed: %w", confErr)
			}
			if conf != "" {
				select {
				case configCh <- conf:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] Конфиг получен", sessionID)
				default:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] Конфиг уже был доставлен другим воркером", sessionID)
				}
				break
			}
			log.Printf("[ВОРКЕР #%d] Сервер ещё не выдал конфиг, ждём...", sessionID)
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	} else {
		if authErr := protocol.SendAuth(activeConn, deviceID, password); authErr != nil {
			log.Printf("[ВОРКЕР #%d] Ошибка авторизации: %v", sessionID, authErr)
		}
	}

	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	slot := &dispatcher.WorkerSlot{
		ID:     sessionID,
		SendCh: make(chan []byte, workerSendBuf),
	}
	d.Register(slot)
	defer d.Unregister(slot)

	var proxyWg sync.WaitGroup
	proxyWg.Add(3)
	sessionErrCh := make(chan error, 1)

	stopConn := context.AfterFunc(sessCtx, func() {
		_ = activeConn.SetDeadline(time.Now())
	})
	defer stopConn()

	if tp.RawMode {
		go func() {
			select {
			case <-ctx.Done():
				_ = activeConn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = activeConn.Write([]byte("DISCONNECT_RAW:" + deviceID))
			case <-sessCtx.Done():
			}
		}()
	}

	go func() {
		defer proxyWg.Done()
		t := time.NewTicker(keepaliveInterval)
		defer t.Stop()

		didBytes := make([]byte, 16)
		copy(didBytes, deviceID)

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				size := keepaliveMinSize + rand.Intn(keepaliveMaxSize)
				pkt := buf.GetPktBuf(size)
				pkt[0] = keepaliveByte
				copy(pkt[1:17], didBytes)
				for i := 17; i < size; i++ {
					pkt[i] = keepaliveByte
				}
				select {
				case slot.SendCh <- pkt:
				default:
					buf.PutPktBuf(pkt)
				}
			}
		}
	}()

	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		defer func() {
			for {
				select {
				case p := <-slot.SendCh:
					buf.PutPktBuf(p)
				default:
					return
				}
			}
		}()
		for {
			var pkt []byte
			var ok bool
			select {
			case pkt, ok = <-slot.SendCh:
			case <-sessCtx.Done():
				return
			}
			if !ok {
				return
			}
			_ = activeConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if atomic.CompareAndSwapUint32(&firstWireWrite, 0, 1) {
				log.Printf("[ВОРКЕР #%d] [ДЕБАГ] Отправлен ПЕРВЫЙ пакет в соединение (%d байт)", sessionID, len(pkt))
			}
			_, writeErr := activeConn.Write(pkt)
			buf.PutPktBuf(pkt)
			if writeErr != nil {
				log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport writer: %w", writeErr):
				default:
				}
				return
			}
		}
	}()

	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		b := make([]byte, 2000)
		for {
			_ = activeConn.SetReadDeadline(time.Now().Add(sessionReadTimeout))
			n, readErr := activeConn.Read(b)
			if readErr != nil {
				if sessCtx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				log.Printf("[ВОРКЕР #%d] Ошибка Reader: %v", sessionID, readErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport reader: %w", readErr):
				default:
				}
				return
			}

			if n > 0 && b[0] == keepaliveByte {
				continue
			}

			if atomic.CompareAndSwapUint32(&firstWireRead, 0, 1) {
				log.Printf("[ВОРКЕР #%d] [ДЕБАГ] Получен ПЕРВЫЙ пакет из соединения (%d байт)", sessionID, n)
			}

			pkt := buf.GetPktBuf(n)
			copy(pkt, b[:n])
			select {
			case d.ReturnCh <- pkt:
			case <-sessCtx.Done():
				buf.PutPktBuf(pkt)
				return
			default:
				buf.PutPktBuf(pkt)
			}
		}
	}()

	proxyWg.Wait()
	sessCancel()
	relayWg.Wait()
	sessionWg.Wait()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)
	select {
	case sessionErr := <-sessionErrCh:
		return configDelivered, sessionErr
	default:
	}
	return configDelivered, nil
}

// RunPing measures RTT to a TURN relay.
func RunPing(
	ctx context.Context,
	tp *credsPkg.TurnParams,
	peer *net.UDPAddr,
	creds *credsPkg.Credentials,
	allocateGate <-chan time.Time,
) (int64, error) {
	startPing := time.Now()

	target, err := turn.SelectTurnTarget(tp, creds.TurnURLs, 0)
	if err != nil {
		return 0, err
	}
	turnAddr := target.Addr

	turnConn, turnConnCloser, err := turn.DialTURNConn(ctx, target)
	if err != nil {
		return 0, err
	}
	defer turnConnCloser.Close()

	var addrFamily pionturn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = pionturn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = pionturn.RequestedAddressFamilyIPv6
	}

	tc, err := pionturn.NewClient(&pionturn.ClientConfig{
		STUNServerAddr:         turnAddr,
		TURNServerAddr:         turnAddr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return 0, err
	}
	defer tc.Close()

	if err = tc.Listen(); err != nil {
		return 0, err
	}

	if allocateGate != nil {
		select {
		case <-allocateGate:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}

	relay, err := tc.Allocate()
	if err != nil {
		return 0, err
	}
	defer relay.Close()

	pipeA, pipeB := connutil.AsyncPacketPipe()
	defer pipeA.Close()
	defer pipeB.Close()

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	var relayWg sync.WaitGroup
	relayWg.Add(2)

	useWrap := len(tp.WrapKey) == wrap.WrapKeyLen
	var obfsCfg *obfs.ObfsConfig
	var obfsWriteState *obfs.ObfsState
	if useWrap {
		var err error
		obfsCfg, err = obfs.NewObfsConfig(tp.ObfsMode)
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs config: %w", err)
		}
		obfsWriteState, err = obfs.NewObfsState()
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs state: %w", err)
		}
	}

	go func() {
		defer relayWg.Done()
		defer sessCancel()
		bufArr := make([]byte, buf.ReadBufSize+80)
		plain := make([]byte, buf.ReadBufSize)
		var replay obfs.ReplayWindow
		for {
			n, _, err := relay.ReadFrom(bufArr)
			if err != nil {
				return
			}
			payload := bufArr[:n]
			if useWrap {
				if !obfs.IsRTPPacket(payload) {
					continue
				}
				m, err := obfs.UnwrapPacket(tp.WrapKey, payload, plain)
				if err != nil {
					continue
				}
				if !replay.Accept(payload) {
					continue
				}
				payload = plain[:m]
			}
			_, _ = pipeA.WriteTo(payload, peer)
		}
	}()

	go func() {
		defer relayWg.Done()
		defer sessCancel()
		b := make([]byte, buf.ReadBufSize)
		for {
			n, _, err := pipeA.ReadFrom(b)
			if err != nil {
				return
			}
			out := b[:n]
			if useWrap {
				wrapped, err := obfs.WrapPacket(tp.WrapKey, out, obfsCfg, obfsWriteState)
				if err != nil {
					return
				}
				out = wrapped
			}
			_, _ = relay.WriteTo(out, peer)
		}
	}()

	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return 0, err
	}

	dtlsCfg := &dtls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true,
		ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
		CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		MTU:                   1100,
	}

	dtlsConn, err := dtls.Client(pipeB, peer, dtlsCfg)
	if err != nil {
		return 0, err
	}
	defer dtlsConn.Close()

	hctx, hcancel := context.WithTimeout(sessCtx, 15*time.Second)
	defer hcancel()

	err = dtlsConn.HandshakeContext(hctx)
	if err != nil {
		return 0, err
	}

	rtt := time.Since(startPing).Milliseconds()
	return rtt, nil
}

func isAuthError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return strings.Contains(errStr, "401") ||
		strings.Contains(errStr, "Unauthorized") ||
		strings.Contains(errStr, "authentication") ||
		strings.Contains(errStr, "invalid credential") ||
		strings.Contains(errStr, "stale nonce")
}

var _ = protocol.RequestConfig
var _ = protocol.SendAuth
var _ = protocol.RequestRawConfig
var _ = turn.SelectTurnTarget
var _ = wrap.DeriveWrapKey
var _ = pionturn.NewClient
