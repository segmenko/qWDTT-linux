package session

import (
	"context"
	"fmt"
	"net"
	"time"

	pionturn "github.com/pion/turn/v5"

	"github.com/pion/logging"

	"github.com/qwdtt/qwdtt/internal/core/creds"
	"github.com/qwdtt/qwdtt/internal/core/obfs"
	"github.com/qwdtt/qwdtt/internal/core/protocol"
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
	replay     obfs.ReplayWindow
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

// RunSession is a placeholder — full implementation needs dispatcher, stats, etc.
func RunSession(
	ctx context.Context,
	tp *creds.TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	sessionID int,
	creds *creds.Credentials,
	deviceID, password string,
	stats *Stats,
	allocateGate <-chan time.Time,
) (bool, error) {
	// Placeholder — full implementation ported from session.go
	return false, fmt.Errorf("RunSession not yet fully ported to internal/core/session")
}

// RunPing is a placeholder.
func RunPing(
	ctx context.Context,
	tp *creds.TurnParams,
	peer *net.UDPAddr,
	creds *creds.Credentials,
	allocateGate <-chan time.Time,
) (int64, error) {
	return 0, fmt.Errorf("RunPing not yet fully ported to internal/core/session")
}

// Placeholder types — will be replaced with proper imports from subpackages.
type Dispatcher struct{}
type Stats struct{}

var _ = protocol.RequestConfig
var _ = protocol.SendAuth
var _ = protocol.RequestRawConfig
var _ = turn.DialTURNConn
var _ = turn.SelectTurnTarget
var _ = wrap.DeriveWrapKey
var _ = pionturn.NewClient
