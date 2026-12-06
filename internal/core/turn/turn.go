package turn

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/pion/turn/v5"

	"github.com/qwdtt/qwdtt/internal/core/buf"
	"github.com/qwdtt/qwdtt/internal/core/creds"
)

const (
	turnTransportUDP = "udp"
	turnTransportTCP = "tcp"

	defaultTURNPort = "3478"
	turnDialTimeout = 10 * time.Second
)

// normalizeTurnTransport returns "tcp" if s is "tcp", otherwise "udp".
func normalizeTurnTransport(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), turnTransportTCP) {
		return turnTransportTCP
	}
	return turnTransportUDP
}

// splitHostPortDefault splits host:port, defaulting to defPort if no port given.
func splitHostPortDefault(s, defPort string) (string, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", fmt.Errorf("пустой адрес")
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return "", "", fmt.Errorf("пустой хост в %q", s)
		}
		return host, port, nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if strings.ContainsAny(host, "[]") {
		return "", "", fmt.Errorf("некорректный адрес %q", s)
	}
	return host, defPort, nil
}

// parseTurnHosts parses comma/semicolon/space-separated TURN addresses.
func parseTurnHosts(s string) []string {
	var hosts []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	}) {
		if part = strings.TrimSpace(part); part != "" {
			hosts = append(hosts, part)
		}
	}
	return hosts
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

// turnTarget is where and how to connect to a TURN relay for one session.
type turnTarget struct {
	Addr      string // host:port for dial and for turn.ClientConfig
	Transport string
}

// selectTurnTarget selects a TURN address for session idx. VK addresses are
// round-robined by idx. Own addresses (tp.Hosts) replace VK host, also round-robined.
// Port from own address takes priority over -port, which takes priority over VK port.
func SelectTurnTarget(tp *creds.TurnParams, entries []string, idx int) (turnTarget, error) {
	if len(entries) == 0 {
		return turnTarget{}, fmt.Errorf("нет TURN URL в учетных данных")
	}
	if idx < 0 {
		idx = -idx
	}
	entry := entries[idx%len(entries)]
	host, port, err := splitHostPortDefault(entry, defaultTURNPort)
	if err != nil {
		return turnTarget{}, fmt.Errorf("разбор TURN URL %q: %w", entry, err)
	}
	if tp.Port != "" {
		port = tp.Port
	}
	if len(tp.Hosts) > 0 {
		h, p, err := splitHostPortDefault(tp.Hosts[idx%len(tp.Hosts)], "")
		if err != nil {
			return turnTarget{}, fmt.Errorf("свой TURN-адрес: %w", err)
		}
		host = h
		if p != "" {
			port = p
		}
	}
	return turnTarget{
		Addr:      net.JoinHostPort(host, port),
		Transport: normalizeTurnTransport(tp.Transport),
	}, nil
}

// DialTURNConn opens a socket to the TURN server and wraps it as a
// net.PacketConn expected by turn.ClientConfig.Conn.
//
// TCP uses pion/turn's turn.NewSTUNConn which handles STUN/ChannelData framing.
// UDP uses a connected UDP socket.
func DialTURNConn(ctx context.Context, t turnTarget) (net.PacketConn, io.Closer, error) {
	if t.Transport == turnTransportTCP {
		d := net.Dialer{Timeout: turnDialTimeout}
		c, err := d.DialContext(ctx, "tcp", t.Addr)
		if err != nil {
			return nil, nil, fmt.Errorf("подключение TURN TCP: %w", err)
		}
		return turn.NewSTUNConn(c), c, nil
	}
	resolved, err := net.ResolveUDPAddr("udp", t.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("резолв TURN: %w", err)
	}
	c, err := net.DialUDP("udp", nil, resolved)
	if err != nil {
		return nil, nil, fmt.Errorf("подключение TURN UDP: %w", err)
	}
	_ = c.SetReadBuffer(buf.SocketBufSize)
	_ = c.SetWriteBuffer(buf.SocketBufSize)
	return &buf.ConnectedUDPConn{UDPConn: c}, c, nil
}
