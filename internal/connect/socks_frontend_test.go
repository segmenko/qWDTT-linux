//go:build linux

package connect

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	socks5srv "github.com/things-go/go-socks5"
	"golang.org/x/net/proxy"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startFakeChild starts a plain SOCKS5 server (standing in for the goclient
// child's internal SOCKS) that dials directly.
func startFakeChild(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := socks5srv.NewServer()
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func socksRoundTrip(t *testing.T, frontendAddr, target, payload string, auth *proxy.Auth) string {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", frontendAddr, auth, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", target)
	if err != nil {
		t.Fatalf("dial via frontend to %s: %v", target, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func TestSocksFrontendBypassAndTunnel(t *testing.T) {
	echoAddr := startEchoServer(t)
	childAddr, stopChild := startFakeChild(t)

	// "localhost" is NOT bypassed initially: goes through the fake child.
	fe, err := startSocksFrontend("127.0.0.1", 0, "", "", childAddr, nil, []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fe.Stop()
	feAddr := fe.ln.Addr().String()

	// Tunneled (via child) by FQDN.
	if got := socksRoundTrip(t, feAddr, "localhost:"+echoAddr[strings.LastIndex(echoAddr, ":")+1:], "hello-tun", nil); got != "hello-tun" {
		t.Fatalf("tunneled echo = %q", got)
	}

	// Direct by literal IP (in ip matchers).
	if got := socksRoundTrip(t, feAddr, echoAddr, "hello-direct", nil); got != "hello-direct" {
		t.Fatalf("direct echo = %q", got)
	}

	// Hot-update: bypass localhost, then the child can die and it still works.
	stopChild()
	fe.router.Update([]string{"localhost"}, nil)
	if got := socksRoundTrip(t, feAddr, "localhost:"+echoAddr[strings.LastIndex(echoAddr, ":")+1:], "hello-hot", nil); got != "hello-hot" {
		t.Fatalf("hot-updated echo = %q", got)
	}
}

func TestSocksFrontendStopClosesIdleConns(t *testing.T) {
	echoAddr := startEchoServer(t)
	childAddr, stopChild := startFakeChild(t)
	defer stopChild()

	fe, err := startSocksFrontend("127.0.0.1", 0, "", "", childAddr, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	feAddr := fe.ln.Addr().String()
	target := "localhost:" + echoAddr[strings.LastIndex(echoAddr, ":")+1:]

	d, err := proxy.SOCKS5("tcp", feAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan struct{})
	go func() {
		fe.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hung with idle proxied connection open")
	}
}

func TestSocksFrontendAuth(t *testing.T) {
	echoAddr := startEchoServer(t)
	childAddr, stopChild := startFakeChild(t)
	defer stopChild()

	fe, err := startSocksFrontend("127.0.0.1", 0, "user", "secret", childAddr, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fe.Stop()
	feAddr := fe.ln.Addr().String()
	target := "localhost:" + echoAddr[strings.LastIndex(echoAddr, ":")+1:]

	if got := socksRoundTrip(t, feAddr, target, "authed", &proxy.Auth{User: "user", Password: "secret"}); got != "authed" {
		t.Fatalf("authed echo = %q", got)
	}

	d, err := proxy.SOCKS5("tcp", feAddr, &proxy.Auth{User: "user", Password: "wrong"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", target)
	if err == nil {
		_ = conn.Close()
		t.Fatal("want auth failure with wrong password")
	}
}

func TestDNSServersForArg(t *testing.T) {
	cases := []struct {
		arg  string
		want []string
	}{
		{"yandex", []string{"77.88.8.8:53", "77.88.8.1:53"}},
		{"", []string{"77.88.8.8:53", "77.88.8.1:53"}},
		{"unknown", []string{"77.88.8.8:53", "77.88.8.1:53"}},
		{"doh-yandex", []string{"77.88.8.8:53", "77.88.8.1:53"}},
		{"cloudflare", []string{"1.1.1.1:53", "1.0.0.1:53"}},
		{"google", []string{"8.8.8.8:53", "8.8.4.4:53"}},
		{"custom:9.9.9.9", []string{"9.9.9.9:53"}},
		{"custom:9.9.9.9:5353,149.112.112.112", []string{"9.9.9.9:5353", "149.112.112.112:53"}},
		{"custom:", []string{"77.88.8.8:53", "77.88.8.1:53"}},
	}
	for _, tc := range cases {
		got := dnsServersForArg(tc.arg)
		if len(got) != len(tc.want) {
			t.Errorf("dnsServersForArg(%q) = %v, want %v", tc.arg, got, tc.want)
			continue
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("dnsServersForArg(%q) = %v, want %v", tc.arg, got, tc.want)
			}
		}
	}
}

// startRejectingChild is a minimal SOCKS5 server that refuses FQDN targets
// (REP=4, like a child whose internal DNS resolver fails) but dials IP
// targets directly (echo server).
func startRejectingChild(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleRejectingChildConn(conn)
		}
	}()
	return ln.Addr().String()
}

func handleRejectingChildConn(conn net.Conn) {
	defer conn.Close()
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	atyp := req[3]
	var host string
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	default:
		return
	}
	var portB [2]byte
	if _, err := io.ReadFull(conn, portB[:]); err != nil {
		return
	}
	port := int(portB[0])<<8 | int(portB[1])
	reply := func(code byte) {
		_, _ = conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
	if atyp == 0x03 {
		reply(0x04) // host unreachable: simulate broken child DNS
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, itoa(port)), 5*time.Second)
	if err != nil {
		reply(0x04)
		return
	}
	defer target.Close()
	reply(0x00)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, target); done <- struct{}{} }()
	<-done
}

// startFakeFallbackDNS answers every A query with 127.0.0.1.
func startFakeFallbackDNS(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			_, _ = conn.WriteTo(buildDNSResponse(query, "127.0.0.1", 300), src)
		}
	}()
	return conn.LocalAddr().String()
}

func TestSocksFrontendChildDNSFallback(t *testing.T) {
	echoAddr := startEchoServer(t)
	echoPort := echoAddr[strings.LastIndex(echoAddr, ":")+1:]
	childAddr := startRejectingChild(t)
	fakeDNS := startFakeFallbackDNS(t)

	// Patterns don't include example.com: must go via child (which rejects
	// FQDN), then frontend fallback resolves via the fake DNS server
	// (playing the role of the selected Yandex server) and redials by IP.
	fe, err := startSocksFrontend("127.0.0.1", 0, "", "", childAddr, []string{"vk.com"}, nil, []string{fakeDNS})
	if err != nil {
		t.Fatal(err)
	}
	defer fe.Stop()

	got := socksRoundTrip(t, fe.ln.Addr().String(), "example.com:"+echoPort, "fallback-ok", nil)
	if got != "fallback-ok" {
		t.Fatalf("fallback echo = %q", got)
	}

	// Second connection: child DNS is now marked broken, goes straight via
	// selected-DNS resolution + IP dial and still works.
	got = socksRoundTrip(t, fe.ln.Addr().String(), "example.com:"+echoPort, "fallback-again", nil)
	if got != "fallback-again" {
		t.Fatalf("sticky fallback echo = %q", got)
	}
}

// stubChildDialer stands in for the child SOCKS dialer: FQDN dials either
// succeed immediately or block until ctx is done (simulating the child's
// slow netstack resolver), IP dials always succeed. Returned conns are
// one end of a pipe (peer already closed; no I/O is done on them).
type stubChildDialer struct {
	fqdnCalls atomic.Int32
	ipCalls   atomic.Int32
	blockFQDN bool
}

func (d *stubChildDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		d.fqdnCalls.Add(1)
		if d.blockFQDN {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	} else {
		d.ipCalls.Add(1)
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func (d *stubChildDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func newStubFrontend(t *testing.T, stub *stubChildDialer, dnsServers []string) *socksFrontend {
	t.Helper()
	fe, err := startSocksFrontend("127.0.0.1", 0, "", "", "127.0.0.1:1", nil, nil, dnsServers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fe.Stop() })
	fe.childDial = stub
	fe.childFQDNTimeout = 100 * time.Millisecond
	return fe
}

func TestDialTunnelChildDNSBlockedThenSticky(t *testing.T) {
	fakeDNS := startFakeFallbackDNS(t)
	stub := &stubChildDialer{blockFQDN: true}
	fe := newStubFrontend(t, stub, []string{fakeDNS})

	start := time.Now()
	conn, err := fe.dialTunnel("example.com", 443, "example.com:443")
	if err != nil {
		t.Fatalf("first dialTunnel: %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("first dialTunnel took %v, want bounded by childFQDNTimeout", elapsed)
	}
	if stub.fqdnCalls.Load() != 1 || stub.ipCalls.Load() != 1 {
		t.Fatalf("calls fqdn=%d ip=%d, want 1/1", stub.fqdnCalls.Load(), stub.ipCalls.Load())
	}
	if !fe.childDNSBroken.Load() {
		t.Fatal("childDNSBroken not set after successful fallback")
	}

	// Sticky: no further FQDN attempts to the child.
	conn, err = fe.dialTunnel("example.com", 443, "example.com:443")
	if err != nil {
		t.Fatalf("second dialTunnel: %v", err)
	}
	_ = conn.Close()
	if stub.fqdnCalls.Load() != 1 || stub.ipCalls.Load() != 2 {
		t.Fatalf("calls fqdn=%d ip=%d, want 1/2 (sticky)", stub.fqdnCalls.Load(), stub.ipCalls.Load())
	}
}

func TestDialTunnelChildDNSWorksNoFallback(t *testing.T) {
	fakeDNS := startFakeFallbackDNS(t)
	stub := &stubChildDialer{}
	fe := newStubFrontend(t, stub, []string{fakeDNS})

	conn, err := fe.dialTunnel("example.com", 443, "example.com:443")
	if err != nil {
		t.Fatalf("dialTunnel: %v", err)
	}
	_ = conn.Close()
	if stub.fqdnCalls.Load() != 1 || stub.ipCalls.Load() != 0 {
		t.Fatalf("calls fqdn=%d ip=%d, want 1/0", stub.fqdnCalls.Load(), stub.ipCalls.Load())
	}
	if fe.childDNSBroken.Load() {
		t.Fatal("childDNSBroken set despite child FQDN success")
	}
}
