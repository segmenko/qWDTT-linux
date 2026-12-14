//go:build linux

package connect

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/qwdtt/qwdtt/internal/config"
	corenet "github.com/qwdtt/qwdtt/internal/core/net"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// activeSocksFrontend is the currently running parent-side SOCKS5 frontend
// (socks mode only), used by the BL_RELOAD handler for hot updates.
var activeSocksFrontend atomic.Pointer[socksFrontend]

// socksFrontend is a parent-side SOCKS5 server in front of the goclient
// child's own SOCKS5 server. Bypass-matched destinations are dialed directly;
// everything else is forwarded (by FQDN) to the child, which resolves and
// dials inside the tunnel. The child (internal/goclient) is not modified.
// dnsServersForArg mirrors the preset mapping of
// internal/goclient's goDNSServersForArg (creds.go): custom: lists pass
// through, cloudflare/google select their servers, everything else
// (including empty, unknown and doh-* args) defaults to Yandex plain
// servers — the same set the raw-mode DNS handling uses. Kept in sync
// manually because the goclient helpers are unexported and that package
// must not be modified.
func dnsServersForArg(arg string) []string {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "custom:") {
		raw := strings.TrimPrefix(arg, "custom:")
		var out []string
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if ip := net.ParseIP(part); ip != nil {
				part = net.JoinHostPort(ip.String(), "53")
			} else if !strings.Contains(part, ":") {
				part += ":53"
			}
			out = append(out, part)
		}
		if len(out) > 0 {
			return out
		}
		return []string{"77.88.8.8:53", "77.88.8.1:53"}
	}
	switch strings.ToLower(arg) {
	case "cloudflare":
		return []string{"1.1.1.1:53", "1.0.0.1:53"}
	case "google":
		return []string{"8.8.8.8:53", "8.8.4.4:53"}
	default:
		return []string{"77.88.8.8:53", "77.88.8.1:53"}
	}
}

// defaultChildFQDNTimeout bounds a single child FQDN dial attempt. The
// child's netstack resolver walks the WG-config DNS servers sequentially
// (5s each, 2 rounds), so an unbounded attempt stalls every new hostname
// for ~30s when the tunnel server does not forward DNS to them; the
// selected-DNS fallback below then resolves locally and redials by IP.
const defaultChildFQDNTimeout = 3 * time.Second

type socksFrontend struct {
	router     *corenet.Router
	ln         net.Listener
	childDial  proxy.Dialer
	user       string
	pass       string
	dnsServers []string // fallback resolvers for child-DNS failures (selected -dns mode)

	// childDNSBroken is set once a child FQDN dial fails but the
	// selected-DNS fallback succeeds: tunnel DNS stays unusable for this
	// frontend's lifetime, so later names resolve via dnsServers first.
	childDNSBroken   atomic.Bool
	childFQDNTimeout time.Duration

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// freeLoopbackPort allocates a free TCP port on loopback (closed again before
// return; the child binds it afterwards).
func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func startSocksFrontend(bindAddr string, port int, user, pass, childAddr string, domains, ips []string, dnsServers []string) (*socksFrontend, error) {
	childDial, err := proxy.SOCKS5("tcp", childAddr, nil, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("child socks dialer: %w", err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("frontend listen %s:%d: %w", bindAddr, port, err)
	}
	f := &socksFrontend{
		router:           corenet.NewRouter(domains, ips),
		ln:               ln,
		childDial:        childDial,
		user:             user,
		pass:             pass,
		dnsServers:       dnsServers,
		childFQDNTimeout: defaultChildFQDNTimeout,
		conns:            make(map[net.Conn]struct{}),
	}
	go f.acceptLoop()
	return f, nil
}

func (f *socksFrontend) Router() *corenet.Router { return f.router }

func (f *socksFrontend) Stop() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	conns := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		conns = append(conns, c)
	}
	f.mu.Unlock()
	_ = f.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	f.wg.Wait()
}

func (f *socksFrontend) acceptLoop() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		f.conns[conn] = struct{}{}
		f.mu.Unlock()
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			defer func() {
				f.mu.Lock()
				delete(f.conns, conn)
				f.mu.Unlock()
			}()
			f.handle(conn)
		}()
	}
}

func (f *socksFrontend) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Greeting: VER NMETHODS METHODS...
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	if head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	wantAuth := f.user != "" || f.pass != ""
	method := byte(0x00)
	if wantAuth {
		method = 0x02
	}
	offered := false
	for _, m := range methods {
		if m == method {
			offered = true
			break
		}
	}
	if !offered {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, method}); err != nil {
		return
	}

	if method == 0x02 {
		if !f.authenticate(conn) {
			return
		}
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	var reqHead [4]byte
	if _, err := io.ReadFull(conn, reqHead[:]); err != nil {
		return
	}
	if reqHead[0] != 0x05 {
		return
	}
	cmd := reqHead[1]
	atyp := reqHead[3]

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
		writeSocksReply(conn, 0x08, nil)
		return
	}
	var portB [2]byte
	if _, err := io.ReadFull(conn, portB[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB[:])

	if cmd != 0x01 {
		writeSocksReply(conn, 0x07, nil)
		return
	}

	_ = conn.SetDeadline(time.Time{})
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	var target net.Conn
	var err error
	if up, _ := f.router.Resolve(host); up == "direct" {
		d := &net.Dialer{Timeout: 30 * time.Second}
		target, err = d.DialContext(context.Background(), "tcp", targetAddr)
	} else {
		target, err = f.dialTunnel(host, port, targetAddr)
	}
	if err != nil {
		log.Printf("[SOCKS-FRONTEND] connect to %s failed: %v", targetAddr, err)
		rep := byte(0x04)
		if strings.Contains(err.Error(), "refused") {
			rep = 0x05
		}
		writeSocksReply(conn, rep, nil)
		return
	}
	defer target.Close()

	writeSocksReply(conn, 0x00, target.LocalAddr())

	done := make(chan struct{}, 2)
	go func() { proxyCopy(target, conn); done <- struct{}{} }()
	go func() { proxyCopy(conn, target); done <- struct{}{} }()
	<-done
	_ = target.Close()
	_ = conn.Close()
	<-done
}

// dialTunnel connects via the child SOCKS. IP targets go straight through.
// FQDN targets first try the child itself (its in-tunnel resolver), bounded
// by childFQDNTimeout; on failure the name is resolved here via the
// selected-mode DNS servers and redialed by IP, which needs no child-side
// DNS. A successful fallback marks in-tunnel DNS broken for this frontend,
// so later names skip the (slow) child attempt entirely.
func (f *socksFrontend) dialTunnel(host string, port uint16, targetAddr string) (net.Conn, error) {
	if net.ParseIP(host) != nil {
		return f.dialViaChild(context.Background(), targetAddr)
	}
	if f.childDNSBroken.Load() {
		if target, err := f.dialViaSelectedDNS(host, port); err == nil {
			return target, nil
		}
		// Selected-DNS path failed: fall through to the child FQDN attempt.
	}
	timeout := f.childFQDNTimeout
	if timeout <= 0 {
		timeout = defaultChildFQDNTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	target, err := f.dialViaChild(ctx, targetAddr)
	cancel()
	if err == nil {
		f.childDNSBroken.Store(false)
		return target, nil
	}
	if fb, ferr := f.dialViaSelectedDNS(host, port); ferr == nil {
		f.childDNSBroken.Store(true)
		log.Printf("[SOCKS-FRONTEND] child DNS failed for %s (%v); using selected DNS", host, err)
		return fb, nil
	}
	return nil, err
}

func (f *socksFrontend) dialViaSelectedDNS(host string, port uint16) (net.Conn, error) {
	addr, err := f.resolveViaSelectedDNS(context.Background(), host, port)
	if err != nil {
		return nil, err
	}
	return f.dialViaChild(context.Background(), addr)
}

func (f *socksFrontend) dialViaChild(ctx context.Context, addr string) (net.Conn, error) {
	if cd, ok := f.childDial.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", addr)
	}
	return f.childDial.Dial("tcp", addr)
}

// resolveViaSelectedDNS queries the selected-mode DNS servers (dnsServers)
// for host's A record and returns a host:port target with the resolved IP.
func (f *socksFrontend) resolveViaSelectedDNS(ctx context.Context, host string, port uint16) (string, error) {
	if len(f.dnsServers) == 0 {
		return "", fmt.Errorf("no fallback DNS servers configured")
	}
	for _, server := range f.dnsServers {
		ip, err := queryDNSA(ctx, server, host)
		if err != nil {
			continue
		}
		addr := net.JoinHostPort(ip, strconv.Itoa(int(port)))
		log.Printf("[SOCKS-FRONTEND] child DNS fallback for %s via %s -> %s", host, server, addr)
		return addr, nil
	}
	return "", fmt.Errorf("fallback resolution failed for %s", host)
}

func queryDNSA(ctx context.Context, server, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		binary.BigEndian.PutUint16(idBytes[:], uint16(time.Now().UnixNano()))
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	query := buildFallbackDNSQuery(id, name)

	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return "", err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	resp := buf[:n]
	if len(resp) < 2 || binary.BigEndian.Uint16(resp[0:2]) != id {
		return "", fmt.Errorf("dns response id mismatch")
	}
	ips, _, ok := parseDNSAnswers(resp)
	if !ok || len(ips) == 0 {
		return "", fmt.Errorf("dns: no A/AAAA answer from %s", server)
	}
	// Prefer IPv4 (the child SOCKS dialer is IPv4-only).
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			return ip, nil
		}
	}
	return ips[0], nil
}

func buildFallbackDNSQuery(id uint16, name string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], 1) // A
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	return append(msg, tail[:]...)
}

func (f *socksFrontend) authenticate(conn net.Conn) bool {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return false
	}
	if head[0] != 0x01 {
		return false
	}
	uname := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, uname); err != nil {
		return false
	}
	var pl [1]byte
	if _, err := io.ReadFull(conn, pl[:]); err != nil {
		return false
	}
	passwd := make([]byte, int(pl[0]))
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return false
	}
	ok := string(uname) == f.user && string(passwd) == f.pass
	status := byte(0x00)
	if !ok {
		status = 0x01
	}
	_, _ = conn.Write([]byte{0x01, status})
	return ok
}

func writeSocksReply(conn net.Conn, rep byte, bindAddr net.Addr) {
	var ip net.IP
	var port uint16
	if ta, ok := bindAddr.(*net.TCPAddr); ok && ta != nil {
		ip = ta.IP
		port = uint16(ta.Port)
	}
	var atyp byte
	var addrBytes []byte
	if ip4 := ip.To4(); ip4 != nil {
		atyp = 0x01
		addrBytes = []byte(ip4)
	} else if ip != nil {
		atyp = 0x04
		addrBytes = []byte(ip.To16())
	} else {
		atyp = 0x01
		addrBytes = []byte{0, 0, 0, 0}
	}
	buf := make([]byte, 0, 6+len(addrBytes))
	buf = append(buf, 0x05, rep, 0x00, atyp)
	buf = append(buf, addrBytes...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	buf = append(buf, pb[:]...)
	_, _ = conn.Write(buf)
}

func proxyCopy(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if tc, ok := dst.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// handleBlReloadConnect is the BL_RELOAD handler registered on the captcha
// socket by the connect daemon.
func handleBlReloadConnect(newFile string) (string, error) {
	mode, _ := daemonMode.Load().(string)
	if mode == "" {
		mode = "tun"
	}
	blRaw, _ := daemonBlRaw.Load().(string)
	profile, _ := daemonProfileName.Load().(string)
	if profile == "autoswitch" {
		profile = config.GetAutoswitchCurrentProfile()
		if profile == "" {
			return "", fmt.Errorf("autoswitch is active, but no current profile is connected")
		}
	}

	if mode == "socks" {
		fe := activeSocksFrontend.Load()
		if fe == nil {
			return "", fmt.Errorf("no active SOCKS5 frontend for profile %q", profile)
		}
		domains := wireguard.SplitDomains(blRaw)
		if newFile != "" {
			fileDomains, err := wireguard.LoadBypassRoutesFile(newFile)
			if err != nil {
				return "", fmt.Errorf("bl-file: %w", err)
			}
			domains = append(domains, fileDomains...)
		}
		domains = wireguard.MergeBypassDomains(domains)
		ipv4s, ipv6s, _ := wireguard.ResolveDomainIPs(domains)
		ips := append(append([]string{}, ipv4s...), ipv6s...)
		fe.router.Update(domains, ips)

		var kernelRoutes []string
		if wireguard.IsKernelInterfaceActive() || wireguard.RawIfaceActive() {
			wireguard.ClearKernelBypassRoutes()
			gw4, gw6 := wireguard.DefaultGatewayRoutes()
			kernelRoutes = wireguard.AddKernelBypassRoutes(domains, gw4, gw6)
		}
		_ = config.WriteSplitCfg(profile, blRaw, newFile, domains, kernelRoutes)
		return fmt.Sprintf("socks: bypass list updated (%d domains)", len(domains)), nil
	}

	summary, err := wireguard.ReloadSplitRoutes(mode, blRaw, profile, newFile)
	if err != nil {
		return "", err
	}
	// Keep the DNS interceptor's suffix patterns in sync (or lazily start
	// it when this load introduces domain patterns).
	domains := wireguard.SplitDomains(blRaw)
	if newFile != "" {
		if fileDomains, ferr := wireguard.LoadBypassRoutesFile(newFile); ferr == nil {
			domains = append(domains, fileDomains...)
		}
	}
	maybeStartDNSInterceptor(domains, mode, blRaw, newFile, domains)
	return summary, nil
}
