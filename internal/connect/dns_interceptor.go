//go:build linux

package connect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/qwdtt/qwdtt/internal/config"
	corenet "github.com/qwdtt/qwdtt/internal/core/net"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

// activeDNSInterceptor is the currently running DNS interceptor (tun/raw
// modes only), used by the BL_RELOAD handler for pattern updates.
var activeDNSInterceptor atomic.Pointer[dnsInterceptor]

// dnsInterceptor is a local DNS interceptor for kernel (tun/raw) modes. DNS
// queries are redirected to it via nftables (port 53); for names matching the
// bypass suffix patterns it installs dynamic kernel host-routes from the
// upstream answers (synchronously, before replying to the client), so
// subdomains of bypass domains are routed direct like the parent domain.
// Non-matching queries are forwarded transparently. The goclient child is
// not involved. DNS-over-HTTPS (port 443) bypasses interception entirely.
type dnsInterceptor struct {
	mgr        *wireguard.DynamicRoutes
	port       uint16
	udp4       *ipv4.PacketConn
	udp6       *ipv6.PacketConn
	tcp4       net.Listener
	tcp6       net.Listener
	patterns   atomic.Value // []string (normalized)
	defaultUps []string

	// Test seams (atomic to allow setting after start).
	upstreamsOverride atomic.Value // []string
	origDstOverride   atomic.Value // func() net.IP
	useMark           atomic.Bool  // SO_MARK on upstream sockets (disabled in tests without CAP_NET_ADMIN)
	debug             atomic.Bool  // per-query logging (QWDTT_DNS_DEBUG)

	stopOnce sync.Once
	closed   atomic.Bool
	wg       sync.WaitGroup

	mu            sync.Mutex
	inflightPorts map[uint16]struct{} // our upstream UDP source ports (loop guard)
	tcpConns      map[net.Conn]struct{}
	failUntil     map[string]time.Time // upstream -> blacklist expiry (health)
	lastGood      string               // last successful upstream (preferred)
}

func domainPatternsFromDomains(domains []string) []string {
	var out []string
	for _, d := range domains {
		np := corenet.NormalizeDomainPattern(d)
		if np == "" {
			continue
		}
		if net.ParseIP(np) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(np); err == nil {
			continue
		}
		out = append(out, np)
	}
	return out
}

func (d *dnsInterceptor) SetPatterns(domains []string) {
	d.patterns.Store(domainPatternsFromDomains(domains))
}

func (d *dnsInterceptor) Patterns() []string {
	if v := d.patterns.Load(); v != nil {
		return v.([]string)
	}
	return nil
}

// startDNSInterceptor binds the interceptor listeners and (unless
// disabledRedirect) installs the nftables DNS redirect. Patterns are taken
// from domains (IP/CIDR entries are ignored for suffix matching).
func startDNSInterceptor(domains []string, disableRedirect bool, mgr *wireguard.DynamicRoutes) (*dnsInterceptor, error) {
	d := &dnsInterceptor{
		mgr:           mgr,
		defaultUps:    defaultUpstreams(),
		inflightPorts: make(map[uint16]struct{}),
		tcpConns:      make(map[net.Conn]struct{}),
		failUntil:     make(map[string]time.Time),
	}
	d.SetPatterns(domains)
	d.useMark.Store(true)
	if os.Getenv("QWDTT_DNS_DEBUG") != "" {
		d.debug.Store(true)
	}

	var err error
	d.udp4, d.udp6, d.tcp4, d.tcp6, d.port, err = bindDNSListeners()
	if err != nil {
		return nil, err
	}

	if !disableRedirect {
		if err := wireguard.InstallDNSRedirect(d.port); err != nil {
			d.closeListeners()
			return nil, fmt.Errorf("install dns redirect: %w", err)
		}
	}

	d.wg.Add(3)
	go d.serveUDP4()
	go d.serveUDP6()
	go d.serveTCP(d.tcp4)
	// serveTCP on tcp6 shares the loop below via a second goroutine; counted
	// separately to keep wg accounting simple.
	d.wg.Add(1)
	go d.serveTCP(d.tcp6)
	return d, nil
}

func bindDNSListeners() (udp4 *ipv4.PacketConn, udp6 *ipv6.PacketConn, tcp4, tcp6 net.Listener, port uint16, err error) {
	cleanup := func() {
		if udp4 != nil {
			_ = udp4.Close()
		}
		if udp6 != nil {
			_ = udp6.Close()
		}
		if tcp4 != nil {
			_ = tcp4.Close()
		}
		if tcp6 != nil {
			_ = tcp6.Close()
		}
	}
	for attempt := 0; attempt < 5; attempt++ {
		// Allocate a free port on IPv4 loopback, release, bind all four.
		tmp, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, nil, nil, nil, 0, lerr
		}
		p := uint16(tmp.LocalAddr().(*net.UDPAddr).Port)
		_ = tmp.Close()

		pc4, lerr := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p))))
		if lerr != nil {
			continue
		}
		pc6, lerr := net.ListenPacket("udp6", net.JoinHostPort("::1", strconv.Itoa(int(p))))
		if lerr != nil {
			_ = pc4.Close()
			continue
		}
		l4, lerr := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p))))
		if lerr != nil {
			_ = pc4.Close()
			_ = pc6.Close()
			continue
		}
		l6, lerr := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(p))))
		if lerr != nil {
			_ = pc4.Close()
			_ = pc6.Close()
			_ = l4.Close()
			continue
		}
		udp4 = ipv4.NewPacketConn(pc4)
		_ = udp4.SetControlMessage(ipv4.FlagDst, true)
		udp6 = ipv6.NewPacketConn(pc6)
		_ = udp6.SetControlMessage(ipv6.FlagDst, true)
		return udp4, udp6, l4, l6, p, nil
	}
	cleanup()
	return nil, nil, nil, nil, 0, errors.New("dns interceptor: could not bind listeners")
}

func (d *dnsInterceptor) closeListeners() {
	if d.udp4 != nil {
		_ = d.udp4.Close()
	}
	if d.udp6 != nil {
		_ = d.udp6.Close()
	}
	if d.tcp4 != nil {
		_ = d.tcp4.Close()
	}
	if d.tcp6 != nil {
		_ = d.tcp6.Close()
	}
}

// Stop removes the nftables redirect first (so no queries are sent to a dying
// listener), then closes listeners and clears dynamic routes. Idempotent.
func (d *dnsInterceptor) Stop() {
	d.stopOnce.Do(func() {
		d.closed.Store(true)
		if err := wireguard.RemoveDNSRedirect(); err != nil {
			log.Printf("[DNS] remove redirect: %v", err)
		}
		d.closeListeners()
		d.mu.Lock()
		conns := make([]net.Conn, 0, len(d.tcpConns))
		for c := range d.tcpConns {
			conns = append(conns, c)
		}
		d.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		d.wg.Wait()
		if d.mgr != nil {
			d.mgr.Stop()
		}
	})
}

func (d *dnsInterceptor) serveUDP4() {
	defer d.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, cm, src, err := d.udp4.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		if d.isOwnUpstream(src) {
			log.Printf("[DNS] loop detected (own upstream query redirected); disabling interceptor")
			_, _ = d.udp4.WriteTo(buildServfail(query), nil, src)
			go d.Stop()
			return
		}
		resp := d.handleQuery(query, d.origDstFromOverrideOrCM(cm.Dst), false)
		if resp != nil {
			_, _ = d.udp4.WriteTo(resp, nil, src)
		}
	}
}

func (d *dnsInterceptor) serveUDP6() {
	defer d.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, cm, src, err := d.udp6.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		if d.isOwnUpstream(src) {
			log.Printf("[DNS] loop detected (own upstream query redirected); disabling interceptor")
			_, _ = d.udp6.WriteTo(buildServfail(query), nil, src)
			go d.Stop()
			return
		}
		resp := d.handleQuery(query, d.origDstFromOverrideOrCM(cm.Dst), false)
		if resp != nil {
			_, _ = d.udp6.WriteTo(resp, nil, src)
		}
	}
}

func (d *dnsInterceptor) serveTCP(ln net.Listener) {
	defer d.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if d.closed.Load() {
			_ = conn.Close()
			continue
		}
		d.mu.Lock()
		d.tcpConns[conn] = struct{}{}
		d.mu.Unlock()
		d.wg.Add(1)
		go func(c net.Conn) {
			defer d.wg.Done()
			defer func() {
				d.mu.Lock()
				delete(d.tcpConns, c)
				d.mu.Unlock()
			}()
			d.handleTCPConn(c)
		}(conn)
	}
}

func (d *dnsInterceptor) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	origDst := d.origDstTCP(conn)
	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen <= 0 || msgLen > 65535 {
			return
		}
		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := d.handleQuery(query, origDst, true)
		if resp == nil {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// handleQuery resolves one DNS query via upstream, installing dynamic routes
// for bypass-matched names before returning the upstream answer. AAAA
// queries are answered locally with an empty NOERROR: the kernel tunnel
// carries no IPv6, and a real AAAA would only send the client down the
// (often dead) native v6 path instead of falling back to A immediately.
func (d *dnsInterceptor) handleQuery(query []byte, origDst net.IP, viaTCP bool) []byte {
	qname, qtype, err := parseDNSQuestion(query)
	if err != nil {
		// Not a parseable question: forward verbatim to orig/default upstream
		// without route learning.
		return d.forwardRaw(query, origDst, viaTCP)
	}
	if qtype == 28 { // AAAA
		if d.debug.Load() {
			log.Printf("[DNS] query %s AAAA filtered (empty NOERROR)", qname)
		}
		return buildEmptyNoError(query)
	}
	matched := corenet.DomainMatches(d.Patterns(), qname)
	upstreams := d.pickUpstreams(origDst)
	// Deliberately no pre-install of a direct route for the upstream
	// resolver IP: the query uses whatever route the kernel already
	// chooses for it (tailnet, LAN, or tunnel). Installing our own /32
	// for resolver IPs races with other routing daemons (e.g. Tailscale
	// host routes) and can blackhole the upstream.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, upstream, err := d.raceUpstreams(ctx, query, upstreams, viaTCP)
	if err != nil {
		return buildServfail(query)
	}
	var installed []string
	if matched && d.mgr != nil {
		if ips, ttl, ok := parseDNSAnswers(resp); ok {
			installed = d.mgr.AddIPs(ips, ttl)
		}
	}
	if d.debug.Load() {
		log.Printf("[DNS] query %s matched=%v upstream=%s installed=%v", qname, matched, upstream, installed)
	}
	return resp
}

func (d *dnsInterceptor) forwardRaw(query []byte, origDst net.IP, viaTCP bool) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, _, err := d.raceUpstreams(ctx, query, d.pickUpstreams(origDst), viaTCP)
	if err != nil {
		return buildServfail(query)
	}
	return resp
}

// raceUpstreams queries all candidate upstreams in parallel and returns the
// first successful answer. Failed upstreams are blacklisted briefly and the
// successful one is remembered as preferred for subsequent queries. This
// keeps query latency bounded by the fastest healthy upstream instead of
// summing sequential timeouts (e.g. when a resolv.conf nameserver is down).
func (d *dnsInterceptor) raceUpstreams(ctx context.Context, query []byte, upstreams []string, viaTCP bool) ([]byte, string, error) {
	if len(upstreams) == 0 {
		return nil, "", errors.New("dns: no upstreams")
	}
	if len(upstreams) > 6 {
		upstreams = upstreams[:6]
	}
	type result struct {
		resp     []byte
		upstream string
		err      error
	}
	ch := make(chan result, len(upstreams))
	for _, u := range upstreams {
		go func(upstream string) {
			resp, err := d.queryUpstream(ctx, query, upstream, viaTCP)
			ch <- result{resp: resp, upstream: upstream, err: err}
		}(u)
	}
	var lastErr error
	for range upstreams {
		select {
		case r := <-ch:
			if r.err == nil {
				d.markGood(r.upstream)
				return r.resp, r.upstream, nil
			}
			lastErr = r.err
			d.markFailed(r.upstream)
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	return nil, "", lastErr
}

func (d *dnsInterceptor) markGood(upstream string) {
	d.mu.Lock()
	d.lastGood = upstream
	delete(d.failUntil, upstream)
	d.mu.Unlock()
}

func (d *dnsInterceptor) markFailed(upstream string) {
	d.mu.Lock()
	if d.failUntil == nil {
		d.failUntil = make(map[string]time.Time)
	}
	d.failUntil[upstream] = time.Now().Add(30 * time.Second)
	d.mu.Unlock()
}

// orderUpstreams filters recently-failed upstreams and promotes the last
// successful one to the front. If everything is blacklisted, returns as-is.
func (d *dnsInterceptor) orderUpstreams(ups []string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	var filtered []string
	for _, u := range ups {
		if until, bad := d.failUntil[u]; bad && until.After(now) {
			continue
		}
		filtered = append(filtered, u)
	}
	if len(filtered) == 0 {
		filtered = ups
	}
	if d.lastGood != "" {
		for i, u := range filtered {
			if u == d.lastGood && i > 0 {
				filtered = append([]string{u}, append(filtered[:i], filtered[i+1:]...)...)
				break
			}
		}
	}
	return filtered
}

// pickUpstreams chooses upstream resolver addresses (host:port) for a query.
func (d *dnsInterceptor) pickUpstreams(origDst net.IP) []string {
	if v := d.upstreamsOverride.Load(); v != nil {
		if ups := v.([]string); len(ups) > 0 {
			return ups
		}
	}
	if origDst != nil && !origDst.IsLoopback() {
		return d.orderUpstreams([]string{net.JoinHostPort(origDst.String(), "53")})
	}
	// Loopback stub (e.g. systemd-resolved 127.0.0.53) or unknown original
	// destination: querying the stub would loop (its own upstream queries
	// get redirected to us again), so resolve via our own upstream list.
	if len(d.defaultUps) > 0 {
		return d.orderUpstreams(d.defaultUps)
	}
	return []string{"1.1.1.1:53", "8.8.8.8:53"}
}

func parseResolvConf(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(fields[1])
		if ip == nil || ip.IsLoopback() {
			continue
		}
		out = append(out, net.JoinHostPort(ip.String(), "53"))
	}
	return out
}

// defaultUpstreams collects nameservers from the systemd-resolved stub's
// backend file first (real DHCP/LAN servers), then the system resolv.conf,
// skipping loopback stubs. Order is preserved, duplicates removed.
func defaultUpstreams() []string {
	seen := make(map[string]bool)
	var out []string
	for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		for _, u := range parseResolvConf(path) {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

func (d *dnsInterceptor) markedDialer() *net.Dialer {
	if !d.useMark.Load() {
		return &net.Dialer{Timeout: 3 * time.Second}
	}
	return &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(wireguard.DNSRedirectMark))
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
}

func (d *dnsInterceptor) trackPort(port uint16) {
	d.mu.Lock()
	d.inflightPorts[port] = struct{}{}
	d.mu.Unlock()
}

func (d *dnsInterceptor) untrackPort(port uint16) {
	d.mu.Lock()
	delete(d.inflightPorts, port)
	d.mu.Unlock()
}

func (d *dnsInterceptor) isOwnUpstream(src net.Addr) bool {
	ua, ok := src.(*net.UDPAddr)
	if !ok {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, yes := d.inflightPorts[uint16(ua.Port)]
	return yes
}

func (d *dnsInterceptor) queryUpstream(ctx context.Context, query []byte, upstream string, viaTCP bool) ([]byte, error) {
	if viaTCP {
		return d.queryTCP(ctx, query, upstream)
	}
	resp, err := d.queryUDP(ctx, query, upstream)
	if err == nil && isTruncatedDNS(resp) {
		if respTCP, terr := d.queryTCP(ctx, query, upstream); terr == nil {
			return respTCP, nil
		}
	}
	return resp, err
}

func (d *dnsInterceptor) queryUDP(ctx context.Context, query []byte, upstream string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := d.markedDialer().DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		d.trackPort(uint16(ua.Port))
		defer d.untrackPort(uint16(ua.Port))
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func (d *dnsInterceptor) queryTCP(ctx context.Context, query []byte, upstream string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := d.markedDialer().DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (d *dnsInterceptor) origDstFromOverrideOrCM(dst net.IP) net.IP {
	if v := d.origDstOverride.Load(); v != nil {
		if f, ok := v.(func() net.IP); ok && f != nil {
			return f()
		}
	}
	return dst
}

func (d *dnsInterceptor) origDstTCP(conn net.Conn) net.IP {
	if v := d.origDstOverride.Load(); v != nil {
		if f, ok := v.(func() net.IP); ok && f != nil {
			return f()
		}
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	if uv4, ok := tc.LocalAddr().(*net.TCPAddr); ok && uv4 != nil && uv4.IP.To4() != nil {
		var ip [4]byte
		raw, err := tc.SyscallConn()
		if err != nil {
			return nil
		}
		_ = raw.Control(func(fd uintptr) {
			v, gerr := unix.GetsockoptInet4Addr(int(fd), unix.IPPROTO_IP, unix.SO_ORIGINAL_DST)
			if gerr == nil {
				ip = v
			}
		})
		if ip == ([4]byte{}) {
			return nil
		}
		return net.IP(ip[:])
	}
	return nil
}

// --- DNS wire parsing (no external DNS library) ---

func parseDNSName(msg []byte, off int) (name string, next int, err error) {
	var labels []string
	next = -1
	for i := 0; i < 128; i++ {
		if off >= len(msg) {
			return "", 0, errors.New("dns: name out of bounds")
		}
		l := int(msg[off])
		if l == 0 {
			if next < 0 {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated pointer")
			}
			ptr := ((l & 0x3F) << 8) | int(msg[off+1])
			if ptr >= len(msg) {
				return "", 0, errors.New("dns: pointer out of bounds")
			}
			if next < 0 {
				next = off + 2
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, errors.New("dns: bad label")
		}
		off++
		if off+l > len(msg) {
			return "", 0, errors.New("dns: label out of bounds")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return "", 0, errors.New("dns: name too long")
}

func parseDNSQuestion(msg []byte) (qname string, qtype uint16, err error) {
	if len(msg) < 12 {
		return "", 0, errors.New("dns: short message")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	if qd < 1 {
		return "", 0, errors.New("dns: no question")
	}
	name, next, err := parseDNSName(msg, 12)
	if err != nil {
		return "", 0, err
	}
	if next+4 > len(msg) {
		return "", 0, errors.New("dns: truncated question")
	}
	qtype = binary.BigEndian.Uint16(msg[next : next+2])
	return strings.ToLower(name), qtype, nil
}

// parseDNSAnswers extracts A/AAAA IPs and the minimum TTL among them.
func parseDNSAnswers(msg []byte) (ips []string, ttl time.Duration, ok bool) {
	if len(msg) < 12 {
		return nil, 0, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := parseDNSName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil, 0, false
		}
		off = next + 4
	}
	var minTTL uint32 = ^uint32(0)
	for i := 0; i < an; i++ {
		_, next, err := parseDNSName(msg, off)
		if err != nil || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(msg) {
			break
		}
		switch rtype {
		case 1:
			if rdlen == 4 {
				ips = append(ips, net.IP(msg[rdataOff:rdataOff+4]).String())
				if rttl < minTTL {
					minTTL = rttl
				}
			}
		case 28:
			if rdlen == 16 {
				ips = append(ips, net.IP(msg[rdataOff:rdataOff+16]).String())
				if rttl < minTTL {
					minTTL = rttl
				}
			}
		}
		off = rdataOff + rdlen
	}
	if len(ips) == 0 {
		return nil, 0, false
	}
	return ips, time.Duration(minTTL) * time.Second, true
}

func isTruncatedDNS(msg []byte) bool {
	return len(msg) >= 3 && msg[2]&0x02 != 0
}

// buildEmptyNoError builds a NOERROR response with zero answers, echoing
// the query ID and first question (RD copied). Used to filter AAAA: a
// resolver seeing NOERROR/NODATA retries with A instead of stalling on v6.
func buildEmptyNoError(query []byte) []byte {
	_, next, err := parseDNSName(query, 12)
	if err != nil || next+4 > len(query) {
		return buildServfail(query)
	}
	resp := make([]byte, 12, next+4)
	copy(resp[:2], query[:2])
	// QR=1, RA=1, RD copied from query if present, RCODE=0.
	var flags uint16 = 0x8080
	if len(query) >= 3 && query[2]&0x01 != 0 {
		flags |= 0x0100
	}
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT (first question echoed below)
	resp = append(resp, query[12:next+4]...)
	return resp
}

func buildServfail(query []byte) []byte {
	resp := make([]byte, 12)
	if len(query) >= 4 {
		copy(resp[:2], query[:2])
	}
	// QR=1, RD copied from query if present, RCODE=2 (SERVFAIL).
	var flags uint16 = 0x8002
	if len(query) >= 3 && query[2]&0x01 != 0 {
		flags |= 0x0100
	}
	binary.BigEndian.PutUint16(resp[2:4], flags)
	return resp
}

var persistSplitCfgMu sync.Mutex

// persistDynamicRoutes merges dynamic CIDRs into the profile's split-cfg
// split_routes (preserving the recorded bl-file mtime, so pending-change
// detection is unaffected). This lets disconnect orphan-cleanup remove
// dynamic routes even after SIGKILL. Fallback bl/blFile/applied are used
// only when no split-cfg exists yet.
func persistDynamicRoutes(dynamic []string, fbBl, fbFile string, fbApplied []string) {
	persistSplitCfgMu.Lock()
	defer persistSplitCfgMu.Unlock()

	profile, _ := daemonProfileName.Load().(string)
	if profile == "autoswitch" {
		profile = autoswitchCurrentFromState()
	}
	if profile == "" {
		return
	}
	bl, file, staticRoutes, mtime, applied := config.ReadSplitCfgFull(profile)
	if file == "" && bl == "" && applied == nil {
		bl, file, applied = fbBl, fbFile, fbApplied
		mtime = 0
	}
	seen := make(map[string]bool)
	union := make([]string, 0, len(staticRoutes)+len(dynamic))
	for _, r := range append(append([]string{}, staticRoutes...), dynamic...) {
		if !seen[r] {
			seen[r] = true
			union = append(union, r)
		}
	}
	_ = config.WriteSplitCfgPreserveMtime(profile, bl, file, applied, union, mtime)
}

// maybeStartDNSInterceptor starts the DNS interceptor for tun/raw if domain
// patterns exist, or updates patterns of the running one. Called from
// tryConnectProfile (initial patterns) and from the BL_RELOAD handler
// (lazy start / pattern updates). fbBl/fbFile/fbApplied are split-cfg
// fallback values used only before the first split-cfg write.
func maybeStartDNSInterceptor(domains []string, mode, fbBl, fbFile string, fbApplied []string) {
	if mode != "tun" && mode != "raw" {
		return
	}
	patterns := domainPatternsFromDomains(domains)
	if di := activeDNSInterceptor.Load(); di != nil {
		di.SetPatterns(domains)
		return
	}
	if len(patterns) == 0 {
		return
	}
	mgr := wireguard.NewDynamicRoutes()
	mgr.SetOnChange(func(dynamic []string) {
		persistDynamicRoutes(dynamic, fbBl, fbFile, fbApplied)
	})
	di, err := startDNSInterceptor(domains, false, mgr)
	if err != nil {
		mgr.Stop()
		log.Printf("[DNS] interceptor unavailable, continuing with static routes only: %v", err)
		return
	}
	activeDNSInterceptor.Store(di)
	log.Printf("[DNS] interceptor started (port %d, %d patterns)", di.port, len(patterns))
}

func stopDNSInterceptor() {
	if di := activeDNSInterceptor.Load(); di != nil {
		di.Stop()
		activeDNSInterceptor.CompareAndSwap(di, nil)
	}
}
