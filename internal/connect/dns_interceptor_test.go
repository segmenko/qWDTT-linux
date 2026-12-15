//go:build linux

package connect

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/wireguard"
)

func buildDNSQuery(name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	return append(msg, tail[:]...)
}

func buildDNSResponse(query []byte, ipStr string, ttl uint32) []byte {
	_, next, _ := parseDNSName(query, 12)
	qEnd := next + 4
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	resp = append(resp, query[12:qEnd]...)
	ip := net.ParseIP(ipStr)
	var rtype uint16 = 1
	rdata := ip.To4()
	if rdata == nil {
		rtype = 28
		rdata = ip.To16()
	}
	var full []byte
	full = append(full, resp...)
	full = append(full, 0xC0, 0x0C)
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], rtype)
	full = append(full, tmp[:]...)
	binary.BigEndian.PutUint16(tmp[:], 1)
	full = append(full, tmp[:]...)
	var ttlB [4]byte
	binary.BigEndian.PutUint32(ttlB[:], ttl)
	full = append(full, ttlB[:]...)
	binary.BigEndian.PutUint16(tmp[:], uint16(len(rdata)))
	full = append(full, tmp[:]...)
	full = append(full, rdata...)
	return full
}

func answerFor(qname string) string {
	if qname == "example.com" || strings.HasSuffix(qname, ".example.com") {
		return "93.184.216.34"
	}
	return "203.0.113.7"
}

// startFakeUpstream serves DNS over both UDP and TCP on the same loopback port.
func startFakeUpstream(t *testing.T) string {
	t.Helper()
	var udpConn *net.UDPConn
	var tcpLn net.Listener
	var port int
	for attempt := 0; attempt < 10; attempt++ {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := c.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", itoa(p)))
		if err != nil {
			_ = c.Close()
			continue
		}
		udpConn = c.(*net.UDPConn)
		tcpLn = ln
		port = p
		break
	}
	if udpConn == nil {
		t.Fatal("could not bind fake upstream")
	}
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	})

	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			qname, _, perr := parseDNSQuestion(query)
			if perr != nil {
				continue
			}
			_, _ = udpConn.WriteToUDP(buildDNSResponse(query, answerFor(qname), 300), src)
		}
	}()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
						return
					}
					msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
					query := make([]byte, msgLen)
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					qname, _, perr := parseDNSQuestion(query)
					if perr != nil {
						return
					}
					resp := buildDNSResponse(query, answerFor(qname), 300)
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
					if _, err := conn.Write(outLen[:]); err != nil {
						return
					}
					if _, err := conn.Write(resp); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return net.JoinHostPort("127.0.0.1", itoa(port))
}

func itoa(i int) string { return strconv.Itoa(i) }

type recordingInstaller struct {
	mu        sync.Mutex
	installed []string
}

func (r *recordingInstaller) install(cidr string, gw wireguard.Gateway) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.installed = append(r.installed, cidr)
	return nil
}

func (r *recordingInstaller) remove(cidr string, gw wireguard.Gateway) error { return nil }

func (r *recordingInstaller) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.installed...)
}

func newTestInterceptor(t *testing.T, patterns []string) (*dnsInterceptor, *recordingInstaller) {
	t.Helper()
	rec := &recordingInstaller{}
	mgr := wireguard.NewDynamicRoutes(
		wireguard.WithDynamicFuncs(rec.install, rec.remove),
		wireguard.WithDynamicGateways(func() (wireguard.Gateway, wireguard.Gateway) {
			return wireguard.Gateway{IP: net.ParseIP("192.0.2.1")}, wireguard.Gateway{IP: net.ParseIP("2001:db8::1")}
		}),
		wireguard.WithDynamicExistingRoutes(func(cidr string) []wireguard.ExistingRoute { return nil }),
		wireguard.WithDynamicLookup(func(ip net.IP) (wireguard.Gateway, bool) {
			if ip.To4() != nil {
				return wireguard.Gateway{IP: net.ParseIP("192.0.2.1")}, true
			}
			return wireguard.Gateway{IP: net.ParseIP("2001:db8::1")}, true
		}),
	)
	di, err := startDNSInterceptor(patterns, true, mgr)
	if err != nil {
		mgr.Stop()
		t.Fatalf("start interceptor: %v", err)
	}
	upstream := startFakeUpstream(t)
	di.useMark.Store(false)
	di.upstreamsOverride.Store([]string{upstream})
	di.origDstOverride.Store(func() net.IP { return net.ParseIP("127.0.0.1") })
	t.Cleanup(func() { di.Stop() })
	return di, rec
}

func exchangeUDP(t *testing.T, addr string, query []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func TestDNSInterceptorSubdomainRouteInstalled(t *testing.T) {
	di, rec := newTestInterceptor(t, []string{"example.com"})

	// Subdomain of a bypass pattern: upstream answer IP gets a dynamic route.
	resp := exchangeUDP(t, di.udp4.LocalAddr().String(), buildDNSQuery("forms.example.com", 1))
	ips, _, ok := parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("response ips = %v ok=%v", ips, ok)
	}
	found := false
	for _, c := range rec.snapshot() {
		if c == "93.184.216.34/32" {
			found = true
		}
	}
	if !found {
		t.Fatalf("dynamic routes installed = %v, want 93.184.216.34/32", rec.snapshot())
	}

	// Non-matching name: answered, but no route installed for its IP.
	resp = exchangeUDP(t, di.udp4.LocalAddr().String(), buildDNSQuery("other.org", 1))
	ips, _, ok = parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("response ips = %v ok=%v", ips, ok)
	}
	for _, c := range rec.snapshot() {
		if c == "203.0.113.7/32" {
			t.Fatalf("non-matching name got a route: %v", rec.snapshot())
		}
	}
}

func TestDNSInterceptorAAAAFiltered(t *testing.T) {
	di, rec := newTestInterceptor(t, []string{"example.com"})

	// AAAA is answered locally: NOERROR, no answers, question echoed,
	// and no dynamic route learned from it.
	query := buildDNSQuery("forms.example.com", 28)
	resp := exchangeUDP(t, di.udp4.LocalAddr().String(), query)
	if len(resp) != len(query) {
		t.Fatalf("AAAA response len = %d, want %d (header+question)", len(resp), len(query))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Fatalf("AAAA response id = %#x, want 0x1234", binary.BigEndian.Uint16(resp[0:2]))
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		t.Fatalf("AAAA response QR not set: flags=%#x", flags)
	}
	if rcode := flags & 0x000F; rcode != 0 {
		t.Fatalf("AAAA response RCODE = %d, want 0 (NOERROR)", rcode)
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 {
		t.Fatalf("AAAA response QDCOUNT = %d, want 1", binary.BigEndian.Uint16(resp[4:6]))
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
		t.Fatalf("AAAA response ANCOUNT = %d, want 0", an)
	}
	if string(resp[12:]) != string(query[12:]) {
		t.Fatalf("AAAA response question not echoed verbatim")
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("AAAA query installed dynamic routes: %v", got)
	}

	// A queries still go upstream and learn routes as before.
	resp = exchangeUDP(t, di.udp4.LocalAddr().String(), buildDNSQuery("forms.example.com", 1))
	ips, _, ok := parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("A response ips = %v ok=%v", ips, ok)
	}
}

func TestDNSInterceptorTCP(t *testing.T) {
	di, rec := newTestInterceptor(t, []string{"example.com"})

	addr := di.tcp4.Addr().String()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	query := buildDNSQuery("deep.sub.example.com", 1)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	ips, _, ok := parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("tcp response ips = %v ok=%v", ips, ok)
	}
	_ = rec
}

func TestPersistDynamicRoutesPreservesMtime(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	daemonProfileName.Store("prof1")

	const wantMtime = int64(424242)
	if err := config.WriteSplitCfgPreserveMtime("prof1", "", "/nonexistent/bl.json",
		[]string{"vk.com"}, []string{"1.2.3.0/24"}, wantMtime); err != nil {
		t.Fatal(err)
	}

	persistDynamicRoutes([]string{"203.0.113.9/32"}, "", "", nil)

	_, _, routes, mtime, applied := config.ReadSplitCfgFull("prof1")
	if mtime != wantMtime {
		t.Fatalf("mtime = %d, want preserved %d", mtime, wantMtime)
	}
	if len(applied) != 1 || applied[0] != "vk.com" {
		t.Fatalf("applied = %v", applied)
	}
	joined := strings.Join(routes, ",")
	if !strings.Contains(joined, "1.2.3.0/24") || !strings.Contains(joined, "203.0.113.9/32") {
		t.Fatalf("split_routes = %v, want static+dynamic union", routes)
	}
}

func startDelayedUpstream(t *testing.T, delay time.Duration) string {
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
			go func() {
				time.Sleep(delay)
				qname, _, perr := parseDNSQuestion(query)
				if perr != nil {
					return
				}
				_, _ = conn.WriteTo(buildDNSResponse(query, answerFor(qname), 300), src)
			}()
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNSInterceptorUpstreamRace(t *testing.T) {
	di, _ := newTestInterceptor(t, []string{"example.com"})
	slow := startDelayedUpstream(t, 800*time.Millisecond)
	fast := startFakeUpstream(t)
	di.upstreamsOverride.Store([]string{slow, fast})

	start := time.Now()
	resp := exchangeUDP(t, di.udp4.LocalAddr().String(), buildDNSQuery("api.example.com", 1))
	elapsed := time.Since(start)
	ips, _, ok := parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("race response ips = %v ok=%v", ips, ok)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("race took %v, want fast upstream to win (<500ms)", elapsed)
	}
}

func TestParseResolvConfSkipsLoopback(t *testing.T) {
	path := t.TempDir() + "/resolv.conf"
	content := "# comment\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver fd7a::53\nnameserver fe80::1%eth0\nsearch lan\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := parseResolvConf(path)
	want := []string{"192.168.1.1:53", "[fd7a::53]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestParseDNSAnswersCNAME(t *testing.T) {
	query := buildDNSQuery("www.example.com", 1)
	// Response: question + CNAME www->target + A target 192.0.2.9 TTL 120.
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 2)
	_, next, _ := parseDNSName(query, 12)
	resp = append(resp, query[12:next+4]...)
	// CNAME RR
	resp = append(resp, 0xC0, 0x0C)
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], 5)
	resp = append(resp, tmp[:]...)
	binary.BigEndian.PutUint16(tmp[:], 1)
	resp = append(resp, tmp[:]...)
	var ttlB [4]byte
	binary.BigEndian.PutUint32(ttlB[:], 120)
	resp = append(resp, ttlB[:]...)
	target := []byte{6, 't', 'a', 'r', 'g', 'e', 't', 0}
	binary.BigEndian.PutUint16(tmp[:], uint16(len(target)))
	resp = append(resp, tmp[:]...)
	resp = append(resp, target...)
	// A RR reusing the question name via compression pointer.
	resp = append(resp, 0xC0, 0x0C)
	binary.BigEndian.PutUint16(tmp[:], 1)
	resp = append(resp, tmp[:]...)
	binary.BigEndian.PutUint16(tmp[:], 1)
	resp = append(resp, tmp[:]...)
	binary.BigEndian.PutUint32(ttlB[:], 120)
	resp = append(resp, ttlB[:]...)
	binary.BigEndian.PutUint16(tmp[:], 4)
	resp = append(resp, tmp[:]...)
	resp = append(resp, 192, 0, 2, 9)

	ips, ttl, ok := parseDNSAnswers(resp)
	if !ok || len(ips) != 1 || ips[0] != "192.0.2.9" || ttl != 120*time.Second {
		t.Fatalf("ips=%v ttl=%v ok=%v", ips, ttl, ok)
	}
}
