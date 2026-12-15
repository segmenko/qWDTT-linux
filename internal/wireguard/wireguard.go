//go:build linux

package wireguard

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/qwdtt/qwdtt/internal/config"
	coreraw "github.com/qwdtt/qwdtt/internal/core/raw"
	"github.com/qwdtt/qwdtt/internal/daemon"
)

const wgIface = "wg-qwdtt"

var routedTurnIPs []string
var splitRoutes []string
var splitRoutesMu sync.Mutex
var splitCacheMu sync.Mutex
var splitCacheInMemory splitCacheEntry

type SplitTunnelConfig struct {
	Mode    string
	Domains []string
	RawBl   string
	RawFile string
}

type splitCacheEntry struct {
	Key     string   `json:"key"`
	Domains []string `json:"domains"`
	IPv4s   []string `json:"ipv4s"`
	IPv6s   []string `json:"ipv6s"`
	Expires int64    `json:"expires"`
}

const splitCacheTTL = time.Hour
const splitCacheFilename = "split_cache.json"

func splitCachePath() string {
	return filepath.Join(daemon.PidFilesDir(), splitCacheFilename)
}

func cacheKey(domains []string) string {
	sorted := append([]string(nil), domains...)
	sort.Strings(sorted)
	h := sha256.Sum256([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(h[:])
}

func loadSplitCache(key string) (splitCacheEntry, bool) {
	data, err := os.ReadFile(splitCachePath())
	if err != nil {
		return splitCacheEntry{}, false
	}
	var entry splitCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return splitCacheEntry{}, false
	}
	if entry.Key != key || time.Now().Unix() > entry.Expires {
		return splitCacheEntry{}, false
	}
	return entry, true
}

func saveSplitCache(entry splitCacheEntry) {
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = os.WriteFile(splitCachePath(), data, 0o600)
}

// markedGoResolver returns a Go resolver whose upstream sockets carry
// DNSRedirectMark (SO_MARK), so the daemon's own resolution queries skip
// the DNS interceptor redirect. Marking is best-effort: if setsockopt fails
// (no CAP_NET_ADMIN), the dial proceeds unmarked.
func markedGoResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{
				Control: func(network, address string, c syscall.RawConn) error {
					var serr error
					err := c.Control(func(fd uintptr) {
						serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(DNSRedirectMark))
					})
					_ = serr // best-effort; unmarked dial still works
					return err
				},
			}
			return d.DialContext(ctx, network, address)
		},
	}
}

func ResolveDomainIPs(domains []string) ([]string, []string, error) {
	if len(domains) == 0 {
		return nil, nil, fmt.Errorf("no domains provided")
	}

	key := cacheKey(domains)

	splitCacheMu.Lock()
	if splitCacheInMemory.Key == key && time.Now().Unix() < splitCacheInMemory.Expires && (len(splitCacheInMemory.IPv4s) > 0 || len(splitCacheInMemory.IPv6s) > 0) {
		ipv4s := splitCacheInMemory.IPv4s
		ipv6s := splitCacheInMemory.IPv6s
		splitCacheMu.Unlock()
		return ipv4s, ipv6s, nil
	}
	splitCacheMu.Unlock()

	if entry, ok := loadSplitCache(key); ok {
		splitCacheMu.Lock()
		splitCacheInMemory = entry
		splitCacheMu.Unlock()
		return entry.IPv4s, entry.IPv6s, nil
	}

	seen := make(map[string]struct{})
	var ipv4s, ipv6s []string
	addIP := func(ip net.IP) {
		var s string
		if ip4 := ip.To4(); ip4 != nil {
			s = ip4.String()
		} else {
			s = ip.String()
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		if ip.To4() != nil {
			ipv4s = append(ipv4s, s)
		} else {
			ipv6s = append(ipv6s, s)
		}
	}

	// First pass: literal IPs and CIDRs need no DNS.
	var names []string
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			addIP(ip)
			continue
		}
		if ip, _, err := net.ParseCIDR(d); err == nil {
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				if ip.To4() != nil {
					ipv4s = append(ipv4s, d)
				} else {
					ipv6s = append(ipv6s, d)
				}
			}
			continue
		}
		names = append(names, d)
	}

	// Second pass: resolve names concurrently (bounded) with a batch
	// timeout, using a resolver whose sockets are SO_MARK-ed so its own
	// queries are not redirected into the DNS interceptor.
	if len(names) > 0 {
		resolver := markedGoResolver()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		results := make([][]net.IPAddr, len(names))
		workers := 8
		if len(names) < workers {
			workers = len(names)
		}
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					addrs, err := resolver.LookupIPAddr(ctx, names[idx])
					if err == nil {
						results[idx] = addrs
					}
				}
			}()
		}
		for i := range names {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		for _, addrs := range results {
			for _, addr := range addrs {
				addIP(addr.IP)
			}
		}
	}
	if len(ipv4s) == 0 && len(ipv6s) == 0 {
		return nil, nil, fmt.Errorf("no IPs resolved for domains: %s", strings.Join(domains, ", "))
	}

	entry := splitCacheEntry{
		Key:     key,
		Domains: domains,
		IPv4s:   ipv4s,
		IPv6s:   ipv6s,
		Expires: time.Now().Add(splitCacheTTL).Unix(),
	}
	splitCacheMu.Lock()
	splitCacheInMemory = entry
	splitCacheMu.Unlock()
	saveSplitCache(entry)
	return ipv4s, ipv6s, nil
}

func toCIDRRoute(ip string) string {
	if strings.Contains(ip, "/") {
		return ip
	}
	if net.ParseIP(ip).To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

func cidrNet(cidr string) *net.IPNet {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil
	}
	return ipnet
}

// Gateway is a default-route next hop: gateway IP plus the output device
// index of the default route it came from. The device index is required by
// the kernel for link-local next hops (fe80::/10, the usual IPv6 gateway
// form) — without it RouteReplace fails with EINVAL.
type Gateway struct {
	IP        net.IP
	LinkIndex int
}

func routeViaGateway(cidr string, gateway Gateway) error {
	return netlink.RouteReplace(&netlink.Route{Dst: cidrNet(cidr), Gw: gateway.IP, LinkIndex: gateway.LinkIndex})
}

func isDefaultRoute(r *netlink.Route) bool {
	if r == nil || r.Dst == nil || r.Dst.IP == nil {
		return true
	}
	ones, bits := r.Dst.Mask.Size()
	return bits > 0 && ones == 0
}

func defaultGateway() net.IP {
	if routes, e := netlink.RouteList(nil, netlink.FAMILY_ALL); e == nil {
		for _, r := range routes {
			if isDefaultRoute(&r) && r.Gw != nil {
				return r.Gw
			}
		}
	}
	return nil
}

func DefaultGateways() (ipv4, ipv6 net.IP) {
	gw4, gw6 := DefaultGatewayRoutes()
	return gw4.IP, gw6.IP
}

// DefaultGatewayRoutes returns the first IPv4 and IPv6 default gateways with
// their output device indexes (needed for link-local next hops).
func DefaultGatewayRoutes() (gw4, gw6 Gateway) {
	if routes, e := netlink.RouteList(nil, netlink.FAMILY_ALL); e == nil {
		for _, r := range routes {
			if isDefaultRoute(&r) && r.Gw != nil {
				if r.Gw.To4() != nil && gw4.IP == nil {
					gw4 = Gateway{IP: r.Gw, LinkIndex: r.LinkIndex}
				} else if r.Gw.To4() == nil && gw6.IP == nil {
					gw6 = Gateway{IP: r.Gw, LinkIndex: r.LinkIndex}
				}
			}
		}
	}
	return
}

func AddKernelBypassRoutes(domains []string, gw4, gw6 Gateway) []string {
	if len(domains) == 0 {
		return nil
	}

	ipv4s, ipv6s, err := ResolveDomainIPs(domains)
	if err != nil {
		fmt.Printf("[WARNING] Не удалось резолвить домены для обхода: %v\n", err)
		return nil
	}
	if len(ipv4s) == 0 && len(ipv6s) == 0 {
		return nil
	}

	fmt.Printf("[*] Split tunnel (blacklist): %d IPv4, %d IPv6 напрямую\n", len(ipv4s), len(ipv6s))

	splitRoutesMu.Lock()
	defer splitRoutesMu.Unlock()

	var routes []string
	for _, ip := range ipv4s {
		if gw4.IP == nil {
			continue
		}
		cidr := toCIDRRoute(ip)
		if e := routeViaGateway(cidr, gw4); e != nil {
			fmt.Printf("Warning: не удалось добавить bypass-маршрут %s: %v\n", cidr, e)
			continue
		}
		splitRoutes = append(splitRoutes, cidr)
		routes = append(routes, cidr)
	}
	for _, ip := range ipv6s {
		if gw6.IP == nil {
			continue
		}
		cidr := toCIDRRoute(ip)
		if e := routeViaGateway(cidr, gw6); e != nil {
			fmt.Printf("Warning: не удалось добавить bypass-маршрут %s: %v\n", cidr, e)
			continue
		}
		splitRoutes = append(splitRoutes, cidr)
		routes = append(routes, cidr)
	}
	return routes
}

func clearSplitRoutes() {
	splitRoutesMu.Lock()
	defer splitRoutesMu.Unlock()
	for _, cidr := range splitRoutes {
		_ = netlink.RouteDel(&netlink.Route{Dst: cidrNet(cidr)})
	}
	splitRoutes = nil
}

func ClearKernelBypassRoutes() {
	clearSplitRoutes()
}

// ClearBypassRoutes deletes the given CIDR routes from the kernel routing
// table. Each entry may be a bare IP (auto-converted to /32) or a CIDR string.
// Non-existent routes are silently skipped so the function is safe to call
// multiple times (e.g. daemon cleaned up, CLI fallback re-runs). Used by the
// disconnect path to remove orphaned bypass routes that a dead daemon
// (e.g. after SIGKILL) could not clean up itself.
func ClearBypassRoutes(cidrs []string) error {
	var lastErr error
	for _, cidr := range cidrs {
		dst := cidrNet(cidr)
		if dst == nil {
			continue
		}
		if err := netlink.RouteDel(&netlink.Route{Dst: dst}); err != nil {
			if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EINVAL) {
				continue
			}
			lastErr = err
		}
	}
	return lastErr
}

func dedupKeepOrder(src []string) []string {
	seen := make(map[string]struct{}, len(src))
	out := make([]string, 0, len(src))
	for _, s := range src {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func TeardownTunnelRoutes() {
	clearSplitRoutes()
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		_, dst, _ := net.ParseCIDR(cidr)
		_ = netlink.RouteDel(&netlink.Route{Dst: dst})
		// v6 CIDR-ы могли стоять как unreachable-blackhole (туннель
		// без IPv6) — пробуем снести и с явным rtm_type.
		_ = netlink.RouteDel(&netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE})
	}
}

func TeardownWG() error {
	TeardownTunnelRoutes()
	link, err := netlink.LinkByName(wgIface)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}

func RawIfaceActive() bool {
	_, err := netlink.LinkByName(coreraw.RawIfaceName)
	return err == nil
}

func IsKernelInterfaceActive() bool {
	_, err := netlink.LinkByName(wgIface)
	return err == nil
}

func ApplyTurnIPsBypass(turnIPs []string, gw4, gw6 Gateway) {
	routedTurnIPs = nil
	for _, turnIP := range turnIPs {
		if turnIP == "" {
			continue
		}
		ip := net.ParseIP(turnIP)
		if ip == nil {
			continue
		}
		cidr := toCIDRRoute(turnIP)
		var gw Gateway
		if ip.To4() != nil {
			gw = gw4
		} else {
			gw = gw6
		}
		if gw.IP == nil {
			continue
		}
		if e := routeViaGateway(cidr, gw); e != nil {
			fmt.Printf("Info: route for %s: %v\n", turnIP, e)
		} else {
			routedTurnIPs = append(routedTurnIPs, cidr)
		}
	}
}

func SplitDomains(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// reloadSplitRoutes re-applies bypass routes for the running daemon.
// Returns a summary string.
func ReloadSplitRoutes(mode, blRaw, daemonProfile, newFile string) (string, error) {
	profile := daemonProfile
	if daemonProfile == "autoswitch" {
		if res := daemon.ResolveState("autoswitch"); res.State != nil {
			profile = res.State.CurrentProfile
		}
		if profile == "" || profile == "autoswitch" {
			return "", fmt.Errorf("autoswitch is active, but no current profile is connected")
		}
	}

	domains := SplitDomains(blRaw)
	if newFile != "" {
		fileDomains, err := LoadBypassRoutesFile(newFile)
		if err != nil {
			return "", fmt.Errorf("bl-file: %w", err)
		}
		domains = append(domains, fileDomains...)
	}
	domains = dedupKeepOrder(domains)

	switch mode {
	case "socks":
		// Socks-mode bypass is applied by the connect daemon's SOCKS5
		// frontend (see internal/connect); kernel profiles never call this.
		return "", fmt.Errorf("socks: bypass reload handled by connect frontend for profile %q", profile)

	case "tun", "raw":
		ClearKernelBypassRoutes()
		gw4, gw6 := DefaultGatewayRoutes()
		routes := AddKernelBypassRoutes(domains, gw4, gw6)
		_ = config.WriteSplitCfg(profile, blRaw, newFile, domains, routes)
		return fmt.Sprintf("%s: bypass routes updated (%d domains, %d routes)", mode, len(domains), len(routes)), nil

	default:
		return "", fmt.Errorf("unsupported mode %q", mode)
	}
}

// SplitRoutes returns the currently tracked bypass route CIDRs.
func SplitRoutes() []string {
	splitRoutesMu.Lock()
	defer splitRoutesMu.Unlock()
	return append([]string(nil), splitRoutes...)
}

// FetchActiveSocksBypassDomains queries running socks daemons for bypass domains.
func FetchActiveSocksBypassDomains(ownProfile string) []string {
	details := getRunningProfileDetails()
	collected := make([][]string, 0, len(details))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for profile, d := range details {
		if d.Mode != "socks" {
			continue
		}
		if profile == ownProfile {
			continue
		}
		sk := SocketPath(profile)
		if !isUnderRuntimeDir(sk) {
			continue
		}
		wg.Add(1)
		go func(p, sk string) {
			defer wg.Done()
			domains, err := querySocksBypass(sk, 2*time.Second)
			if err != nil {
				return
			}
			if len(domains) == 0 {
				return
			}
			mu.Lock()
			collected = append(collected, domains)
			mu.Unlock()
		}(profile, sk)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	var out []string
	for _, d := range collected {
		out = append(out, d...)
	}
	return out
}

// MergeBypassDomains unions domain lists with deduplication.
func MergeBypassDomains(own []string, others ...[]string) []string {
	out := append([]string(nil), own...)
	for _, o := range others {
		out = append(out, o...)
	}
	return dedupKeepOrder(out)
}

// TestRawConnectivity pings external hosts through raw TUN interface.
func TestRawConnectivity() error {
	link, err := netlink.LinkByName(coreraw.RawIfaceName)
	if err != nil || link == nil {
		return fmt.Errorf("interface %s not found", coreraw.RawIfaceName)
	}

	testHosts := []string{
		"1.1.1.1",
		"8.8.8.8",
		"208.67.222.222",
	}

	for _, host := range testHosts {
		cmd := exec.Command("ping", "-c", "1", "-W", "3", "-I", coreraw.RawIfaceName, host)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}

	return fmt.Errorf("no connectivity through %s", coreraw.RawIfaceName)
}

// TestWGConnectivity pings external hosts through WireGuard interface.
func TestWGConnectivity() error {
	_, err := netlink.LinkByName(wgIface)
	if err != nil {
		return fmt.Errorf("interface not found")
	}

	testHosts := []string{
		"1.1.1.1",
		"8.8.8.8",
		"208.67.222.222",
	}

	for _, host := range testHosts {
		cmd := exec.Command("ping", "-c", "1", "-W", "3", "-I", wgIface, host)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}

	return fmt.Errorf("no connectivity through tunnel")
}

// ProfileDetail describes a running daemon profile.
type ProfileDetail struct {
	Mode             string
	Phase            string // starting|connecting|running|stopping; "" у legacy-демонов
	CurrentProfile   string // autoswitch: текущий подпрофиль (только в running)
	SocksPort        int
	PID              int
	BlackList        string
	BlackListFile    string
	BlackListMtime   int64
	BlackListDomains []string
	SplitRoutes      []string
}

// GetRunningProfileDetails returns running daemon profiles (exported).
func GetRunningProfileDetails() map[string]*ProfileDetail {
	return getRunningProfileDetails()
}

// getRunningProfileDetails возвращает запущенных демонов через
// daemon.ResolveState: снимок состояния первичен, STATUS-сокет — только
// обогащение для legacy-демонов без снимка. Недоступный сокет больше не
// означает выдуманный режим "tun".
func getRunningProfileDetails() map[string]*ProfileDetail {
	running := make(map[string]*ProfileDetail)
	dir := daemon.PidFilesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return running
	}
	seen := make(map[string]bool)
	var names []string
	for _, entry := range entries {
		fn := entry.Name()
		if !strings.HasPrefix(fn, "qwdtt-") {
			continue
		}
		var profile string
		switch {
		case strings.HasSuffix(fn, ".state.json"):
			profile = strings.TrimSuffix(strings.TrimPrefix(fn, "qwdtt-"), ".state.json")
		case strings.HasSuffix(fn, ".pid"):
			profile = strings.TrimSuffix(strings.TrimPrefix(fn, "qwdtt-"), ".pid")
		default:
			continue
		}
		if profile == "" || seen[profile] {
			continue
		}
		seen[profile] = true
		names = append(names, profile)
	}
	for _, profile := range names {
		resolved := daemon.ResolveState(profile)
		if resolved.Status == daemon.StatusAbsent || resolved.Status == daemon.StatusStale {
			continue
		}
		d := &ProfileDetail{PID: resolved.PID}
		if resolved.State != nil {
			d.Mode = resolved.State.Mode
			d.Phase = string(resolved.State.Phase)
			d.CurrentProfile = resolved.State.CurrentProfile
			d.SocksPort = resolved.State.SocksPort
		} else if sd := queryDaemonStatus(daemon.SocketPath(profile), 2*time.Second); sd != nil {
			// Legacy-демон без снимка: режим/порт добираем из сокета,
			// фазу не выдумываем.
			d.Mode = sd.Mode
			d.SocksPort = sd.SocksPort
		}
		running[profile] = d
		bl, blFile, splitRoutes, blMtime, applied := config.ReadSplitCfgFull(profile)
		running[profile].BlackList = bl
		running[profile].BlackListFile = blFile
		running[profile].SplitRoutes = splitRoutes
		running[profile].BlackListMtime = blMtime
		running[profile].BlackListDomains = applied
	}
	return running
}

// queryDaemonStatus asks a running daemon's control socket for its
// connection mode and SOCKS5 port via the STATUS command.
func queryDaemonStatus(socketPath string, timeout time.Duration) *ProfileDetail {
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil
	}
	if _, err := fmt.Fprintln(conn, "STATUS"); err != nil {
		return nil
	}
	sc := bufio.NewScanner(conn)
	d := &ProfileDetail{Mode: "tun"}
	sawMode := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "END_STATUS":
			if sawMode {
				return d
			}
			return nil
		case strings.HasPrefix(line, "MODE "):
			m := strings.TrimSpace(strings.TrimPrefix(line, "MODE "))
			if m == "socks" || m == "raw" || m == "tun" {
				d.Mode = m
				sawMode = true
			}
		case strings.HasPrefix(line, "SOCKS_PORT "):
			var p int
			if _, err := fmt.Sscanf(line, "SOCKS_PORT %d", &p); err == nil {
				d.SocksPort = p
			}
		}
	}
	return nil
}

func readPidFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func isProcessAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func isUnderRuntimeDir(path string) bool {
	rd := os.Getenv("XDG_RUNTIME_DIR")
	if rd == "" {
		return false
	}
	rd = strings.TrimSuffix(rd, "/")
	return path == rd || strings.HasPrefix(path, rd+"/")
}

func querySocksBypass(socketPath string, timeout time.Duration) ([]string, error) {
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintln(conn, "GET_BL"); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(conn)
	var domains []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch line {
		case "END_BL":
			return domains, nil
		case "NOT_READY":
			return nil, errors.New("socks router not ready")
		}
		if line == "" {
			continue
		}
		domains = append(domains, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("unexpected EOF from GET_BL on %s", socketPath)
}

// SocketPath returns the unix socket path for a profile (delegates to daemon).
func SocketPath(profile string) string {
	return daemon.SocketPath(profile)
}
