//go:build linux

package wireguard

import (
	"context"
	"bufio"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/qwdtt/qwdtt/internal/config"
	coreraw "github.com/qwdtt/qwdtt/internal/core/raw"
	corewireproxy "github.com/qwdtt/qwdtt/internal/core/wireproxy"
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

	resolver := &net.Resolver{PreferGo: true}
	seen := make(map[string]struct{})
	var ipv4s, ipv6s []string
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ipv4s = append(ipv4s, s)
				}
			} else {
				s := ip.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ipv6s = append(ipv6s, s)
				}
			}
			continue
		}
		if _, _, err := net.ParseCIDR(d); err == nil {
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				if net.ParseIP(d).To4() != nil {
					ipv4s = append(ipv4s, d)
				} else {
					ipv6s = append(ipv6s, d)
				}
			}
			continue
		}
		addrs, err := resolver.LookupIPAddr(context.Background(), d)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ip4 := addr.IP.To4(); ip4 != nil {
				s := ip4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ipv4s = append(ipv4s, s)
				}
			} else {
				s := addr.IP.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					ipv6s = append(ipv6s, s)
				}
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

func routeViaGateway(cidr string, gateway net.IP) error {
	return netlink.RouteReplace(&netlink.Route{Dst: cidrNet(cidr), Gw: gateway})
}

func isDefaultRoute(r *netlink.Route) bool {
	return r.Dst == nil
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
	if routes, e := netlink.RouteList(nil, netlink.FAMILY_ALL); e == nil {
		for _, r := range routes {
			if isDefaultRoute(&r) && r.Gw != nil {
				if r.Gw.To4() != nil && ipv4 == nil {
					ipv4 = r.Gw
				} else if r.Gw.To4() == nil && ipv6 == nil {
					ipv6 = r.Gw
				}
			}
		}
	}
	return
}

func AddKernelBypassRoutes(domains []string, gw4, gw6 net.IP) []string {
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
		if gw4 == nil {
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
		if gw6 == nil {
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

func ApplyTurnIPsBypass(turnIPs []string, gw4, gw6 net.IP) {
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
		var gw net.IP
		if ip.To4() != nil {
			gw = gw4
		} else {
			gw = gw6
		}
		if gw == nil {
			continue
		}
		if e := routeViaGateway(cidr, gw); e != nil {
			fmt.Printf("Info: route for %s: %v\n", turnIP, e)
		} else {
			routedTurnIPs = append(routedTurnIPs, cidr)
		}
	}
}

func LoadBypassRoutesFile(path string) ([]string, error) {
	expandedPath := path
	if strings.HasPrefix(path, "~") {
		home, err := os.UserHomeDir()
		if err == nil {
			expandedPath = filepath.Join(home, path[1:])
		}
	}
	data, err := os.ReadFile(expandedPath)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	var domains []string
	if bypassRoutes, ok := raw["bypassRoutes"]; ok {
		var arr []string
		if err := json.Unmarshal(bypassRoutes, &arr); err == nil {
			domains = append(domains, arr...)
		} else {
			var s string
			if err := json.Unmarshal(bypassRoutes, &s); err == nil {
				for _, d := range strings.Split(s, "\n") {
					if d = strings.TrimSpace(d); d != "" {
						domains = append(domains, d)
					}
				}
			}
		}
	}
	return domains, nil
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
		profile = config.GetAutoswitchCurrentProfile()
		if profile == "" {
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
		wr := activeWireproxy.Load()
		if wr == nil {
			return "", fmt.Errorf("no active SOCKS5 runner for profile %q", profile)
		}
		bypassIPs, _, _ := ResolveDomainIPs(domains)
		wr.SetBypass(domains, bypassIPs)

		var kernelRoutes []string
		if IsKernelInterfaceActive() || RawIfaceActive() {
		ClearKernelBypassRoutes()
			gw4, gw6 := DefaultGateways()
			kernelRoutes = AddKernelBypassRoutes(domains, gw4, gw6)
		}
		_ = config.WriteSplitCfg(profile, blRaw, newFile, domains, kernelRoutes)
		return fmt.Sprintf("socks: bypass list updated (%d domains)", len(domains)), nil

	case "tun", "raw":
		ClearKernelBypassRoutes()
		gw4, gw6 := DefaultGateways()
		routes := AddKernelBypassRoutes(domains, gw4, gw6)
		_ = config.WriteSplitCfg(profile, blRaw, newFile, domains, routes)
		return fmt.Sprintf("%s: bypass routes updated (%d domains, %d routes)", mode, len(domains), len(routes)), nil

	default:
		return "", fmt.Errorf("unsupported mode %q", mode)
	}
}

// activeWireproxy is set by the connect daemon when running in socks mode.
var activeWireproxy atomicPointer[*corewireproxy.WireproxyRunner]

// SplitRoutes returns the currently tracked bypass route CIDRs.
func SplitRoutes() []string {
	splitRoutesMu.Lock()
	defer splitRoutesMu.Unlock()
	return append([]string(nil), splitRoutes...)
}

type atomicPointer[T any] struct {
	mu sync.RWMutex
	v  T
}

func (p *atomicPointer[T]) Load() T {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.v
}

func (p *atomicPointer[T]) Store(v T) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.v = v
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
	Mode    string
	SocksPort int
	PID     int
}

// GetRunningProfileDetails returns running daemon profiles (exported).
func GetRunningProfileDetails() map[string]*ProfileDetail {
	return getRunningProfileDetails()
}

// getRunningProfileDetails returns running daemon profiles by scanning PID files.
func getRunningProfileDetails() map[string]*ProfileDetail {
	running := make(map[string]*ProfileDetail)
	dir := daemon.PidFilesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return running
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".pid") {
			continue
		}
		if !strings.HasPrefix(name, "qwdtt-") {
			continue
		}
		profile := strings.TrimSuffix(name, ".pid")
		profile = strings.TrimPrefix(profile, "qwdtt-")
		if profile == "" {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(readPidFile(daemon.PidFilePath(profile))))
		if err != nil {
			continue
		}
		if !isProcessAlive(pid) {
			continue
		}
		running[profile] = &ProfileDetail{
			Mode:      "tun",
			SocksPort: 0,
			PID:       pid,
		}
		// Ask the daemon for its real mode and SOCKS5 port (socks/raw).
		if d := queryDaemonStatus(daemon.SocketPath(profile), 2*time.Second); d != nil {
			running[profile] = &ProfileDetail{
				Mode:      d.Mode,
				SocksPort: d.SocksPort,
				PID:       pid,
			}
		}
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
