//go:build linux

package raw

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const RawIfaceName = "raw-qwdtt"

const (
	nftTableName = "wdtt_raw"
	nftChainName = "output_mss"
)

var rawNetworking struct {
	mu     sync.Mutex
	iface  string
	addr   string
	routes []string
	mssSet bool
}

const (
	tunBusyRetries  = 25
	tunBusyInterval = 200 * time.Millisecond
)

// CreateRawTUN создаёт TUN-устройство, с ограниченным retry на EBUSY:
// предыдущий go_client может ещё освобождать устройство при переключении.
func CreateRawTUN(name string) (*os.File, error) {
	return createRawTUNRetry(name, tunBusyRetries, tunBusyInterval, tryCreateRawTUN)
}

// SetRawTUNDown гарантирует, что созданный интерфейс остаётся опущенным
// (down) до применения полного конфига в SetupRawTUN: создание устройства
// не должно поднимать его само по себе.
func SetRawTUNDown(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", name, err)
	}
	if err := netlink.LinkSetDown(link); err != nil {
		return fmt.Errorf("link set down %s: %w", name, err)
	}
	return nil
}

// SetRawTUNMTU выставляет MTU на уже созданном TUN-интерфейсе. Нужно для
// момента создания интерфейса — до получения конфига (RAWCONF): TUNSETIFF
// не умеет задавать MTU, поэтому MTU флага применяется сразу после создания
// устройства, а не только при последующем SetupRawTUN. mtu <= 0 — no-op.
func SetRawTUNMTU(name string, mtu int) error {
	if mtu <= 0 {
		return nil
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", name, err)
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return fmt.Errorf("mtu %d: %w", mtu, err)
	}
	return nil
}

func createRawTUNRetry(name string, attempts int, interval time.Duration, once func(string) (*os.File, error)) (*os.File, error) {
	var err error
	for i := 0; i < attempts; i++ {
		var f *os.File
		f, err = once(name)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, unix.EBUSY) {
			return nil, err
		}
		if i == attempts-1 {
			break
		}
		time.Sleep(interval)
	}
	return nil, fmt.Errorf("%w (устройство занято: возможно, остался go_client от прошлого демона — проверьте pgrep -af __GO_CLIENT_CHILD__)", err)
}

func tryCreateRawTUN(name string) (*os.File, error) {
	nfd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("NewIfreq: %w", err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(nfd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}

	if err := unix.SetNonblock(nfd, false); err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("SetNonblock: %w", err)
	}

	f := os.NewFile(uintptr(nfd), "/dev/net/tun")
	rawNetworking.mu.Lock()
	rawNetworking.iface = name
	rawNetworking.routes = nil
	rawNetworking.addr = ""
	rawNetworking.mssSet = false
	rawNetworking.mu.Unlock()
	return f, nil
}

func SetupRawTUN(name, addr string, mtu int) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("некорректный raw IP %q", addr)
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", name, err)
	}

	if mtu > 0 {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}

	var mask net.IPMask
	if ip.To4() != nil {
		mask = net.CIDRMask(32, 32)
	} else {
		mask = net.CIDRMask(128, 128)
	}
	// Интерфейс мог остаться от предыдущего нечисто остановленного демона:
	// адрес с тем же IP оставляем, прочие адреса на нашем TUN сносим, чтобы
	// AddrAdd ниже не падал на EEXIST.
	family := unix.AF_INET
	if ip.To4() == nil {
		family = unix.AF_INET6
	}
	if existing, lerr := netlink.AddrList(link, family); lerr == nil {
		for _, a := range existing {
			if a.IPNet != nil && !a.IPNet.IP.Equal(ip) {
				addr := a
				_ = netlink.AddrDel(link, &addr)
			}
		}
	}
	ipnet := &net.IPNet{IP: ip, Mask: mask}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet}); err != nil && !os.IsExist(err) {
		return fmt.Errorf("addr add %s: %w", addr, err)
	}

	// Поднимаем только теперь: MTU и адрес уже применены на созданном (down)
	// интерфейсе, а маршруты через устройство требуют интерфейс UP —
	// на down ядро отвечает ENETDOWN ("network is down") на RouteAdd.
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("link set up: %w", err)
	}

	idx := link.Attrs().Index
	var added []string
	if ip.To4() != nil {
		for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_, dst, perr := net.ParseCIDR(cidr)
			if perr != nil {
				continue
			}
			r := &netlink.Route{LinkIndex: idx, Dst: dst}
			if err := netlink.RouteAdd(r); err != nil && !os.IsExist(err) {
				return fmt.Errorf("route add %s: %w", cidr, err)
			}
			added = append(added, cidr)
		}
		// Туннель v4-only: IPv6 не возим. Без blackhole приложения уходят
		// в физический RA-default ::/0, который в ряде сетей мёртв, и
		// висят до таймаута. unreachable даёт мгновенный отказ и быстрый
		// fallback на v4; более специфичные маршруты (connected, ::1,
		// bypass /128) при этом не страдают.
		for _, cidr := range []string{"::/1", "8000::/1"} {
			_, dst, perr := net.ParseCIDR(cidr)
			if perr != nil {
				continue
			}
			r := &netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE}
			if err := netlink.RouteAdd(r); err != nil && !os.IsExist(err) {
				return fmt.Errorf("route add %s unreachable: %w", cidr, err)
			}
			added = append(added, cidr)
		}
	} else {
		for _, cidr := range []string{"::/1", "8000::/1"} {
			_, dst, perr := net.ParseCIDR(cidr)
			if perr != nil {
				continue
			}
			r := &netlink.Route{LinkIndex: idx, Dst: dst}
			if err := netlink.RouteAdd(r); err != nil && !os.IsExist(err) {
				return fmt.Errorf("route add %s: %w", cidr, err)
			}
			added = append(added, cidr)
		}
	}

	if err := setupRawMSSClampingNFT(name); err != nil {
		if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "no such file or directory") {
			return fmt.Errorf("mss clamp: %w", err)
		}
		log.Printf("[CORE] Raw TUN %s: nftables MSS clamping unavailable", name)
	}

	rawNetworking.mu.Lock()
	rawNetworking.addr = addr
	rawNetworking.routes = added
	rawNetworking.mssSet = true
	rawNetworking.mu.Unlock()

	log.Printf("[CORE] Raw TUN %s: ip=%s mtu=%d routes=%v", name, addr, mtu, added)
	return nil
}

func TeardownRawTUN() error {
	rawNetworking.mu.Lock()
	name := rawNetworking.iface
	addr := rawNetworking.addr
	routes := rawNetworking.routes
	mssSet := rawNetworking.mssSet
	rawNetworking.iface = ""
	rawNetworking.addr = ""
	rawNetworking.routes = nil
	rawNetworking.mssSet = false
	rawNetworking.mu.Unlock()

	if name == "" {
		return nil
	}

	if mssSet {
		teardownRawMSSClampingNFT()
	}

	link, err := netlink.LinkByName(name)
	if err != nil || link == nil {
		return nil
	}
	idx := link.Attrs().Index
	for _, cidr := range routes {
		if _, dst, perr := net.ParseCIDR(cidr); perr == nil {
			_ = netlink.RouteDel(&netlink.Route{LinkIndex: idx, Dst: dst})
			if dst.IP.To4() == nil {
				// Blackhole-маршруты (unreachable) не привязаны к
				// интерфейсу и LinkDel их не сносит.
				_ = netlink.RouteDel(&netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE})
			}
		}
	}
	if addr != "" {
		if ip := net.ParseIP(addr); ip != nil {
			var mask net.IPMask
			if ip.To4() != nil {
				mask = net.CIDRMask(32, 32)
			} else {
				mask = net.CIDRMask(128, 128)
			}
			ipnet := &net.IPNet{IP: ip, Mask: mask}
			_ = netlink.AddrDel(link, &netlink.Addr{IPNet: ipnet})
		}
	}
	_ = netlink.LinkDel(link)
	log.Printf("[CORE] Raw TUN %s удалён", name)
	return nil
}

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n+"\x00")
	return b
}

const nftTableNameV6 = "wdtt_raw6"

// mssClampingExpr возвращает выражения правила MSS clamp для заданного интерфейса.
//
// Эквивалент nftables:
//
//	nft add rule ip wdtt_raw output_mss oifname <iface> tcp flags syn / syn,rst \
//	    tcp option maxseg size set rt mtu
//
// В ядре (nft_exthdr.c, case TCPOPT_MSS) при выполнении exthdr-set для опции
// MSS автоматически применяется min(current_mss, new_value): запись происходит
// только если новое значение меньше текущего. Поэтому min() в userspace не нужен.
func mssClampingExpr(iface string) []expr.Any {
	return []expr.Any{
		// Match: output interface == iface
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(iface)},

		// Match: L4 protocol == TCP
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},

		// Match: TCP flags & (SYN|RST) == SYN — только чистые SYN пакеты
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x06}, Xor: []byte{0x00}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x02}},

		// Action: установить TCP опцию 2 (MSS) из маршрута rt tcpmss.
		&expr.Rt{Register: 1, Key: expr.RtTCPMSS},
		&expr.Exthdr{
			SourceRegister: 1,
			Type:           2, // TCPOPT_MSS
			Offset:         2, // пропустить kind(1) + len(1)
			Len:            2,
			Op:             expr.ExthdrOpTcpopt,
		},
	}
}

// addMSSClampingTable создаёт таблицу, цепочку и правило MSS clamp для одной
// адресной семьи в рамках уже открытого nftables соединения.
func addMSSClampingTable(c *nftables.Conn, iface string, family nftables.TableFamily, tableName string) {
	table := c.AddTable(&nftables.Table{
		Family: family,
		Name:   tableName,
	})

	chain := c.AddChain(&nftables.Chain{
		Name:     nftChainName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityMangle,
	})

	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: mssClampingExpr(iface),
	})
}

func setupRawMSSClampingNFT(iface string) error {
	// Фаза 1: очистка — удаляем таблицы, если они остались от предыдущего процесса
	// (например, после аварийного завершения). ENOENT (таблица не существует) здесь
	// ожидаем и игнорируется. DelTable выполняется в отдельном Flush(), иначе ENOENT
	// от него прерывает весь batch и AddTable никогда не выполняется.
	cleanup := &nftables.Conn{}
	for _, fam := range []struct {
		family nftables.TableFamily
		name   string
	}{
		{nftables.TableFamilyIPv4, nftTableName},
		{nftables.TableFamilyIPv6, nftTableNameV6},
	} {
		cleanup.DelTable(&nftables.Table{
			Family: fam.family,
			Name:   fam.name,
		})
	}
	if err := cleanup.Flush(); err != nil {
		if !errors.Is(err, os.ErrNotExist) &&
			!strings.Contains(err.Error(), "no such file or directory") {
			return fmt.Errorf("nft flush (cleanup): %w", err)
		}
	}

	// Фаза 2: создание таблиц, цепочек и правил для IPv4 и IPv6 в одном batch.
	c := &nftables.Conn{}
	addMSSClampingTable(c, iface, nftables.TableFamilyIPv4, nftTableName)
	addMSSClampingTable(c, iface, nftables.TableFamilyIPv6, nftTableNameV6)

	if err := c.Flush(); err != nil {
		return fmt.Errorf("nft flush: %w", err)
	}
	log.Printf("[CORE] nftables MSS clamping rules applied for %s (ipv4+ipv6)", iface)
	return nil
}

func teardownRawMSSClampingNFT() {
	c := &nftables.Conn{}
	for _, fam := range []struct {
		family nftables.TableFamily
		name   string
	}{
		{nftables.TableFamilyIPv4, nftTableName},
		{nftables.TableFamilyIPv6, nftTableNameV6},
	} {
		c.DelTable(&nftables.Table{
			Family: fam.family,
			Name:   fam.name,
		})
	}
	if err := c.Flush(); err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no such file or directory") {
			log.Printf("[CORE] nft teardown: table already gone (ok)")
		} else {
			log.Printf("[CORE] nft teardown: %v", err)
		}
	}
}

