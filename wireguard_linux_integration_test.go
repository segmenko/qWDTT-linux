//go:build linux

package main

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestDefaultGateways(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for netlink route list")
	}

	gw4, gw6 := defaultGateways()
	if gw4 == nil && gw6 == nil {
		t.Skip("no default gateways found on this host")
	}
	if gw4 != nil && gw4.To4() == nil {
		t.Errorf("gw4 is not IPv4: %s", gw4.String())
	}
	if gw6 != nil && gw6.To4() != nil {
		t.Errorf("gw6 is not IPv6: %s", gw6.String())
	}
}

func routeExists(dst *net.IPNet) bool {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return false
	}
	for _, r := range routes {
		if r.Dst != nil && r.Dst.IP.Equal(dst.IP) {
			ones, bits := r.Dst.Mask.Size()
			dstOnes, dstBits := dst.Mask.Size()
			if ones == dstOnes && bits == dstBits {
				return true
			}
		}
	}
	return false
}

func TestAddKernelBypassRoutes_IPv4_IPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for netlink route operations")
	}

	gw4, gw6 := defaultGateways()
	if gw4 == nil && gw6 == nil {
		t.Skip("no default gateways found on this host")
	}

	domains := []string{"1.1.1.1", "2001:4860:4860::8888"}
	routes := addKernelBypassRoutes(domains, gw4, gw6)

	// Verify each route exists
	for _, r := range routes {
		_, dst, _ := net.ParseCIDR(r)
		if !routeExists(dst) {
			t.Errorf("route %s was not added", r)
		}
	}

	// Clean up
	clearKernelBypassRoutes()

	// Verify routes are removed
	for _, r := range routes {
		_, dst, _ := net.ParseCIDR(r)
		if routeExists(dst) {
			t.Errorf("route %s still exists after clearKernelBypassRoutes", r)
		}
	}
}

func TestTeardownTunnelRoutes_IPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for netlink route operations")
	}

	// Find a real interface to attach routes to (needed by netlink.RouteAdd).
	// Must be able to bring it up (skip RF-killed/down interfaces like wlan0).
	var linkIdx int
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatalf("LinkList: %v", err)
	}
	for _, l := range links {
		name := l.Attrs().Name
		if name == "lo" || name == "wg-qwdtt" || name == "raw-qwdtt" || name == "rawqwdtt4" || name == "rawqwdtt6" {
			continue
		}
		if err := netlink.LinkSetUp(l); err == nil {
			linkIdx = l.Attrs().Index
			break
		}
	}
	if linkIdx == 0 {
		t.Skip("no bring-up-able non-loopback interface available for route test")
	}

	link, err := netlink.LinkByIndex(linkIdx)
	if err != nil {
		t.Fatalf("LinkByIndex(%d): %v", linkIdx, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", link.Attrs().Name, err)
	}

	// Manually add IPv6 /1 routes
	for _, cidr := range []string{"::/1", "8000::/1"} {
		_, dst, _ := net.ParseCIDR(cidr)
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkIdx, Dst: dst}); err != nil && !os.IsExist(err) {
			t.Fatalf("RouteAdd(%s): %v", cidr, err)
		}
	}

	// Teardown should remove them
	teardownTunnelRoutes()

	for _, cidr := range []string{"::/1", "8000::/1"} {
		_, dst, _ := net.ParseCIDR(cidr)
		if routeExists(dst) {
			t.Errorf("route %s still exists after teardownTunnelRoutes", cidr)
		}
	}
}
