//go:build linux

package core

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestRawTUN_IPv4_IPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for TUN interface creation")
	}

	tests := []struct {
		name  string
		iface string
		addr  string
		// expected routes after setup
		wantRoutes []string
		// expected mask bits
		wantMaskBits int
	}{
		{
			name:      "IPv4",
			iface:     "rawqwdtt4",
			addr:      "10.0.0.1",
			wantRoutes: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantMaskBits: 32,
		},
		{
			name:      "IPv6",
			iface:     "rawqwdtt6",
			addr:      "2001:db8::1",
			wantRoutes: []string{"::/1", "8000::/1"},
			wantMaskBits: 128,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clean up any leftover interface
			_ = teardownRawTUN()

			fd, err := createRawTUN(tt.iface)
			if err != nil {
				t.Fatalf("createRawTUN(%s): %v", tt.iface, err)
			}
			defer fd.Close()

			if err := setupRawTUN(tt.iface, tt.addr, 1280); err != nil {
				t.Fatalf("setupRawTUN(%s, %s): %v", tt.iface, tt.addr, err)
			}

			// Verify address is assigned with correct mask
			link, err := netlink.LinkByName(tt.iface)
			if err != nil {
				t.Fatalf("LinkByName(%s): %v", tt.iface, err)
			}
			addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
			if err != nil {
				t.Fatalf("AddrList(%s): %v", tt.iface, err)
			}
			found := false
			for _, a := range addrs {
				if a.IPNet.IP.String() == tt.addr {
					_, bits := a.IPNet.Mask.Size()
					if bits != tt.wantMaskBits {
						t.Errorf("addr mask bits = %d, want %d", bits, tt.wantMaskBits)
					}
					found = true
					break
				}
			}
			if !found {
				t.Errorf("address %s not found on interface %s", tt.addr, tt.iface)
			}

			// Verify full-tunnel routes exist via `ip route show dev <iface>`
			for _, wantRoute := range tt.wantRoutes {
				args := []string{"route", "show", "dev", tt.iface}
				if strings.Contains(wantRoute, ":") {
					args = append([]string{"-6"}, args...)
				}
				out, err := exec.Command("ip", args...).Output()
				if err != nil {
					t.Fatalf("ip %s: %v", strings.Join(args, " "), err)
				}
				if !strings.Contains(string(out), wantRoute) {
					t.Errorf("route %s via %s not found in:\n%s", wantRoute, tt.iface, string(out))
				}
			}

			// Teardown
			if err := teardownRawTUN(); err != nil {
				t.Errorf("teardownRawTUN: %v", err)
			}

			// Verify interface is gone
			if _, err := netlink.LinkByName(tt.iface); err == nil {
				t.Errorf("interface %s still exists after teardown", tt.iface)
			}
		})
	}
}

func TestRawTUN_TeardownIdempotent(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for TUN interface creation")
	}

	// Calling teardown without setup should not error
	if err := teardownRawTUN(); err != nil {
		t.Errorf("teardownRawTUN on empty state: %v", err)
	}
}

func TestMSSClampingNFT_IPv4_IPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for nftables")
	}

	iface := "rawqwdttnft"

	// Create a dummy interface for nftables to reference
	fd, err := createRawTUN(iface)
	if err != nil {
		t.Fatalf("createRawTUN: %v", err)
	}
	defer fd.Close()
	if err := setupRawTUN(iface, "10.0.0.1", 1280); err != nil {
		t.Fatalf("setupRawTUN: %v", err)
	}
	defer teardownRawTUN()

	// Apply MSS clamping (creates both IPv4 and IPv6 tables)
	if err := setupRawMSSClampingNFT(iface); err != nil {
		t.Fatalf("setupRawMSSClampingNFT: %v", err)
	}

	// Teardown both tables
	teardownRawMSSClampingNFT()

	// Idempotent teardown
	teardownRawMSSClampingNFT()
}
