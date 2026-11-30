package main

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestToCIDRRoute(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"bare IPv4", "10.0.0.1", "10.0.0.1/32"},
		{"bare IPv6", "2001:db8::1", "2001:db8::1/128"},
		{"IPv6 loopback", "::1", "::1/128"},
		{"CIDR IPv4", "10.0.0.0/24", "10.0.0.0/24"},
		{"CIDR IPv6", "2001:db8::/32", "2001:db8::/32"},
		{"IPv4 default", "0.0.0.0/0", "0.0.0.0/0"},
		{"IPv6 default", "::/0", "::/0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := toCIDRRoute(tt.input); got != tt.want {
				t.Errorf("toCIDRRoute(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseIPNet(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantIP  string
		wantBits int
		wantErr bool
	}{
		{"bare IPv4", "10.0.0.1", "10.0.0.1", 32, false},
		{"bare IPv6", "2001:db8::1", "2001:db8::1", 128, false},
		{"IPv6 loopback", "::1", "::1", 128, false},
		{"CIDR IPv4", "10.0.0.0/24", "10.0.0.0", 24, false},
		{"CIDR IPv6", "2001:db8::/32", "2001:db8::", 32, false},
		{"invalid", "not-an-ip", "", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ipnet, err := parseIPNet(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("parseIPNet(%q) expected error, got nil", tt.input)
				}
				return
			}
			if err != nil {
				t.Errorf("parseIPNet(%q) unexpected error: %v", tt.input, err)
				return
			}
			if ipnet.IP.String() != tt.wantIP {
				t.Errorf("parseIPNet(%q) IP = %q, want %q", tt.input, ipnet.IP.String(), tt.wantIP)
			}
			ones, _ := ipnet.Mask.Size()
			if ones != tt.wantBits {
				t.Errorf("parseIPNet(%q) mask prefix = %d, want %d", tt.input, ones, tt.wantBits)
			}
		})
	}
}

func TestIsDefaultRoute(t *testing.T) {
	tests := []struct {
		name  string
		dst   string
		want  bool
	}{
		{"IPv4 default", "0.0.0.0/0", true},
		{"IPv6 default", "::/0", true},
		{"specific IPv4", "10.0.0.0/8", false},
		{"specific IPv6", "2001:db8::/32", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ipnet, err := net.ParseCIDR(tt.dst)
			if err != nil {
				t.Fatalf("ParseCIDR(%q): %v", tt.dst, err)
			}
			r := &netlink.Route{Dst: ipnet}
			if got := isDefaultRoute(r); got != tt.want {
				t.Errorf("isDefaultRoute(%q) = %v, want %v", tt.dst, got, tt.want)
			}
		})
	}
}
