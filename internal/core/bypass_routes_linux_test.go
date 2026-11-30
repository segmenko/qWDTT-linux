package core

import (
	"net"
	"testing"
)

func TestParseRouteDst(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string // expected CIDR string (e.g. "10.0.0.1/32")
		ok    bool
	}{
		{"bare IPv4", "10.0.0.1", "10.0.0.1/32", true},
		{"CIDR IPv4", "10.0.0.0/24", "10.0.0.0/24", true},
		{"bare IPv6", "2001:db8::1", "2001:db8::1/128", true},
		{"CIDR IPv6", "2001:db8::/32", "2001:db8::/32", true},
		{"IPv6 loopback", "::1", "::1/128", true},
		{"invalid", "not-an-ip", "", false},
		{"empty", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ipnet, gotOK := parseRouteDst(tt.input)
			if gotOK != tt.ok {
				t.Errorf("parseRouteDst(%q) ok = %v, want %v", tt.input, gotOK, tt.ok)
				return
			}
			if !tt.ok {
				return
			}
			if ipnet.String() != tt.want {
				t.Errorf("parseRouteDst(%q) = %q, want %q", tt.input, ipnet.String(), tt.want)
			}
			// Verify Contains works for the IP itself
			ip := net.ParseIP(tt.input)
			if ip != nil && !ipnet.Contains(ip) {
				t.Errorf("parseRouteDst(%q) IPNet %q does not contain %q", tt.input, ipnet.String(), ip.String())
			}
			// Verify mask family based on the IPNet's address
			if ipnet.IP.To4() != nil {
				_, bits := ipnet.Mask.Size()
				if bits != 32 {
					t.Errorf("IPv4 mask bits = %d, want 32", bits)
				}
			} else {
				_, bits := ipnet.Mask.Size()
				if bits != 128 {
					t.Errorf("IPv6 mask bits = %d, want 128", bits)
				}
			}
		})
	}
}

func TestParseRouteDst_Contains(t *testing.T) {
	// Bare IPv6 should be /128, so only that exact IP matches
	ipnet, ok := parseRouteDst("2001:db8::1")
	if !ok {
		t.Fatal("parseRouteDst failed")
	}
	if !ipnet.Contains(net.ParseIP("2001:db8::1")) {
		t.Error("/128 should contain its own IP")
	}
	if ipnet.Contains(net.ParseIP("2001:db8::2")) {
		t.Error("/128 should not contain a different IPv6")
	}

	// Bare IPv4 should be /32
	ipnet4, ok := parseRouteDst("10.0.0.1")
	if !ok {
		t.Fatal("parseRouteDst failed")
	}
	if !ipnet4.Contains(net.ParseIP("10.0.0.1")) {
		t.Error("/32 should contain its own IP")
	}
	if ipnet4.Contains(net.ParseIP("10.0.0.2")) {
		t.Error("/32 should not contain a different IPv4")
	}
}
