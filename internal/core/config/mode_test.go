package config

import "testing"

func TestNormalizeMode(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"tun", "tun", true},
		{"wg", "tun", true},
		{"wgtun", "tun", true},
		{"WG", "tun", true},
		{" WgTun ", "tun", true},
		{"raw", "raw", true},
		{"rawtun", "raw", true},
		{"RAW", "raw", true},
		{"socks", "socks", true},
		{"wgsocks", "socks", true},
		{"bogus", "bogus", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeMode(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("NormalizeMode(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNewNormalizesModeAlias(t *testing.T) {
	c, err := New(Config{
		Mode: "wgtun", PeerAddr: "127.0.0.1:56000", Password: "x",
		Hashes: []string{"h"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.cfg.Mode != "tun" {
		t.Fatalf("cfg.Mode = %q, want tun", c.cfg.Mode)
	}
}

func TestNewRejectsBogusMode(t *testing.T) {
	if _, err := New(Config{
		Mode: "bogus", PeerAddr: "127.0.0.1:56000", Password: "x",
		Hashes: []string{"h"},
	}); err == nil {
		t.Fatal("want error for bogus mode")
	}
}
