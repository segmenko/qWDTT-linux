package goclient

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustCIDR(t *testing.T, s string) net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return *n
}

func TestWGConfigHasIPv6(t *testing.T) {
	v4Only := wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{mustCIDR(t, "0.0.0.0/0")},
	}}}
	v6Allowed := wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{mustCIDR(t, "0.0.0.0/0"), mustCIDR(t, "::/0")},
	}}}

	tests := []struct {
		name string
		addr string
		cfg  wgtypes.Config
		want bool
	}{
		{"v4 address only", "10.70.0.2/32", wgtypes.Config{}, false},
		{"v4 address, v4 allowed", "10.70.0.2/32", v4Only, false},
		{"v6 address", "fd00::2/128", wgtypes.Config{}, true},
		{"dual address", "10.70.0.2/32, fd00::2/128", v4Only, true},
		{"v4 address, v6 allowed", "10.70.0.2/32", v6Allowed, true},
		{"bare v6 address", "fd00::2", wgtypes.Config{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := wgConfigHasIPv6(tc.addr, tc.cfg); got != tc.want {
				t.Fatalf("wgConfigHasIPv6(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestTeardownRawLockedClosesFDWhenNotConfigured(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "rawtun-*")
	if err != nil {
		t.Fatal(err)
	}
	// rawConfigured=false: ребёнок так и не применил конфиг, но fd,
	// созданный в New(), обязан закрыться — иначе устройство занято
	// для следующего CreateRawTUN (TUNSETIFF busy).
	a := &Adapter{rawTunFD: f, rawConfigured: false}
	a.teardownRawLocked()
	if a.rawTunFD != nil {
		t.Fatal("rawTunFD not cleared")
	}
	if err := f.Close(); err == nil {
		t.Fatal("fd was not closed by teardownRawLocked")
	}
}

func TestChildWorkDir(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", base)

	want := filepath.Join(base, "qwdtt")
	got := childWorkDir()
	if got != want {
		t.Fatalf("childWorkDir() = %q, want %q", got, want)
	}
	st, err := os.Stat(got)
	if err != nil || !st.IsDir() {
		t.Fatalf("childWorkDir() %q not a directory: %v", got, err)
	}
}
