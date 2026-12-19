package config

import (
	"strings"
	"testing"
)

func TestValidateForStartHashes(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr string // substring; empty means no error
	}{
		{"teams no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "teams"}, ""},
		{"Teams no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "Teams"}, ""},
		{"teams padded no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: " teams "}, ""},
		{"empty mode defaults to teams", Config{PeerAddr: "1.2.3.4:56000", Password: "x"}, ""},
		{"teams with hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "teams", Hashes: []string{"h"}}, ""},
		{"anonymous no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "anonymous"}, "Hashes are required"},
		{"account no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "account"}, "Hashes are required"},
		{"bogus no hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "bogus"}, "Hashes are required"},
		{"anonymous with hashes", Config{PeerAddr: "1.2.3.4:56000", Password: "x", VkAuthMode: "anonymous", Hashes: []string{"h1", "h2"}}, ""},
		{"teams no password", Config{PeerAddr: "1.2.3.4:56000", VkAuthMode: "teams"}, "Password is required"},
		{"teams no peer", Config{Password: "x", VkAuthMode: "teams"}, "PeerAddr is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Core{cfg: tc.cfg}
			err := c.validateForStart()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateForStart() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateForStart() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestBuildGoClientArgsTeamsNoHashes(t *testing.T) {
	cfg := Config{Mode: "tun", PeerAddr: "1.2.3.4:56000", Password: "x", DeviceID: "id", Workers: 9, VkAuthMode: "teams", CaptchaMode: "auto", DNS: "yandex", Transport: "udp", ObfsMode: "audio", Listen: "127.0.0.1:9000"}
	args := buildGoClientArgs(cfg)
	foundAuth := false
	for i, a := range args {
		if a == "-vk" {
			t.Fatalf("-vk must not be passed for teams without hashes: %v", args)
		}
		if a == "-vk-auth" && i+1 < len(args) && args[i+1] == "teams" {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("args must contain -vk-auth teams: %v", args)
	}

	cfg.VkAuthMode = "anonymous"
	cfg.Hashes = []string{"h1", "h2"}
	args = buildGoClientArgs(cfg)
	foundVk := false
	for i, a := range args {
		if a == "-vk" && i+1 < len(args) && args[i+1] == "h1,h2" {
			foundVk = true
		}
	}
	if !foundVk {
		t.Fatalf("args must contain -vk h1,h2 for anonymous with hashes: %v", args)
	}
}
