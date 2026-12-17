package config

import (
	"strings"
	"testing"
)

func TestOverrideWGMTU(t *testing.T) {
	conf := "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = def\n"

	// Override вставляется после [Interface].
	got := overrideWGMTU(conf, 1400)
	if !strings.Contains(got, "[Interface]\nMTU = 1400\n") {
		t.Errorf("insert: got %q", got)
	}

	// Override заменяет серверный MTU.
	withMTU := "[Interface]\nMTU = 1100\nPrivateKey = abc\n"
	if got := overrideWGMTU(withMTU, 1500); !strings.Contains(got, "MTU = 1500") || strings.Contains(got, "1100") {
		t.Errorf("replace: got %q", got)
	}

	// MTU вне [Interface] не трогаем (и не считаем применённым).
	peerMTU := "[Interface]\nPrivateKey = abc\n\n[Peer]\nMTU = 1100\n"
	if got := overrideWGMTU(peerMTU, 1400); !strings.Contains(got, "[Interface]\nMTU = 1400") || !strings.Contains(got, "[Peer]\nMTU = 1100") {
		t.Errorf("peer MTU untouched: got %q", got)
	}

	// Авто-режим (mtu <= 0) конфиг не меняет.
	if got := overrideWGMTU(withMTU, 0); got != withMTU {
		t.Errorf("auto unchanged: got %q", got)
	}
}

func TestBuildGoClientArgsNoMTUFlag(t *testing.T) {
	cfg := Config{Mode: "tun", PeerAddr: "1.2.3.4:56000", Password: "x", DeviceID: "id", Workers: 9, MTU: 1400, VkAuthMode: "teams", CaptchaMode: "auto", DNS: "yandex", Transport: "udp", ObfsMode: "audio", Listen: "127.0.0.1:9000"}
	for _, a := range buildGoClientArgs(cfg) {
		if a == "-mtu" {
			t.Fatalf("-mtu must not be passed to child (child has no such flag): %v", buildGoClientArgs(cfg))
		}
	}
}
