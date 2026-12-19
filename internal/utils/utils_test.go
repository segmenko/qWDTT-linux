package utils

import "testing"

func TestParseWdttURLForms(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		ip       string
		port     string
		password string
		hashes   []string
		linkName string
	}{
		{
			name:     "full with hashes",
			raw:      "wdtt://1.2.3.4:56000:56001:0:secret:h1,h2#srv",
			ip:       "1.2.3.4",
			port:     "56000",
			password: "secret",
			hashes:   []string{"h1", "h2"},
			linkName: "srv",
		},
		{
			name:     "full without hashes",
			raw:      "wdtt://1.2.3.4:56000:0:0:secret#srv",
			ip:       "1.2.3.4",
			port:     "56000",
			password: "secret",
			linkName: "srv",
		},
		{
			name:     "short share form",
			raw:      "wdtt://1.2.3.4:56000:secret#srv",
			ip:       "1.2.3.4",
			port:     "56000",
			password: "secret",
			linkName: "srv",
		},
		{
			name:     "short with hashes",
			raw:      "wdtt://1.2.3.4:56000:secret:h1#srv",
			ip:       "1.2.3.4",
			port:     "56000",
			password: "secret",
			hashes:   []string{"h1"},
			linkName: "srv",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			link, err := ParseLink(tc.raw)
			if err != nil {
				t.Fatalf("ParseLink(%q): %v", tc.raw, err)
			}
			if link.IP != tc.ip || link.DTLSPort != tc.port || link.Password != tc.password || link.Name != tc.linkName {
				t.Errorf("got %+v, want ip=%s port=%s pass=%s name=%s", link, tc.ip, tc.port, tc.password, tc.linkName)
			}
			if len(link.Hashes) != len(tc.hashes) {
				t.Errorf("hashes: got %v, want %v", link.Hashes, tc.hashes)
			}
		})
	}
}

func TestParseQwdttConfigURLForms(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		hashes   []string
		linkName string
	}{
		{
			name:     "qwdtt with hashes",
			raw:      "qwdtt://config?name=srv&peer=1.2.3.4:56000&pass=secret&hashes=h1,h2",
			hashes:   []string{"h1", "h2"},
			linkName: "srv",
		},
		{
			name:     "qwdtt without hashes",
			raw:      "qwdtt://config?name=srv&peer=1.2.3.4:56000&pass=secret",
			linkName: "srv",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			link, err := ParseLink(tc.raw)
			if err != nil {
				t.Fatalf("ParseLink(%q): %v", tc.raw, err)
			}
			if link.IP != "1.2.3.4" || link.DTLSPort != "56000" || link.Password != "secret" || link.Name != tc.linkName {
				t.Errorf("got %+v, want ip=1.2.3.4 port=56000 pass=secret name=%s", link, tc.linkName)
			}
			if len(link.Hashes) != len(tc.hashes) {
				t.Errorf("hashes: got %v, want %v", link.Hashes, tc.hashes)
			}
		})
	}
}

func TestParseWdttURLTooShort(t *testing.T) {
	if _, err := ParseLink("wdtt://1.2.3.4:56000"); err == nil {
		t.Fatal("expected error for 2-field link")
	}
}
