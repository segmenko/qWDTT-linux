package net

import "testing"

func TestDomainMatchesSuffix(t *testing.T) {
	patterns := []string{"Example.COM", "*.yandex.ru", "1.2.3.0/24"}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.COM", true},
		{"www.example.com", true},
		{"a.b.example.com", true},
		{"example.com.", true},
		{"notexample.com", false},
		{"example.com.evil.com", false},
		{"yandex.ru", true},
		{"forms.yandex.ru", true},
		{"other.org", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := DomainMatches(patterns, tc.host); got != tc.want {
			t.Errorf("DomainMatches(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestNormalizeDomainPattern(t *testing.T) {
	cases := map[string]string{
		"*.Example.COM.": "example.com",
		"  vk.com. ":     "vk.com",
		"*":              "*",
		"":               "",
	}
	for in, want := range cases {
		if got := NormalizeDomainPattern(in); got != want {
			t.Errorf("NormalizeDomainPattern(%q) = %q, want %q", in, got, want)
		}
	}
}
