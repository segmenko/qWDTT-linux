package core

import (
	"strings"
	"testing"
)

func TestPatchWGConfigIPv6(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string // expected AllowedIPs values (must all be present)
	}{
		{
			name:  "ipv4 default",
			input: "[Interface]\nAddress = 10.0.0.1/24\nAllowedIPs = 0.0.0.0/0\n",
			want:  []string{"0.0.0.0/1", "128.0.0.0/1"},
		},
		{
			name:  "ipv6 default",
			input: "[Interface]\nAddress = ::1/128\nAllowedIPs = ::/0\n",
			want:  []string{"::/1", "8000::/1"},
		},
		{
			name:  "dual stack default",
			input: "[Interface]\nAllowedIPs = 0.0.0.0/0, ::/0\n",
			want:  []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"},
		},
		{
			name:  "reversed dual stack",
			input: "[Interface]\nAllowedIPs = ::/0, 0.0.0.0/0\n",
			want:  []string{"::/1", "8000::/1", "0.0.0.0/1", "128.0.0.0/1"},
		},
		{
			name:  "non-default ipv4 preserved",
			input: "[Interface]\nAllowedIPs = 10.0.0.0/8\n",
			want:  []string{"10.0.0.0/8"},
		},
		{
			name:  "non-default ipv6 preserved",
			input: "[Interface]\nAllowedIPs = 2001:db8::/32\n",
			want:  []string{"2001:db8::/32"},
		},
		{
			name:  "mixed default and specific",
			input: "[Interface]\nAllowedIPs = 0.0.0.0/0, 10.0.0.0/8, ::/0\n",
			want:  []string{"0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "::/1", "8000::/1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := patchWGConfig(tt.input, 1280)

			// Find the AllowedIPs line
			var found string
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "AllowedIPs") {
					found = line
					break
				}
			}
			if found == "" {
				t.Fatalf("no AllowedIPs line in output:\n%s", out)
			}

			// Extract values after "="
			parts := strings.SplitN(found, "=", 2)
			if len(parts) != 2 {
				t.Fatalf("invalid AllowedIPs line: %q", found)
			}
			ips := strings.TrimSpace(parts[1])

			// Check each wanted value is present
			for _, w := range tt.want {
				if !strings.Contains(ips, w) {
					t.Errorf("AllowedIPs %q does not contain %q", ips, w)
				}
			}
		})
	}
}
