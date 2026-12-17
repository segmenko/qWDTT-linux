package connect

import "testing"

func TestEffectiveRawMTU(t *testing.T) {
	cases := []struct {
		serverMTU int
		override  int
		want      int
	}{
		{1100, 0, 1100},   // авто: серверный
		{1100, 1400, 1400}, // override побеждает
		{1280, -1, 1280},   // отрицательный override = авто
		{0, 1400, 1400},    // override при отсутствующем серверном
	}
	for _, tc := range cases {
		if got := effectiveRawMTU(tc.serverMTU, tc.override); got != tc.want {
			t.Errorf("effectiveRawMTU(%d, %d) = %d, want %d", tc.serverMTU, tc.override, got, tc.want)
		}
	}
}
