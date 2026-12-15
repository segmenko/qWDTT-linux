//go:build linux

package connect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/qwdtt/qwdtt/internal/config"
)

func TestPinProfileFirst(t *testing.T) {
	got, ok := pinProfileFirst([]string{"a", "b", "c"}, "c")
	if !ok || !reflect.DeepEqual(got, []string{"c", "a", "b"}) {
		t.Fatalf("pinProfileFirst(c) = %v, %v; want [c a b], true", got, ok)
	}

	got, ok = pinProfileFirst([]string{"a", "b"}, "missing")
	if ok || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("pinProfileFirst(missing) = %v, %v; want [a b], false", got, ok)
	}

	if got, ok := pinProfileFirst(nil, "a"); ok || len(got) != 0 {
		t.Fatalf("pinProfileFirst(nil) = %v, %v; want empty, false", got, ok)
	}
}

func TestBuildAutoswitchProfiles(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfgDir := config.ConfigDir()
	profilesDir := filepath.Join(cfgDir, "profiles")
	if err := os.MkdirAll(profilesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(profilesDir, name+".json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("high", `{"peer":"1.2.3.4:1","password":"x","priority":100}`)
	write("mid", `{"peer":"1.2.3.4:1","password":"x","priority":50}`)
	write("low", `{"peer":"1.2.3.4:1","password":"x","priority":1}`)

	// low отключён
	if err := os.WriteFile(filepath.Join(cfgDir, "status.json"), []byte(`{"low":false}`), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		start string
		want  []string
	}{
		{"no start: enabled by priority", "", []string{"high", "mid"}},
		{"disabled start pinned first", "low", []string{"low", "high", "mid"}},
		{"enabled start already first", "high", []string{"high", "mid"}},
		{"enabled start pinned", "mid", []string{"mid", "high"}},
		{"missing start ignored", "ghost", []string{"high", "mid"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := buildAutoswitchProfiles(tc.start, "tun"); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("buildAutoswitchProfiles(%q) = %v, want %v", tc.start, got, tc.want)
			}
		})
	}
}

func TestShortDeviceID(t *testing.T) {
	if got := shortDeviceID("0123456789abcdef"); got != "01234567" {
		t.Fatalf("long: %q, want 01234567", got)
	}
	if got := shortDeviceID("abc"); got != "abc" {
		t.Fatalf("short: %q, want abc", got)
	}
	if got := shortDeviceID(""); got != "" {
		t.Fatalf("empty: %q, want empty", got)
	}
}

func TestWaitAttemptPause(t *testing.T) {
	never := make(chan struct{})

	if !waitAttemptPause(never, 10*time.Millisecond) {
		t.Fatal("elapsed pause: want true")
	}

	stop := make(chan struct{})
	close(stop)
	start := time.Now()
	if waitAttemptPause(stop, time.Hour) {
		t.Fatal("stopped pause: want false")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("stopped pause took %v, want immediate", time.Since(start))
	}
}

func TestWaitForRawConf(t *testing.T) {
	never := make(chan struct{})
	defer close(never)

	// Уже готов.
	if !waitForRawConf(never, never, func() string { return "RAWCONF:10.0.0.2|1.1.1.1|1300" }) {
		t.Fatal("ready immediately: want true")
	}

	// Готов после нескольких опросов.
	calls := 0
	readyLater := func() string {
		calls++
		if calls >= 3 {
			return "RAWCONF:10.0.0.2|1.1.1.1|1300"
		}
		return ""
	}
	if !waitForRawConf(never, never, readyLater) {
		t.Fatal("ready later: want true")
	}

	// Конец попытки прерывает ожидание.
	done := make(chan struct{})
	close(done)
	if waitForRawConf(done, never, func() string { return "" }) {
		t.Fatal("attemptDone closed: want false")
	}

	// Остановка демона прерывает ожидание.
	stop := make(chan struct{})
	close(stop)
	if waitForRawConf(never, stop, func() string { return "" }) {
		t.Fatal("stopCh closed: want false")
	}
}
