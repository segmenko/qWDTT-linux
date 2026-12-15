//go:build linux

package profile

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/qwdtt/qwdtt/internal/config"
)

func writeProfileFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setupProfileDir(t *testing.T) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfgDir := config.ConfigDir()
	return filepath.Join(cfgDir, "profiles")
}

func TestListEnabledByPriority(t *testing.T) {
	profilesDir := setupProfileDir(t)
	writeProfileFile(t, profilesDir, "zeta", `{"peer":"1.2.3.4:1","password":"x","priority":100}`)
	writeProfileFile(t, profilesDir, "alpha", `{"peer":"1.2.3.4:1","password":"x","priority":10}`)
	writeProfileFile(t, profilesDir, "beta", `{"peer":"1.2.3.4:1","password":"x","priority":10}`)
	writeProfileFile(t, profilesDir, "gamma", `{"peer":"1.2.3.4:1","password":"x"}`)
	writeProfileFile(t, profilesDir, "broken", `{oops`)
	writeProfileFile(t, profilesDir, "nopeer", `{"password":"x","priority":99}`)
	writeProfileFile(t, profilesDir, "nopass", `{"peer":"1.2.3.4:1","priority":98}`)

	// alpha отключён
	statusPath := filepath.Join(filepath.Dir(profilesDir), "status.json")
	if err := os.WriteFile(statusPath, []byte(`{"alpha":false}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// broken (не парсится), nopeer и nopass исключаются: очередь autoswitch
	// содержит только загружаемые профили, как и ls.
	got := ListEnabledByPriority()
	want := []string{"zeta", "beta", "gamma"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListEnabledByPriority() = %v, want %v", got, want)
	}
}

func TestExpandProfileMasks(t *testing.T) {
	profilesDir := setupProfileDir(t)
	for _, n := range []string{"aa", "ab", "ba"} {
		writeProfileFile(t, profilesDir, n, `{"peer":"1.2.3.4:1","password":"x"}`)
	}
	writeProfileFile(t, profilesDir, "broken", `{oops`)
	roDir := filepath.Join(filepath.Dir(profilesDir), "ro-profiles")
	writeProfileFile(t, roDir, "ro-z", `{"peer":"1.2.3.4:1","password":"x"}`)

	expanded, unmatched := ExpandProfileMasks([]string{"a*", "*a", "aa", "zz*", "wdtt://x", "[ab]?"})
	want := []string{"aa", "ab", "ba", "wdtt://x"}
	if !reflect.DeepEqual(expanded, want) {
		t.Fatalf("expanded = %v, want %v", expanded, want)
	}
	if !reflect.DeepEqual(unmatched, []string{"zz*"}) {
		t.Fatalf("unmatched = %v, want [zz*]", unmatched)
	}

	// Синтаксически битый паттерн трактуется как буквальное имя.
	expanded, unmatched = ExpandProfileMasks([]string{"[ab"})
	if !reflect.DeepEqual(expanded, []string{"[ab"}) || len(unmatched) != 0 {
		t.Fatalf("bad pattern: expanded=%v unmatched=%v, want literal", expanded, unmatched)
	}
}

func TestNamesInGroup(t *testing.T) {
	profilesDir := setupProfileDir(t)
	writeProfileFile(t, profilesDir, "g1", `{"peer":"1.2.3.4:1","password":"x","groups":["work","x"]}`)
	writeProfileFile(t, profilesDir, "g2", `{"peer":"1.2.3.4:1","password":"x","groups":["other"]}`)
	writeProfileFile(t, profilesDir, "broken", `{oops`)

	if got := NamesInGroup("work"); !reflect.DeepEqual(got, []string{"g1"}) {
		t.Fatalf("NamesInGroup(work) = %v, want [g1]", got)
	}
	if got := NamesInGroup("missing"); len(got) != 0 {
		t.Fatalf("NamesInGroup(missing) = %v, want empty", got)
	}
}

func TestListEnabledByPriorityAllDisabled(t *testing.T) {
	profilesDir := setupProfileDir(t)
	writeProfileFile(t, profilesDir, "only", `{"peer":"1.2.3.4:1","password":"x","priority":5}`)

	statusPath := filepath.Join(filepath.Dir(profilesDir), "status.json")
	if err := os.WriteFile(statusPath, []byte(`{"only":false}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := ListEnabledByPriority(); len(got) != 0 {
		t.Fatalf("ListEnabledByPriority() = %v, want empty", got)
	}
}
