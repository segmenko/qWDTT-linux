package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/profile"
)

func TestCommands(t *testing.T) {
	// Verify basic command routing works.
	if err := run([]string{"help"}, io.Discard, io.Discard); err != nil {
		t.Fatalf("help error = %v", err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "v1.5.2") {
		t.Fatalf("version output = %q, want v1.5.2", out.String())
	}
}

func TestCommandHelp(t *testing.T) {
	cases := []struct {
		args  []string
		extra string
	}{
		{[]string{"help", "add"}, ""},
		{[]string{"help", "con"}, "-workers"},
		{[]string{"add", "help"}, ""},
		{[]string{"connect", "--help"}, "-socks-port"},
		{[]string{"list", "-h"}, "-no-ip"},
		{[]string{"bl", "help"}, "Commands:"},
		{[]string{"bl", "help", "add"}, "-r, --reload"},
		{[]string{"bl", "ls", "-h"}, "qwdtt bl list"},
		{[]string{"subscription", "help"}, "Commands:"},
		{[]string{"subscription", "help", "update"}, "-y, --yes"},
		{[]string{"subscription", "upd", "-h"}, "qwdtt subscription update"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		if err := run(tc.args, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		got := out.String()
		if !strings.Contains(got, "Usage:") || !strings.Contains(got, "Examples:") {
			t.Fatalf("%v: output = %q", tc.args, got)
		}
		if tc.extra != "" && !strings.Contains(got, tc.extra) {
			t.Fatalf("%v: output = %q, want %q", tc.args, got, tc.extra)
		}
	}
}

func TestCommandHelpUnknown(t *testing.T) {
	if err := run([]string{"help", "nope"}, io.Discard, io.Discard); err == nil {
		t.Fatal("want error for unknown help target")
	}
}

func TestCmdEditFlagValuesAreNotProfileNames(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	profilesDir := filepath.Join(config.ConfigDir(), "profiles")
	if err := os.MkdirAll(profilesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProfile := func() {
		body := `{"peer":"1.2.3.4:443","password":"x"}`
		if err := os.WriteFile(filepath.Join(profilesDir, "prof1.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Флаги перед именем: значение флага не должно попасть в список профилей.
	writeProfile()
	var out bytes.Buffer
	if err := cmdEdit([]string{"--priority", "50", "prof1"}, &out); err != nil {
		t.Fatalf("edit --priority 50 prof1: %v (stdout: %q)", err, out.String())
	}
	prof, err := profile.LoadProfile("prof1")
	if err != nil {
		t.Fatal(err)
	}
	if prof.Priority != 50 {
		t.Fatalf("priority = %d, want 50", prof.Priority)
	}

	// Флаги после имени: то же требование.
	writeProfile()
	out.Reset()
	if err := cmdEdit([]string{"prof1", "-peer", "9.9.9.9:3478"}, &out); err != nil {
		t.Fatalf("edit prof1 -peer ...: %v (stdout: %q)", err, out.String())
	}
	prof, err = profile.LoadProfile("prof1")
	if err != nil {
		t.Fatal(err)
	}
	if prof.PeerAddr != "9.9.9.9:3478" {
		t.Fatalf("peer = %q, want 9.9.9.9:3478", prof.PeerAddr)
	}
}

func TestResolveDisconnectProfile(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	// Живой фейковый autoswitch-демон: sleep с cmdline демона.
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	fake := exec.Command(sleepPath, "30")
	fake.Args = []string{"qwdtt", "con", "--auto-switch", "30"}
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		fake.Process.Kill()
		fake.Wait()
	}()
	if err := daemon.WriteState(daemon.DaemonState{
		PID: fake.Process.Pid, Profile: "autoswitch", Mode: "raw",
		Phase: daemon.PhaseRunning, CurrentProfile: "finlyandiya-1",
	}); err != nil {
		t.Fatal(err)
	}

	if got := resolveDisconnectProfile("finlyandiya-1"); got != "autoswitch" {
		t.Fatalf("resolveDisconnectProfile(finlyandiya-1) = %q, want autoswitch", got)
	}
	if got := resolveDisconnectProfile("other"); got != "other" {
		t.Fatalf("resolveDisconnectProfile(other) = %q, want other", got)
	}
	if got := resolveDisconnectProfile("autoswitch"); got != "autoswitch" {
		t.Fatalf("resolveDisconnectProfile(autoswitch) = %q, want autoswitch", got)
	}
	if got := resolveDisconnectProfile(""); got != "" {
		t.Fatalf("resolveDisconnectProfile(\"\") = %q, want empty", got)
	}

	// Без снимка состояния имя не должно мапиться.
	daemon.RemoveState("autoswitch")
	if got := resolveDisconnectProfile("finlyandiya-1"); got != "finlyandiya-1" {
		t.Fatalf("resolveDisconnectProfile(finlyandiya-1) без current = %q, want finlyandiya-1", got)
	}
}

func writeCmdProfile(t *testing.T, profilesDir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(profilesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profilesDir, name+".json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCmdRemoveMask(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	profilesDir := filepath.Join(config.ConfigDir(), "profiles")
	writeCmdProfile(t, profilesDir, "wdtt_a", `{}`)
	writeCmdProfile(t, profilesDir, "wdtt_b", `{}`)
	writeCmdProfile(t, profilesDir, "keep", `{}`)

	var out bytes.Buffer
	if err := cmdRemove([]string{"wdtt_*", "-y"}, &out); err != nil {
		t.Fatalf("cmdRemove mask: %v (stdout: %q)", err, out.String())
	}
	for _, gone := range []string{"wdtt_a", "wdtt_b"} {
		if _, err := os.Stat(filepath.Join(profilesDir, gone+".json")); !os.IsNotExist(err) {
			t.Fatalf("%s: file should be removed, stat err=%v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(profilesDir, "keep.json")); err != nil {
		t.Fatalf("keep profile should stay: %v", err)
	}

	// Маска без совпадений — usage-ошибка, а не «some profiles had errors».
	out.Reset()
	if err := cmdRemove([]string{"nomatch-*", "-y"}, &out); err == nil {
		t.Fatal("cmdRemove unmatched mask: want error")
	}
}

func TestCmdEnableMaskGroupRo(t *testing.T) {
	setup := func(t *testing.T) string {
		t.Helper()
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		profilesDir := filepath.Join(config.ConfigDir(), "profiles")
		writeCmdProfile(t, profilesDir, "m1", `{}`)
		writeCmdProfile(t, profilesDir, "m2", `{}`)
		writeCmdProfile(t, profilesDir, "g1", `{"groups":["work"]}`)
		writeCmdProfile(t, profilesDir, "s1", `{"subscription":"turnplus"}`)
		roDir := filepath.Join(config.ConfigDir(), "ro-profiles")
		writeCmdProfile(t, roDir, "ro-r1", `{}`)
		return filepath.Join(config.ConfigDir(), "status.json")
	}
	statusContains := func(t *testing.T, path, want string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) {
			t.Fatalf("status.json = %s, want containing %s", data, want)
		}
	}

	t.Run("mask", func(t *testing.T) {
		statusPath := setup(t)
		var out bytes.Buffer
		if err := cmdEnable([]string{"m*"}, &out); err != nil {
			t.Fatal(err)
		}
		statusContains(t, statusPath, `"m1": true`)
		statusContains(t, statusPath, `"m2": true`)
	})

	t.Run("group", func(t *testing.T) {
		statusPath := setup(t)
		var out bytes.Buffer
		if err := cmdEnable([]string{"-group", "work"}, &out); err != nil {
			t.Fatal(err)
		}
		statusContains(t, statusPath, `"g1": true`)
		if err := cmdDisable([]string{"-group", "work"}, &out); err != nil {
			t.Fatal(err)
		}
		statusContains(t, statusPath, `"g1": false`)
	})

	t.Run("sub", func(t *testing.T) {
		statusPath := setup(t)
		var out bytes.Buffer
		if err := cmdEnable([]string{"-sub"}, &out); err != nil {
			t.Fatal(err)
		}
		statusContains(t, statusPath, `"s1": true`)
	})

	t.Run("ro", func(t *testing.T) {
		statusPath := setup(t)
		var out bytes.Buffer
		if err := cmdEnable([]string{"-ro"}, &out); err != nil {
			t.Fatal(err)
		}
		statusContains(t, statusPath, `"ro-r1": true`)
	})
}

func TestCmdEditMask(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	profilesDir := filepath.Join(config.ConfigDir(), "profiles")
	writeCmdProfile(t, profilesDir, "prof1", `{"peer":"1.2.3.4:443","password":"x"}`)
	writeCmdProfile(t, profilesDir, "prof2", `{"peer":"1.2.3.4:443","password":"x"}`)
	writeCmdProfile(t, profilesDir, "other", `{"peer":"1.2.3.4:443","password":"x"}`)

	var out bytes.Buffer
	if err := cmdEdit([]string{"--priority", "7", "prof*"}, &out); err != nil {
		t.Fatalf("cmdEdit mask: %v (stdout: %q)", err, out.String())
	}
	for _, tc := range []struct {
		name string
		want int
	}{{"prof1", 7}, {"prof2", 7}, {"other", 0}} {
		prof, err := profile.LoadProfile(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if prof.Priority != tc.want {
			t.Fatalf("%s priority = %d, want %d", tc.name, prof.Priority, tc.want)
		}
	}
}

func TestPeerDisplay(t *testing.T) {
	cases := []struct{ in, want string }{
		{"92.63.192.35:56000", "92.63.192.35"},
		{"[2001:db8::1]:56000", "2001:db8::1"},
		{"turn.example.com:3478", "turn.example.com"},
		{"92.63.192.35", "92.63.192.35"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := peerDisplay(tc.in); got != tc.want {
			t.Fatalf("peerDisplay(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSubscriptionUnknownSubcommand(t *testing.T) {
	err := run([]string{"subscription", "bogus"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "qwdtt subscription help") {
		t.Fatalf("err = %v, want hint with 'qwdtt subscription help'", err)
	}
}

func TestCmdShareSub(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	profilesDir := filepath.Join(config.ConfigDir(), "profiles")
	subBody := `{"peer":"192.0.2.10:56000","password":"fake","hashes":["h1"],"listen":"127.0.0.1:9000","workers":9,"subscription":"mysub"}`
	writeCmdProfile(t, profilesDir, "subprof1", subBody)
	writeCmdProfile(t, profilesDir, "plainprof", `{"peer":"192.0.2.11:56000","password":"fake","hashes":["h2"],"listen":"127.0.0.1:9000","workers":9}`)
	subsDir := filepath.Join(config.ConfigDir(), "subscriptions")
	writeCmdProfile(t, subsDir, "mysub", `{"url":"https://example.com/s.json","subscriptionName":"mysub","profiles":["subprof1"]}`)
	writeCmdProfile(t, subsDir, "other", `{"url":"https://example.com/other.json","subscriptionName":"other","profiles":[]}`)

	// Конкретная подписка: только её URL, профили подписки не печатаются.
	var out bytes.Buffer
	if err := cmdShare([]string{"--sub", "mysub"}, &out); err != nil {
		t.Fatalf("share --sub mysub: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "https://example.com/s.json" {
		t.Fatalf("share --sub mysub = %q, want only subscription URL", got)
	}

	// Без имени подписки — URL всех подписок, по одному на строку (pipe-режим).
	out.Reset()
	if err := cmdShare([]string{"--sub"}, &out); err != nil {
		t.Fatalf("share --sub: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "https://example.com/s.json") || !strings.Contains(got, "https://example.com/other.json") || strings.Contains(got, "wdtt://") {
		t.Fatalf("share --sub output = %q, want both subscription URLs only", got)
	}

	// Несуществующая подписка — ошибка.
	out.Reset()
	if err := cmdShare([]string{"--sub", "nope"}, &out); err == nil || !strings.Contains(err.Error(), "не найдена") {
		t.Fatalf("share --sub nope: err = %v, want not-found error", err)
	}

	// Одиночный share не изменился: одна ссылка нужного профиля.
	out.Reset()
	if err := cmdShare([]string{"plainprof"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "wdtt://192.0.2.11:56000:0:0:fake:h2#plainprof" {
		t.Fatalf("share plainprof = %q", got)
	}
}
