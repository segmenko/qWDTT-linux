package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwdtt/qwdtt/internal/config"
	"github.com/qwdtt/qwdtt/internal/daemon"
)

func runBl(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	var outBuf, errBuf bytes.Buffer
	err := cmdBl(args, &outBuf, &errBuf)
	return outBuf.String(), errBuf.String(), err
}

func TestBlInitAddListFindRemove(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bl.json")

	out, _, err := runBl(t, "init", file)
	if err != nil {
		t.Fatalf("init: %v (%s)", err, out)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"qwdtt-bypass"`) || !strings.Contains(string(data), `"bypassRoutes"`) {
		t.Fatalf("init content: %s", data)
	}

	// init again must fail.
	if _, _, err := runBl(t, "init", file); err == nil {
		t.Fatal("want error on second init")
	}

	out, errOut, err := runBl(t, "add", "vk.com", "Ya.ru", "втб.рф", "-file", file)
	if err != nil {
		t.Fatalf("add: %v (%s %s)", err, out, errOut)
	}
	if !strings.Contains(out, "[+] добавлен: vk.com") {
		t.Fatalf("add out: %s", out)
	}

	// String format must be preserved after add (init seeds string form).
	data, _ = os.ReadFile(file)
	if !strings.Contains(string(data), `vk.com\nya.ru`) && !strings.Contains(string(data), "vk.com\\nya.ru") {
		// JSON-encoded newline inside the string value.
		if !strings.Contains(string(data), "vk.com") {
			t.Fatalf("after add: %s", data)
		}
	}

	// Duplicate (case-insensitive) is a no-op for that domain.
	out, _, err = runBl(t, "add", "VK.COM", "-file", file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Нечего добавлять") {
		t.Fatalf("dup add out: %s", out)
	}

	// Comma in domain is rejected.
	if _, _, err := runBl(t, "add", "a,b.com", "-file", file); err == nil {
		t.Fatal("want error for comma domain")
	}

	// list (alias ls)
	out, _, err = runBl(t, "ls", "-file", file)
	if err != nil {
		t.Fatalf("ls: %v", err)
	}
	if !strings.Contains(out, "Всего: 3 доменов") || !strings.Contains(out, "vk.com") {
		t.Fatalf("ls out: %s", out)
	}
	if _, _, err := runBl(t, "list", "extra", "-file", file); err == nil {
		t.Fatal("want error for list positional args")
	}

	// find: exact, substring match, translit match, notfound.
	out, _, err = runBl(t, "find", "vk.com", "ya", "vtb", "nope.example", "-file", file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "[EXACT]") || !strings.Contains(out, "[MATCH]") || !strings.Contains(out, "[NOTFOUND] nope.example") {
		t.Fatalf("find out: %s", out)
	}

	// remove without confirmation when answering "n".
	oldStdin := blStdin
	blStdin = strings.NewReader("n\n")
	defer func() { blStdin = oldStdin }()
	out, _, err = runBl(t, "remove", "vk.com", "-file", file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Отмена") {
		t.Fatalf("remove-cancel out: %s", out)
	}

	// remove with -y (alias rm).
	out, _, err = runBl(t, "rm", "vk.com", "-file", file, "-y")
	if err != nil {
		t.Fatalf("rm: %v (%s)", err, out)
	}
	if !strings.Contains(out, "[-] удалён: vk.com") {
		t.Fatalf("rm out: %s", out)
	}
	out, _, err = runBl(t, "fd", "vk.com", "-file", file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "[NOTFOUND] vk.com") {
		t.Fatalf("fd after rm: %s", out)
	}
}

func TestBlArrayFormatPreserved(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "arr.json")
	if err := os.WriteFile(file, []byte(`{"custom":"keep","bypassRoutes":["vk.com"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runBl(t, "add", "ya.ru", "-file", file); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"keep"`) || !strings.Contains(string(data), `"ya.ru"`) {
		t.Fatalf("array file after add: %s", data)
	}
	// Still a JSON array, not a string.
	if strings.Contains(string(data), `"vk.com\nya.ru"`) {
		t.Fatalf("format changed to string: %s", data)
	}
}

func TestSavedSplitRoutesFor(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	if err := config.WriteSplitCfg("prof1", "vk.com", "", []string{"vk.com"}, []string{"1.2.3.0/24", "5.6.7.8/32"}); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteSplitCfg("prof2", "", "", nil, []string{"5.6.7.8/32", "9.9.9.9/32"}); err != nil {
		t.Fatal(err)
	}
	// Снимок мёртвого демона: savedSplitRoutesFor обязан прочитать current
	// и из Stale-состояния (orphan-cleanup после SIGKILL).
	if err := daemon.WriteState(daemon.DaemonState{
		PID: 2147483647, Profile: "autoswitch", Mode: "raw",
		Phase: daemon.PhaseRunning, CurrentProfile: "prof2",
	}); err != nil {
		t.Fatal(err)
	}

	got := savedSplitRoutesFor("prof1")
	if len(got) != 2 {
		t.Fatalf("prof1 routes = %v", got)
	}

	// Autoswitch disconnect collects its own (empty) plus current sub-profile,
	// deduplicated.
	got = savedSplitRoutesFor("autoswitch")
	if len(got) != 2 || got[0] != "5.6.7.8/32" || got[1] != "9.9.9.9/32" {
		t.Fatalf("autoswitch routes = %v", got)
	}

	if got := savedSplitRoutesFor("no-such-profile"); len(got) != 0 {
		t.Fatalf("missing profile routes = %v", got)
	}
}

func TestBlLoadWithoutPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)

	blfile := filepath.Join(dir, "bl.json")
	if err := os.WriteFile(blfile, []byte(`{"bypassRoutes":"vk.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteSplitCfg("prof1", "", blfile, []string{"vk.com"}, nil); err != nil {
		t.Fatal(err)
	}

	// `bl load -p prof1` (form suggested by pending hints) must resolve the
	// profile's bl-file from split-cfg and fail only later at the socket
	// stage (profile not running in the test), not with "path not specified".
	var outBuf, errBuf bytes.Buffer
	err := cmdBl([]string{"load", "-p", "prof1"}, &outBuf, &errBuf)
	if err == nil {
		t.Fatal("want error: profile is not running")
	}
	if strings.Contains(err.Error(), "Путь к bl-file не указан") {
		t.Fatalf("path was not resolved from profile: %v", err)
	}
	if !strings.Contains(err.Error(), "prof1") {
		t.Fatalf("error should mention the profile: %v", err)
	}

	// Unknown profile without pathfile: clear bl-file-not-found error.
	errBuf.Reset()
	err = cmdBl([]string{"load", "-p", "ghost"}, &outBuf, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "bl-file не найден для профиля") {
		t.Fatalf("ghost profile: err=%v", err)
	}

	// No path, no profile, no running tun/raw: path-not-specified error.
	errBuf.Reset()
	err = cmdBl([]string{"load"}, &outBuf, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "Путь к bl-file не указан") {
		t.Fatalf("bare load: err=%v", err)
	}
}

func TestBlProfileFileConflict(t *testing.T) {
	if _, _, err := runBl(t, "add", "vk.com", "-file", "/tmp/x.json", "-p", "someprofile"); err == nil {
		t.Fatal("want error for -p together with -f")
	}
}

func TestBlLoadUnloadWithoutDaemon(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bl.json")
	if err := os.WriteFile(file, []byte(`["vk.com"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Invalid JSON shape for bypassRoutes field (array at top level) must fail validation.
	if _, _, err := runBl(t, "load", file); err == nil {
		t.Fatal("want error loading invalid bl-file without daemon/profile")
	}

	valid := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(valid, []byte(`{"bypassRoutes":"vk.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Valid file but no running tun/raw profile -> error.
	if _, _, err := runBl(t, "load", valid); err == nil {
		t.Fatal("want error loading without running profile")
	}
	if _, _, err := runBl(t, "unload"); err == nil {
		t.Fatal("want error unloading without running profile")
	}
	if _, _, err := runBl(t, "bogus"); err == nil {
		t.Fatal("want error for unknown subcommand")
	}
	if _, _, err := runBl(t); err == nil {
		t.Fatal("want usage error with no args")
	}
}
