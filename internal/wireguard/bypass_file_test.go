//go:build linux

package wireguard

import (
	"archive/zip"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func writeTestFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bl.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadBypassRoutesStringFormat(t *testing.T) {
	path := writeTestFile(t, `{"format":"qwdtt-bypass","bypassRoutes":"vk.com\nya.ru\nvk.com\n"}`)
	got, err := LoadBypassRoutesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "vk.com" || got[1] != "ya.ru" {
		t.Fatalf("got %v", got)
	}
}

func TestLoadBypassRoutesArrayFormat(t *testing.T) {
	path := writeTestFile(t, `{"bypassRoutes":["vk.com","ya.ru"]}`)
	got, err := LoadBypassRoutesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != "ya.ru" {
		t.Fatalf("got %v", got)
	}
}

func TestLoadBypassRoutesMissingField(t *testing.T) {
	path := writeTestFile(t, `{"format":"qwdtt-bypass"}`)
	if _, err := LoadBypassRoutesFile(path); err == nil {
		t.Fatal("want error for missing bypassRoutes")
	}
}

func TestLoadBypassRoutesZip(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "bl.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("inner/bl.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"bypassRoutes":"vk.com"}`)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	got, err := LoadBypassRoutesFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "vk.com" {
		t.Fatalf("got %v", got)
	}
}

func TestSaveBypassPreservesFieldsAndType(t *testing.T) {
	path := writeTestFile(t, `{"format":"qwdtt-bypass","custom":42,"bypassRoutes":"vk.com"}`)
	raw, domains, isArray, err := LoadBypassForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	if isArray {
		t.Fatal("want string format")
	}
	domains = append(domains, "ya.ru")
	if err := SaveBypassFile(path, raw, domains, isArray, false, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if string(out["custom"]) != "42" {
		t.Fatalf("custom field lost: %s", data)
	}
	var routes string
	if err := json.Unmarshal(out["bypassRoutes"], &routes); err != nil {
		t.Fatalf("bypassRoutes no longer string: %v (%s)", err, data)
	}
	if routes != "vk.com\nya.ru" {
		t.Fatalf("routes=%q", routes)
	}
}

func TestSaveBypassCreateNewHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.json")
	if err := SaveBypassFile(path, map[string]json.RawMessage{}, nil, false, true, "9.9.9"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"qwdtt-bypass"`) || !strings.Contains(string(data), `"9.9.9"`) {
		t.Fatalf("header missing: %s", data)
	}
}

func TestSaveBypassZipRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bl.zip")
	if err := SaveBypassFile(path, map[string]json.RawMessage{}, []string{"vk.com"}, false, false, "1"); err == nil {
		t.Fatal("want error saving to ZIP")
	}
}

func TestIsDefaultRoute(t *testing.T) {
	if !isDefaultRoute(nil) {
		t.Fatal("nil route must be default")
	}
	if !isDefaultRoute(&netlink.Route{}) {
		t.Fatal("nil Dst must be default")
	}
	_, ipnet0, _ := net.ParseCIDR("0.0.0.0/0")
	if !isDefaultRoute(&netlink.Route{Dst: ipnet0}) {
		t.Fatal("0.0.0.0/0 with non-nil Dst must be default")
	}
	_, ipnet6, _ := net.ParseCIDR("::/0")
	if !isDefaultRoute(&netlink.Route{Dst: ipnet6}) {
		t.Fatal("::/0 must be default")
	}
	_, ipnet1, _ := net.ParseCIDR("0.0.0.0/1")
	if isDefaultRoute(&netlink.Route{Dst: ipnet1}) {
		t.Fatal("0.0.0.0/1 must not be default")
	}
}

func TestClearBypassRoutesSkipsInvalid(t *testing.T) {
	if err := ClearBypassRoutes([]string{"not-a-cidr", "", "999.999.999.999"}); err != nil {
		t.Fatalf("invalid entries must be skipped without error: %v", err)
	}
	if err := ClearBypassRoutes(nil); err != nil {
		t.Fatalf("nil list: %v", err)
	}
}

func TestIsBlFilePending(t *testing.T) {
	path := writeTestFile(t, `{"bypassRoutes":"vk.com"}`)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mtime := fi.ModTime().UnixNano()
	if IsBlFilePending(path, mtime) {
		t.Fatal("equal mtime must not be pending")
	}
	if !IsBlFilePending(path, mtime-1) {
		t.Fatal("older applied mtime must be pending")
	}
	if IsBlFilePending(path, mtime+int64(time.Hour)) {
		t.Fatal("future applied mtime must not be pending")
	}
	if IsBlFilePending("", 1) || IsBlFilePending(path, 0) {
		t.Fatal("empty path / zero mtime must not be pending")
	}
}
