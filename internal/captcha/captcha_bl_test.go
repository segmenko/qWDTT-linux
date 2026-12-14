//go:build linux

package captcha

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	corenet "github.com/qwdtt/qwdtt/internal/core/net"
	"github.com/qwdtt/qwdtt/internal/daemon"
)

func sendLine(t *testing.T, sockPath, line string) []string {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	var out []string
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		out = append(out, sc.Text())
		if sc.Text() == "END_BL" || strings.HasPrefix(sc.Text(), "RELOAD_") || sc.Text() == "NOT_READY" {
			break
		}
	}
	return out
}

func TestGetBlProtocol(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	cs := NewCaptchaSocket("testbl")
	if err := cs.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cs.Stop()
	sk := daemon.SocketPath("testbl")

	// Before SetRouter: NOT_READY (distinct from empty list).
	got := sendLine(t, sk, "GET_BL")
	if len(got) != 1 || got[0] != "NOT_READY" {
		t.Fatalf("before SetRouter: got %v", got)
	}

	cs.SetRouter(corenet.NewRouter([]string{"vk.com", "yandex.ru"}, nil))
	got = sendLine(t, sk, "GET_BL")
	if len(got) != 3 || got[0] != "vk.com" || got[1] != "yandex.ru" || got[2] != "END_BL" {
		t.Fatalf("domains: got %v", got)
	}

	cs.SetRouter(corenet.NewRouter(nil, nil))
	got = sendLine(t, sk, "GET_BL")
	if len(got) != 1 || got[0] != "END_BL" {
		t.Fatalf("empty: got %v", got)
	}
}

func TestBlReloadProtocol(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	cs := NewCaptchaSocket("testreload")
	if err := cs.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cs.Stop()
	sk := daemon.SocketPath("testreload")

	// No handler configured.
	got := sendLine(t, sk, "BL_RELOAD|/tmp/x.json")
	if len(got) != 1 || !strings.HasPrefix(got[0], "RELOAD_ERR|") {
		t.Fatalf("no handler: got %v", got)
	}

	var seenFile string
	cs.SetBlReloadHandler(func(newFile string) (string, error) {
		seenFile = newFile
		if newFile == "/bad" {
			return "", errors.New("boom")
		}
		return "3 domains", nil
	})

	got = sendLine(t, sk, "BL_RELOAD|/tmp/x.json")
	if len(got) != 1 || got[0] != "RELOAD_OK|3 domains" {
		t.Fatalf("ok: got %v", got)
	}
	if seenFile != "/tmp/x.json" {
		t.Fatalf("handler saw %q", seenFile)
	}

	got = sendLine(t, sk, "BL_RELOAD|/bad")
	if len(got) != 1 || got[0] != "RELOAD_ERR|boom" {
		t.Fatalf("err: got %v", got)
	}

	got = sendLine(t, sk, "BL_RELOAD|")
	if len(got) != 1 || got[0] != "RELOAD_OK|3 domains" || seenFile != "" {
		t.Fatalf("unload(empty): got %v seen=%q", got, seenFile)
	}
}
