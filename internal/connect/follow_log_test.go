//go:build linux

package connect

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitContains(t *testing.T, buf *syncBuffer, substr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("output %q does not contain %q within timeout", buf.String(), substr)
}

func TestFollowLogFileTruncationAndPartial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("old-line\n", 2000)), 0o644); err != nil {
		t.Fatal(err)
	}

	buf := &syncBuffer{}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		followLogFile(path, buf, 1, stop)
		close(done)
	}()
	// Ждём, пока фолловер прочитает начальное содержимое (offset=18000).
	waitContains(t, buf, "old-line")

	// Обрезка новой сессией: короткая строка обязана появиться сразу,
	// а не после того, как файл вырастет до прежнего размера (18000).
	if err := os.WriteFile(path, []byte("new session line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitContains(t, buf, "new session line")

	// Частичная строка без \n показывается сразу (поток байтов, не построчный).
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("partial-no-newline"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	waitContains(t, buf, "partial-no-newline")

	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("followLogFile did not stop")
	}
}
