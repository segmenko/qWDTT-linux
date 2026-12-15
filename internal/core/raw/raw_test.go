//go:build linux

package raw

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func busyErr() error {
	return fmt.Errorf("TUNSETIFF: %w", unix.EBUSY)
}

func TestCreateRawTUNRetryOnBusy(t *testing.T) {
	calls := 0
	once := func(name string) (*os.File, error) {
		calls++
		if calls <= 2 {
			return nil, busyErr()
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.Close()
		return r, nil
	}

	f, err := createRawTUNRetry("raw-qwdtt", 5, time.Millisecond, once)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	f.Close()
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestCreateRawTUNRetryExhausted(t *testing.T) {
	calls := 0
	once := func(name string) (*os.File, error) {
		calls++
		return nil, busyErr()
	}

	_, err := createRawTUNRetry("raw-qwdtt", 2, time.Millisecond, once)
	if err == nil {
		t.Fatal("want error")
	}
	if !errors.Is(err, unix.EBUSY) {
		t.Fatalf("err = %v, want wraps EBUSY", err)
	}
	if !strings.Contains(err.Error(), "__GO_CLIENT_CHILD__") {
		t.Fatalf("err = %v, want orphan hint", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestCreateRawTUNRetryNonBusy(t *testing.T) {
	calls := 0
	wantErr := errors.New("permission denied")
	once := func(name string) (*os.File, error) {
		calls++
		return nil, wantErr
	}

	_, err := createRawTUNRetry("raw-qwdtt", 5, time.Millisecond, once)
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry)", calls)
	}
}
