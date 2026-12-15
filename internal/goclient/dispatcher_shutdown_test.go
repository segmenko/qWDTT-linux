//go:build linux

package goclient

import (
	"context"
	"os"
	"testing"
	"time"
)

// Shutdown должен разблокировать readLoop, висящий в пустом TUN Read,
// закрытием tunFile — иначе idle-ребёнок висит до SIGKILL от родителя.
func TestDispatcherShutdownUnblocksTUNRead(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	d := NewDispatcherPendingTUN(context.Background(), NewStats())
	d.AttachTUN(r)
	// Даём readLoop войти в блокирующий Read. (r.Fd() здесь не зовём:
	// он переводит pollable fd в blocking-режим и ломает тест.)
	time.Sleep(50 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		d.Shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not return within 2s on idle TUN")
	}
}
