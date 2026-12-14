//go:build linux

package connect

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRawTunOnceSendOnceConcurrent(t *testing.T) {
	d := &rawTunOnce{}
	var calls atomic.Int32
	fn := func() error {
		calls.Add(1)
		time.Sleep(time.Millisecond)
		return nil
	}

	var wg sync.WaitGroup
	var sentNowCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sentNow, err := d.sendOnce(fn)
			if err != nil {
				t.Errorf("sendOnce: %v", err)
			}
			if sentNow {
				sentNowCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("send called %d times, want 1", got)
	}
	if got := sentNowCount.Load(); got != 1 {
		t.Fatalf("sentNow reported %d times, want 1", got)
	}
}

func TestRawTunOnceSendRetryOnError(t *testing.T) {
	d := &rawTunOnce{}
	var calls atomic.Int32
	fn := func() error {
		if calls.Add(1) == 1 {
			return errors.New("dial failed")
		}
		return nil
	}

	if sentNow, err := d.sendOnce(fn); err == nil || sentNow {
		t.Fatalf("first sendOnce = (%v, %v), want (false, error)", sentNow, err)
	}
	if sentNow, err := d.sendOnce(fn); err != nil || !sentNow {
		t.Fatalf("retry sendOnce = (%v, %v), want (true, nil)", sentNow, err)
	}
	if sentNow, err := d.sendOnce(fn); err != nil || sentNow {
		t.Fatalf("third sendOnce = (%v, %v), want (false, nil)", sentNow, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("send called %d times, want 2", got)
	}
}

func TestRawTunOnceApplyOnceConcurrent(t *testing.T) {
	d := &rawTunOnce{}
	var calls atomic.Int32
	fn := func() error {
		calls.Add(1)
		time.Sleep(time.Millisecond)
		return nil
	}

	var wg sync.WaitGroup
	var appliedCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			applied, err := d.applyOnce(fn)
			if err != nil {
				t.Errorf("applyOnce: %v", err)
			}
			if applied {
				appliedCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("apply called %d times, want 1", got)
	}
	if got := appliedCount.Load(); got != 1 {
		t.Fatalf("applied reported %d times, want 1", got)
	}
}

func TestRawTunOnceApplyRetryOnError(t *testing.T) {
	d := &rawTunOnce{}
	var calls atomic.Int32
	fn := func() error {
		if calls.Add(1) == 1 {
			return errors.New("addr add failed")
		}
		return nil
	}

	if applied, err := d.applyOnce(fn); err == nil || applied {
		t.Fatalf("first applyOnce = (%v, %v), want (false, error)", applied, err)
	}
	if applied, err := d.applyOnce(fn); err != nil || !applied {
		t.Fatalf("retry applyOnce = (%v, %v), want (true, nil)", applied, err)
	}
	if applied, err := d.applyOnce(fn); err != nil || applied {
		t.Fatalf("third applyOnce = (%v, %v), want (false, nil)", applied, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("apply called %d times, want 2", got)
	}
}
