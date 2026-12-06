package dispatcher

import (
	"context"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qwdtt/qwdtt/internal/core/buf"
	"github.com/qwdtt/qwdtt/internal/core/stats"
)

type WorkerSlot struct {
	ID     int
	SendCh chan []byte
}

type Dispatcher struct {
	localConn   net.PacketConn
	tunFile     *os.File
	ready       chan struct{}
	clientAddr  atomic.Pointer[net.Addr]
	mu          sync.Mutex
	workers     []*WorkerSlot
	rrIndex     int
	ReturnCh    chan []byte
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	stats       *stats.Stats
	firstPktUp  uint32
	firstPktDown uint32
}

func NewDispatcher(ctx context.Context, localConn net.PacketConn, stats *stats.Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	close(ready)
	d := &Dispatcher{
		localConn: localConn,
		ready:     ready,
		ReturnCh:  make(chan []byte, 512),
		ctx:       dctx,
		cancel:    dcancel,
		stats:     stats,
	}
	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	return d
}

func NewDispatcherPendingTUN(ctx context.Context, stats *stats.Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	d := &Dispatcher{
		ready:    make(chan struct{}),
		ReturnCh: make(chan []byte, 512),
		ctx:      dctx,
		cancel:    dcancel,
		stats:     stats,
	}
	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	return d
}

func (d *Dispatcher) AttachTUN(f *os.File) {
	d.tunFile = f
	close(d.ready)
}

func (d *Dispatcher) Shutdown() {
	d.cancel()
	d.wg.Wait()
}

func (d *Dispatcher) Register(w *WorkerSlot) {
	d.mu.Lock()
	d.workers = append(d.workers, w)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (всего: %d)", w.ID, len(d.workers))
}

func (d *Dispatcher) Unregister(slot *WorkerSlot) {
	d.mu.Lock()
	for i, w := range d.workers {
		if w == slot {
			d.workers = append(d.workers[:i], d.workers[i+1:]...)
			break
		}
	}
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d отключён (осталось: %d)", slot.ID, len(d.workers))
}

func (d *Dispatcher) readLoop() {
	defer d.wg.Done()
	select {
	case <-d.ctx.Done():
		return
	case <-d.ready:
	}
	buffer := make([]byte, buf.ReadBufSize)
	for {
		if err := d.ctx.Err(); err != nil {
			return
		}
		var n int
		var addr net.Addr
		var err error
		if d.tunFile != nil {
			n, err = d.tunFile.Read(buffer)
		} else {
			n, addr, err = d.localConn.ReadFrom(buffer)
		}
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if d.tunFile == nil {
			d.clientAddr.Store(&addr)
		}
		d.stats.TotalBytesUp.Add(int64(n))
		pkt := buf.GetPktBuf(n)
		copy(pkt, buffer[:n])

		d.mu.Lock()
		nw := len(d.workers)
		if nw == 0 {
			d.mu.Unlock()
			buf.PutPktBuf(pkt)
			continue
		}

		sent := false
		for i := 0; i < nw; i++ {
			idx := (d.rrIndex + i) % nw
			w := d.workers[idx]
			select {
			case w.SendCh <- pkt:
				sent = true
				d.rrIndex = (idx + 1) % nw
			default:
			}
		}
		if !sent {
			buf.PutPktBuf(pkt)
		}
		d.mu.Unlock()
	}
}

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()
	select {
	case <-d.ctx.Done():
		return
	case <-d.ready:
	}
	for {
		select {
		case <-d.ctx.Done():
			return
		case pkt := <-d.ReturnCh:
			if d.tunFile != nil {
				if _, err := d.tunFile.Write(pkt); err != nil {
					if d.ctx.Err() != nil {
						buf.PutPktBuf(pkt)
						return
					}
				}
				d.stats.TotalBytesDown.Add(int64(len(pkt)))
				buf.PutPktBuf(pkt)
				continue
			}
			addrPtr := d.clientAddr.Load()
			if addrPtr == nil {
				buf.PutPktBuf(pkt)
				continue
			}
			addr := *addrPtr
			if _, err := d.localConn.WriteTo(pkt, addr); err != nil {
				if d.ctx.Err() != nil {
					buf.PutPktBuf(pkt)
					return
				}
			}
			d.stats.TotalBytesDown.Add(int64(len(pkt)))
			buf.PutPktBuf(pkt)
		}
	}
}

var _ = atomic.LoadInt64
