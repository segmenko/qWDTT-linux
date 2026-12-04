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

const (
	returnChBuf = 512
	prioBuf     = 32
	maxDwellMS  = 15
	prioThreshold = 128
)

func chunkSizeFor(pktSize int) int {
	switch {
	case pktSize > 1100:
		return 64
	case pktSize >= 701:
		return 24
	case pktSize >= 301:
		return 8
	case pktSize >= 101:
		return 3
	default:
		return 1
	}
}

type WorkerSlot struct {
	ID     int
	SendCh chan []byte
	PrioCh chan []byte
}

type Dispatcher struct {
	localConn    net.PacketConn
	tunFile      *os.File
	ready        chan struct{}
	clientAddr   atomic.Pointer[net.Addr]
	pinner       flowPinner
	mu           sync.Mutex
	workers      []*WorkerSlot
	rrIndex      int
	rrCount      int
	lastPktTime  int64
	chunkStartTs int64
	ReturnCh     chan []byte
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	stats        *stats.Stats
	firstPktUp    uint32
	firstPktDown  uint32
	firstReadErr  uint32
	firstWriteErr uint32
	tunReadCount    uint64
	tunSentCount    uint64
	tunDroppedCount uint64
}

func NewDispatcher(ctx context.Context, localConn net.PacketConn, stats *stats.Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	close(ready)
	d := &Dispatcher{
		localConn: localConn,
		ready:     ready,
		ReturnCh:  make(chan []byte, returnChBuf),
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
		ReturnCh: make(chan []byte, returnChBuf),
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
	count := len(d.workers)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (всего: %d)", w.ID, count)
}

func (d *Dispatcher) Unregister(slot *WorkerSlot) {
	d.mu.Lock()
	for i, w := range d.workers {
		if w == slot {
			d.workers = append(d.workers[:i], d.workers[i+1:]...)
			break
		}
	}
	remaining := len(d.workers)
	if d.rrIndex >= remaining && remaining > 0 {
		d.rrIndex = d.rrIndex % remaining
	}
	d.rrCount = 0
	d.mu.Unlock()
	close(slot.SendCh)
	for pkt := range slot.SendCh {
		buf.PutPktBuf(pkt)
	}
	log.Printf("[ДИСП] Воркер #%d отключён (осталось: %d)", slot.ID, remaining)
}

func (d *Dispatcher) readLoop() {
	defer d.wg.Done()
	select {
	case <-d.ctx.Done():
		return
	case <-d.ready:
	}
	if d.tunFile != nil {
		log.Printf("[RAW-DIAG] readLoop: разблокирован, начинаю читать из tunFile (fd=%v)", d.tunFile.Fd())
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
		pktSize := n
		d.mu.Lock()
		nw := len(d.workers)
		if nw == 0 {
			d.mu.Unlock()
			buf.PutPktBuf(pkt)
			continue
		}
		now := time.Now().UnixMilli()
		lastTime := d.lastPktTime
		d.lastPktTime = now
		if lastTime > 0 && now-lastTime > 10 {
			d.rrIndex = (d.rrIndex + 1) % nw
			d.rrCount = 0
			d.chunkStartTs = now
		}
		if d.tunFile != nil && d.pinner.send(d.workers, pkt, now) {
			d.mu.Unlock()
			continue
		}
		if pktSize <= prioThreshold {
			idx := d.rrIndex % nw
			sentPrio := false
			select {
			case d.workers[idx].PrioCh <- pkt:
				sentPrio = true
			default:
				for i := 1; i < nw; i++ {
					alt := (idx + i) % nw
					select {
					case d.workers[alt].PrioCh <- pkt:
						sentPrio = true
					default:
					}
					if sentPrio {
						break
					}
				}
			}
			if sentPrio {
				d.mu.Unlock()
				continue
			}
		}
		chunk := chunkSizeFor(pktSize)
		if d.chunkStartTs == 0 {
			d.chunkStartTs = now
		} else if now-d.chunkStartTs >= maxDwellMS {
			d.rrIndex = (d.rrIndex + 1) % nw
			d.rrCount = 0
			d.chunkStartTs = now
		}
		sent := false
		idx := d.rrIndex % nw
		w := d.workers[idx]
		select {
		case w.SendCh <- pkt:
			sent = true
			d.rrCount++
			if d.rrCount >= chunk {
				d.rrIndex = (idx + 1) % nw
				d.rrCount = 0
				d.chunkStartTs = now
			}
		default:
			for i := 1; i < nw; i++ {
				altIdx := (idx + i) % nw
				select {
				case d.workers[altIdx].SendCh <- pkt:
					sent = true
					d.rrIndex = altIdx
					d.rrCount = 1
					d.chunkStartTs = now
				default:
				}
				if sent {
					break
				}
			}
		}
		if sent {
		} else {
			d.rrIndex = (idx + 1) % nw
			d.rrCount = 0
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

// flowPinner — закрепление мелких UDP-потоков за одним воркером.
type flowPinner struct {
	flows     map[udpFlowKey]*pinnedFlow
	lastSweep int64
	rr        int
}

type udpFlowKey struct {
	src, dst     [16]byte
	sport, dport uint16
}

type pinnedFlow struct {
	worker   *WorkerSlot
	lastSeen int64
}

const (
	pinnedUDPMax      = 600
	pinnedFlowIdleMS  = 30_000
	pinnedFlowMax     = 4096
	pinnedSweepEveryMS = 5_000
)

func (p *flowPinner) send(workers []*WorkerSlot, pkt []byte, now int64) bool {
	if len(pkt) > pinnedUDPMax || len(workers) == 0 {
		return false
	}
	key, ok := parseUDPFlowKey(pkt)
	if !ok {
		return false
	}
	if p.flows == nil {
		p.flows = make(map[udpFlowKey]*pinnedFlow)
	}
	if now-p.lastSweep >= pinnedSweepEveryMS {
		p.sweep(now)
	}
	f := p.flows[key]
	if f != nil && !containsWorker(workers, f.worker) {
		f = nil
	}
	if f == nil {
		if len(p.flows) >= pinnedFlowMax {
			p.sweep(now)
			if len(p.flows) >= pinnedFlowMax {
				p.flows = make(map[udpFlowKey]*pinnedFlow)
			}
		}
		f = &pinnedFlow{worker: p.leastLoaded(workers)}
		p.flows[key] = f
	}
	f.lastSeen = now
	if trySendWorker(f.worker, pkt) {
		return true
	}
	if alt := p.leastLoaded(workers); alt != f.worker {
		f.worker = alt
		return trySendWorker(alt, pkt)
	}
	return false
}

func trySendWorker(w *WorkerSlot, pkt []byte) bool {
	select {
	case w.PrioCh <- pkt:
		return true
	default:
	}
	select {
	case w.SendCh <- pkt:
		return true
	default:
		return false
	}
}

func (p *flowPinner) leastLoaded(workers []*WorkerSlot) *WorkerSlot {
	n := len(workers)
	start := p.rr % n
	p.rr++
	best := workers[start]
	bestLoad := len(best.SendCh) + len(best.PrioCh)
	for i := 1; i < n && bestLoad > 0; i++ {
		w := workers[(start+i)%n]
		if load := len(w.SendCh) + len(w.PrioCh); load < bestLoad {
			best, bestLoad = w, load
		}
	}
	return best
}

func (p *flowPinner) sweep(now int64) {
	p.lastSweep = now
	for k, f := range p.flows {
		if now-f.lastSeen > pinnedFlowIdleMS {
			delete(p.flows, k)
		}
	}
}

func containsWorker(workers []*WorkerSlot, w *WorkerSlot) bool {
	for _, x := range workers {
		if x == w {
			return true
		}
	}
	return false
}

func parseUDPFlowKey(pkt []byte) (udpFlowKey, bool) {
	var k udpFlowKey
	if len(pkt) < 1 {
		return k, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return k, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || pkt[9] != 17 || len(pkt) < ihl+8 {
			return k, false
		}
		if fragOffset := (uint16(pkt[6])&0x1f)<<8 | uint16(pkt[7]); fragOffset != 0 {
			return k, false
		}
		copy(k.src[:4], pkt[12:16])
		copy(k.dst[:4], pkt[16:20])
		k.sport = uint16(pkt[ihl])<<8 | uint16(pkt[ihl+1])
		k.dport = uint16(pkt[ihl+2])<<8 | uint16(pkt[ihl+3])
		return k, true
	case 6:
		if len(pkt) < 48 || pkt[6] != 17 {
			return k, false
		}
		copy(k.src[:], pkt[8:24])
		copy(k.dst[:], pkt[24:40])
		k.sport = uint16(pkt[40])<<8 | uint16(pkt[41])
		k.dport = uint16(pkt[42])<<8 | uint16(pkt[43])
		return k, true
	}
	return k, false
}
