package buf

import (
	"net"
	"sync"
)

const (
	ReadBufSize   = 1600
	SocketBufSize = 625 * 1024
)

var pktPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 2048)
	},
}

// GetPktBuf returns a byte slice from the pool, growing if needed.
func GetPktBuf(size int) []byte {
	b := pktPool.Get().([]byte)
	if cap(b) < size {
		b = make([]byte, size)
	}
	return b[:size]
}

// PutPktBuf returns a byte slice to the pool if it is large enough to reuse.
func PutPktBuf(b []byte) {
	if cap(b) < 2048 {
		return
	}
	pktPool.Put(b[:cap(b)])
}

// ConnectedUDPConn wraps a *net.UDPConn as a net.PacketConn.
type ConnectedUDPConn struct{ *net.UDPConn }

func (c *ConnectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
