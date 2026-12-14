//go:build linux

package wireguard

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func findCmp(t *testing.T, exprs []expr.Any, afterPayload bool) *expr.Cmp {
	t.Helper()
	seenPayload := false
	for _, e := range exprs {
		switch ex := e.(type) {
		case *expr.Payload:
			seenPayload = true
		case *expr.Cmp:
			if afterPayload == seenPayload {
				return ex
			}
		}
	}
	t.Fatal("cmp not found")
	return nil
}

func TestDNSMarkRuleExprsLittleEndian(t *testing.T) {
	exprs := dnsMarkRuleExprs()
	cmp := findCmp(t, exprs, false)
	var want [4]byte
	binary.LittleEndian.PutUint32(want[:], DNSRedirectMark)
	if !bytes.Equal(cmp.Data, want[:]) {
		t.Fatalf("mark cmp data = % x, want little-endian %v = % x", cmp.Data, DNSRedirectMark, want[:])
	}
}

func TestDNSRedirectRuleMatchesPort53(t *testing.T) {
	const listenPort = 41720
	exprs := dnsRedirectRuleExprs(unix.IPPROTO_UDP, unix.AF_INET, []byte{127, 0, 0, 1}, listenPort)

	// The dport comparison (after Payload) must be 53 (big-endian), not the
	// interceptor listen port.
	cmp := findCmp(t, exprs, true)
	if !bytes.Equal(cmp.Data, []byte{0, 53}) {
		t.Fatalf("dport cmp data = % x, want [0 53]", cmp.Data)
	}

	// The DNAT target port immediate (register 2) must be the listen port.
	var foundImm *expr.Immediate
	var foundNAT *expr.NAT
	for _, e := range exprs {
		switch ex := e.(type) {
		case *expr.Immediate:
			if ex.Register == 2 {
				foundImm = ex
			}
		case *expr.NAT:
			foundNAT = ex
		}
	}
	if foundImm == nil {
		t.Fatal("no port immediate expr")
	}
	var wantPort [2]byte
	binary.BigEndian.PutUint16(wantPort[:], listenPort)
	if !bytes.Equal(foundImm.Data, wantPort[:]) {
		t.Fatalf("dnat port data = % x, want % x", foundImm.Data, wantPort[:])
	}
	if foundNAT == nil || foundNAT.RegProtoMin != 2 || foundNAT.RegAddrMin != 1 {
		t.Fatalf("bad NAT expr: %+v", foundNAT)
	}
}
