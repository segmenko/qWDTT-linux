//go:build linux

package wireguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// DNSRedirectMark is the fwmark set (SO_MARK) on the DNS interceptor's own
// upstream sockets. The nftables redirect rules skip marked packets, which
// prevents the interceptor's upstream queries from being redirected back to
// itself.
const DNSRedirectMark uint32 = 0x5157

const dnsRedirectTable = "qwdtt_dns"
const dnsRedirectChain = "output_nat"

// InstallDNSRedirect installs nftables rules redirecting all outgoing DNS
// traffic (udp/tcp port 53, except packets carrying DNSRedirectMark) to
// 127.0.0.1:<port> (IPv4) / [::1]:<port> (IPv6) for interception. Existing
// qwdtt_dns tables are replaced. Families are handled in separate ip/ip6
// tables, mirroring the raw MSS-clamping setup.
func InstallDNSRedirect(port uint16) error {
	if err := removeDNSRedirectTables(); err != nil {
		return err
	}

	c := &nftables.Conn{}
	addDNSRedirectTable(c, nftables.TableFamilyIPv4, unix.AF_INET, []byte{127, 0, 0, 1}, port)
	addDNSRedirectTable(c, nftables.TableFamilyIPv6, unix.AF_INET6,
		[]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, port)

	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables flush (dns redirect): %w", err)
	}
	return nil
}

// RemoveDNSRedirect deletes the qwdtt_dns nftables tables installed by
// InstallDNSRedirect. Missing tables are not an error.
func RemoveDNSRedirect() error {
	return removeDNSRedirectTables()
}

func removeDNSRedirectTables() error {
	// Separate flush per family: a missing table in one flush would abort
	// the whole batch (same pattern as raw MSS-clamping cleanup).
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		c := &nftables.Conn{}
		c.DelTable(&nftables.Table{Family: family, Name: dnsRedirectTable})
		if err := c.Flush(); err != nil {
			if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no such file or directory") {
				continue
			}
			return fmt.Errorf("nftables flush (dns redirect cleanup): %w", err)
		}
	}
	return nil
}

func addDNSRedirectTable(c *nftables.Conn, family nftables.TableFamily, natFamily uint32, loopback []byte, port uint16) {
	table := c.AddTable(&nftables.Table{
		Family: family,
		Name:   dnsRedirectTable,
	})
	chain := c.AddChain(&nftables.Chain{
		Name:     dnsRedirectChain,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})

	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: dnsMarkRuleExprs(),
	})

	for _, proto := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
		c.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: dnsRedirectRuleExprs(proto, natFamily, loopback, port),
		})
	}
}

// dnsMarkRuleExprs accepts packets carrying DNSRedirectMark (our own upstream
// queries). Meta values are loaded into registers in host byte order, so the
// comparison data must be little-endian — big-endian bytes were interpreted
// by the kernel as the byte-swapped mark (0x57510000 instead of 0x5157).
func dnsMarkRuleExprs() []expr.Any {
	var markBytes [4]byte
	binary.LittleEndian.PutUint32(markBytes[:], DNSRedirectMark)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: markBytes[:]},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// dnsRedirectRuleExprs matches DNS traffic (destination port 53 — NOT the
// interceptor's listen port) and DNATs it to loopback:<port>.
func dnsRedirectRuleExprs(proto byte, natFamily uint32, loopback []byte, port uint16) []expr.Any {
	var matchPort [2]byte
	binary.BigEndian.PutUint16(matchPort[:], 53)
	var targetPort [2]byte
	binary.BigEndian.PutUint16(targetPort[:], port)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: matchPort[:2]},
		&expr.Immediate{Register: 1, Data: loopback},
		&expr.Immediate{Register: 2, Data: targetPort[:2]},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: natFamily, RegAddrMin: 1, RegProtoMin: 2},
	}
}
