//go:build linux

package wireguard

import (
	"net"
	"sync"
	"testing"
	"time"
)

type fakeRouteOps struct {
	mu        sync.Mutex
	installed []string
	removed   []string
}

func (f *fakeRouteOps) install(cidr string, gw Gateway) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installed = append(f.installed, cidr+" via "+gw.IP.String())
	return nil
}

func (f *fakeRouteOps) remove(cidr string, gw Gateway) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, cidr)
	return nil
}

func fakeLookup(ip net.IP) (Gateway, bool) {
	if ip.To4() != nil {
		return Gateway{IP: net.ParseIP("192.0.2.1")}, true
	}
	return Gateway{IP: net.ParseIP("2001:db8::1")}, true
}

func noExisting(cidr string) []ExistingRoute { return nil }

func TestDynamicRoutesAddExpireStop(t *testing.T) {
	ops := &fakeRouteOps{}
	now := time.Unix(1_700_000_000, 0)
	d := NewDynamicRoutes(
		WithDynamicNow(func() time.Time { return now }),
		WithDynamicGateways(func() (Gateway, Gateway) {
			return Gateway{IP: net.ParseIP("192.0.2.1")}, Gateway{IP: net.ParseIP("2001:db8::1")}
		}),
		WithDynamicFuncs(ops.install, ops.remove),
		WithDynamicExistingRoutes(noExisting),
		WithDynamicLookup(fakeLookup),
	)

	got := d.AddIPs([]string{"93.184.216.34", "93.184.216.34", "2001:db8:1::1"}, 300*time.Second)
	if len(got) != 2 {
		t.Fatalf("installed = %v, want 2 routes", got)
	}
	if d.Len() != 2 {
		t.Fatalf("tracked = %d, want 2", d.Len())
	}

	// Refresh extends expiry.
	now = now.Add(200 * time.Second)
	d.AddIPs([]string{"93.184.216.34"}, 300*time.Second)

	// At +400s from start: first batch would expire at +300, refreshed at +500.
	now = now.Add(200 * time.Second)
	if n := d.expireDue(); n != 1 {
		t.Fatalf("expireDue removed %d, want 1 (only unrefreshed v6)", n)
	}
	if d.Len() != 1 {
		t.Fatalf("tracked after expire = %d, want 1", d.Len())
	}

	// Stop removes the rest, idempotent.
	d.Stop()
	d.Stop()
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if len(ops.removed) != 2 {
		t.Fatalf("removed = %v, want 2 total", ops.removed)
	}
}

func TestDynamicRoutesNoGatewaySkipsFamily(t *testing.T) {
	ops := &fakeRouteOps{}
	d := NewDynamicRoutes(
		WithDynamicGateways(func() (Gateway, Gateway) { return Gateway{IP: net.ParseIP("192.0.2.1")}, Gateway{} }),
		WithDynamicFuncs(ops.install, ops.remove),
		WithDynamicExistingRoutes(noExisting),
		WithDynamicLookup(fakeLookup),
	)
	defer d.Stop()

	got := d.AddCIDRs([]string{"198.51.100.0/24", "2001:db8::/32"}, time.Minute)
	if len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("installed = %v, want only v4 CIDR", got)
	}
}

func TestDynamicRoutesSkipsForeignRoute(t *testing.T) {
	ops := &fakeRouteOps{}
	d := NewDynamicRoutes(
		WithDynamicGateways(func() (Gateway, Gateway) { return Gateway{IP: net.ParseIP("192.0.2.1")}, Gateway{} }),
		WithDynamicFuncs(ops.install, ops.remove),
		WithDynamicExistingRoutes(func(cidr string) []ExistingRoute {
			// Foreign route (e.g. installed by Tailscale) for the same prefix.
			return []ExistingRoute{{CIDR: cidr, Gw: net.ParseIP("100.100.100.100")}}
		}),
		WithDynamicLookup(fakeLookup),
	)
	defer d.Stop()

	got := d.AddIPs([]string{"203.0.113.9"}, time.Minute)
	if len(got) != 0 {
		t.Fatalf("installed = %v, want foreign route respected (skip)", got)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if len(ops.installed) != 0 {
		t.Fatalf("install called despite foreign route: %v", ops.installed)
	}
}

func TestDynamicRoutesPostCheckRollback(t *testing.T) {
	ops := &fakeRouteOps{}
	d := NewDynamicRoutes(
		WithDynamicGateways(func() (Gateway, Gateway) { return Gateway{IP: net.ParseIP("192.0.2.1")}, Gateway{} }),
		WithDynamicFuncs(ops.install, ops.remove),
		WithDynamicExistingRoutes(noExisting),
		// FIB lookup chooses a different gateway than ours (foreign won).
		WithDynamicLookup(func(ip net.IP) (Gateway, bool) { return Gateway{IP: net.ParseIP("198.51.100.1")}, true }),
	)
	defer d.Stop()

	got := d.AddIPs([]string{"203.0.113.9"}, time.Minute)
	if len(got) != 0 {
		t.Fatalf("installed = %v, want rollback on lost race", got)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if len(ops.installed) != 1 || len(ops.removed) != 1 {
		t.Fatalf("installed=%v removed=%v, want install then rollback remove", ops.installed, ops.removed)
	}
}

func TestDynamicRoutesOnChange(t *testing.T) {
	ops := &fakeRouteOps{}
	d := NewDynamicRoutes(
		WithDynamicGateways(func() (Gateway, Gateway) { return Gateway{IP: net.ParseIP("192.0.2.1")}, Gateway{} }),
		WithDynamicFuncs(ops.install, ops.remove),
		WithDynamicExistingRoutes(noExisting),
		WithDynamicLookup(fakeLookup),
	)
	var snapshots [][]string
	d.SetOnChange(func(cidrs []string) {
		snapshots = append(snapshots, append([]string(nil), cidrs...))
	})

	d.AddIPs([]string{"203.0.113.9"}, time.Minute)
	if len(snapshots) != 1 || len(snapshots[0]) != 1 || snapshots[0][0] != "203.0.113.9/32" {
		t.Fatalf("snapshots after add = %v", snapshots)
	}
	d.Stop()
	if len(snapshots) != 2 || len(snapshots[1]) != 0 {
		t.Fatalf("snapshots after stop = %v, want final empty", snapshots)
	}
}
