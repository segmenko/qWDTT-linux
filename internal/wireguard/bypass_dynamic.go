//go:build linux

package wireguard

import (
	"net"
	"sort"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

type dynamicEntry struct {
	expiry time.Time
	gw     Gateway
}

// ExistingRoute describes one kernel route for an exact CIDR as currently
// installed in the FIB (by us or by anyone else).
type ExistingRoute struct {
	CIDR string
	Gw   net.IP
}

// DynamicRoutes tracks kernel bypass routes installed dynamically from DNS
// answers (see internal/connect DNS interceptor), with per-route TTL expiry.
// It is separate from the static splitRoutes set: static reload/teardown does
// not clear dynamic routes, and vice versa. All methods are concurrency-safe.
//
// Route installation is conservative to avoid races with other routing
// daemons (e.g. Tailscale): a route is only installed when no foreign route
// for the same prefix exists in the FIB, installation is verified with a FIB
// lookup afterwards (and rolled back if a foreign route won), and removal
// targets exactly the (CIDR, gateway) pair we installed.
type DynamicRoutes struct {
	mu           sync.Mutex
	entries      map[string]dynamicEntry // CIDR -> entry
	now          func() time.Time
	gateways     func() (Gateway, Gateway)
	install      func(cidr string, gw Gateway) error
	remove       func(cidr string, gw Gateway) error
	listExisting func(cidr string) []ExistingRoute
	lookup       func(ip net.IP) (gw Gateway, ok bool)
	onChange     func(cidrs []string)
	stopCh       chan struct{}
	doneCh       chan struct{}
	stopped      bool
}

// DynamicRouteOption customizes a DynamicRoutes (used mainly in tests).
type DynamicRouteOption func(*DynamicRoutes)

func WithDynamicNow(now func() time.Time) DynamicRouteOption {
	return func(d *DynamicRoutes) { d.now = now }
}

func WithDynamicGateways(gw func() (Gateway, Gateway)) DynamicRouteOption {
	return func(d *DynamicRoutes) { d.gateways = gw }
}

func WithDynamicFuncs(install func(cidr string, gw Gateway) error, remove func(cidr string, gw Gateway) error) DynamicRouteOption {
	return func(d *DynamicRoutes) {
		d.install = install
		d.remove = remove
	}
}

func WithDynamicExistingRoutes(list func(cidr string) []ExistingRoute) DynamicRouteOption {
	return func(d *DynamicRoutes) { d.listExisting = list }
}

func WithDynamicLookup(lookup func(ip net.IP) (gw Gateway, ok bool)) DynamicRouteOption {
	return func(d *DynamicRoutes) { d.lookup = lookup }
}

// SetOnChange registers a callback invoked (without the internal lock held)
// after the tracked set changes, with the full snapshot of tracked CIDRs.
// Used to persist dynamic routes into the split-cfg state file so disconnect
// orphan cleanup can find them even after SIGKILL.
func (d *DynamicRoutes) SetOnChange(fn func(cidrs []string)) {
	d.mu.Lock()
	d.onChange = fn
	d.mu.Unlock()
}

func (d *DynamicRoutes) snapshotLocked() []string {
	out := make([]string, 0, len(d.entries))
	for cidr := range d.entries {
		out = append(out, cidr)
	}
	sort.Strings(out)
	return out
}

func (d *DynamicRoutes) notifyChange(snapshot []string) {
	d.mu.Lock()
	fn := d.onChange
	d.mu.Unlock()
	if fn != nil {
		fn(snapshot)
	}
}

// NewDynamicRoutes creates a DynamicRoutes and starts its expiry goroutine.
func NewDynamicRoutes(opts ...DynamicRouteOption) *DynamicRoutes {
	d := &DynamicRoutes{
		entries:  make(map[string]dynamicEntry),
		now:      time.Now,
		gateways: DefaultGatewayRoutes,
		install: func(cidr string, gw Gateway) error {
			return routeViaGateway(cidr, gw)
		},
		remove: func(cidr string, gw Gateway) error {
			return netlink.RouteDel(&netlink.Route{Dst: cidrNet(cidr), Gw: gw.IP, LinkIndex: gw.LinkIndex})
		},
		listExisting: func(cidr string) []ExistingRoute {
			want := cidrNet(cidr)
			if want == nil {
				return nil
			}
			routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
			if err != nil {
				return nil
			}
			var out []ExistingRoute
			for _, r := range routes {
				if r.Dst != nil && r.Dst.String() == want.String() {
					out = append(out, ExistingRoute{CIDR: cidr, Gw: r.Gw})
				}
			}
			return out
		},
		lookup: func(ip net.IP) (Gateway, bool) {
			routes, err := netlink.RouteGet(ip)
			if err != nil || len(routes) == 0 {
				return Gateway{}, false
			}
			return Gateway{IP: routes[0].Gw, LinkIndex: routes[0].LinkIndex}, true
		},
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	for _, o := range opts {
		o(d)
	}
	go d.expireLoop()
	return d
}

// clampTTL bounds a DNS TTL for route lifetime.
func clampTTL(ttl time.Duration) time.Duration {
	if ttl < time.Minute {
		return time.Minute
	}
	if ttl > time.Hour {
		return time.Hour
	}
	return ttl
}

// AddIPs installs (or refreshes) host routes for the given IPs with the given
// TTL and returns the CIDRs that were installed/refreshed.
func (d *DynamicRoutes) AddIPs(ips []string, ttl time.Duration) []string {
	cidrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		cidrs = append(cidrs, toCIDRRoute(ip))
	}
	return d.AddCIDRs(cidrs, ttl)
}

func ipEqual(a, b net.IP) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}

// AddCIDRs installs (or refreshes) routes for the given CIDRs with the given
// TTL and returns the CIDRs that were installed/refreshed. CIDRs without a
// gateway for their family, and CIDRs that already have a foreign route in
// the FIB, are skipped.
func (d *DynamicRoutes) AddCIDRs(cidrs []string, ttl time.Duration) []string {
	if len(cidrs) == 0 {
		return nil
	}
	gw4, gw6 := d.gateways()
	ttl = clampTTL(ttl)
	exp := d.now().Add(ttl)

	var installed []string
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return nil
	}
	seen := make(map[string]bool, len(cidrs))
	for _, cidr := range cidrs {
		if cidr == "" || seen[cidr] {
			continue
		}
		seen[cidr] = true
		ipnet := cidrNet(cidr)
		if ipnet == nil {
			continue
		}
		// Already tracked and unexpired: just refresh expiry without
		// re-installing (per-query DNS answers would spam netlink).
		if cur, ok := d.entries[cidr]; ok && cur.expiry.After(d.now()) {
			d.entries[cidr] = dynamicEntry{expiry: exp, gw: cur.gw}
			installed = append(installed, cidr)
			continue
		}
		// Foreign route for the same prefix exists (installed by another
		// routing daemon or the user): respect it, do not compete.
		foreign := false
		for _, er := range d.listExisting(cidr) {
			if _, ours := d.entries[er.CIDR]; !ours {
				foreign = true
				break
			}
		}
		if foreign {
			continue
		}
		var gw Gateway
		if ipnet.IP.To4() != nil {
			gw = gw4
		} else {
			gw = gw6
		}
		if gw.IP == nil {
			continue
		}
		if err := d.install(cidr, gw); err != nil {
			continue
		}
		// Verify our route is the one the FIB actually chooses; if a
		// foreign route won the race, roll ours back.
		if chosenGw, ok := d.lookup(ipnet.IP); !ok || !ipEqual(chosenGw.IP, gw.IP) {
			_ = d.remove(cidr, gw)
			continue
		}
		d.entries[cidr] = dynamicEntry{expiry: exp, gw: gw}
		installed = append(installed, cidr)
	}
	snapshot := d.snapshotLocked()
	d.mu.Unlock()

	if len(installed) > 0 {
		d.notifyChange(snapshot)
	}
	return installed
}

// expireDue deletes routes whose expiry has passed. Returns count removed.
func (d *DynamicRoutes) expireDue() int {
	now := d.now()
	type dueEntry struct {
		cidr string
		gw   Gateway
	}
	var due []dueEntry
	d.mu.Lock()
	for cidr, e := range d.entries {
		if !e.expiry.After(now) {
			due = append(due, dueEntry{cidr, e.gw})
			delete(d.entries, cidr)
		}
	}
	snapshot := d.snapshotLocked()
	d.mu.Unlock()

	for _, de := range due {
		_ = d.remove(de.cidr, de.gw)
	}
	if len(due) > 0 {
		d.notifyChange(snapshot)
	}
	return len(due)
}

func (d *DynamicRoutes) expireLoop() {
	defer close(d.doneCh)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-t.C:
			d.expireDue()
		}
	}
}

// Stop cancels the expiry goroutine and removes all tracked dynamic routes.
func (d *DynamicRoutes) Stop() {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.stopped = true
	d.mu.Unlock()

	close(d.stopCh)
	<-d.doneCh

	d.mu.Lock()
	type stopEntry struct {
		cidr string
		gw   Gateway
	}
	var all []stopEntry
	for cidr, e := range d.entries {
		all = append(all, stopEntry{cidr, e.gw})
	}
	d.entries = make(map[string]dynamicEntry)
	d.mu.Unlock()

	for _, se := range all {
		_ = d.remove(se.cidr, se.gw)
	}
	d.notifyChange([]string{})
}

// Len reports the number of currently tracked dynamic routes.
func (d *DynamicRoutes) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.entries)
}
