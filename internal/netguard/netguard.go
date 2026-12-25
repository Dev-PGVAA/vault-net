package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var blockedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",          // Current network
	"10.0.0.0/8",         // RFC1918
	"100.64.0.0/10",      // CGNAT / Tailscale
	"127.0.0.0/8",        // Loopback
	"169.254.0.0/16",     // Link-local / Cloud metadata
	"172.16.0.0/12",      // RFC1918
	"192.0.0.0/24",       // IETF protocol assignments
	"192.0.2.0/24",       // TEST-NET-1
	"192.168.0.0/16",     // RFC1918
	"198.18.0.0/15",      // Benchmarking / Fake-IP ranges
	"198.51.100.0/24",    // TEST-NET-2
	"203.0.113.0/24",     // TEST-NET-3
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved / Broadcast
	"::/128",             // Unspecified IPv6
	"::1/128",            // Loopback IPv6
	"64:ff9b::/96",       // NAT64
	"64:ff9b:1::/48",     // Local-use NAT64
	"100::/64",           // Discard
	"2001::/32",          // Teredo
	"2002::/16",          // 6to4
	"fc00::/7",           // Unique local IPv6
	"fe80::/10",          // Link-local IPv6
	"ff00::/8",           // Multicast IPv6
})

var blockedHostnames = []string{
	"localhost",
	"localhost.localdomain",
	"metadata.google.internal",
	"instance-data",
	"wpad",
}

// Guard enforces egress destination safety (anti-SSRF, anti-LAN, anti-IPv6, anti-rebinding).
type Guard struct {
	AllowIPv6 bool
	hostAddrs map[netip.Addr]bool
}

// New creates a Guard and snapshots current host interface addresses for DNS-rebinding defense.
func New() *Guard {
	g := &Guard{
		AllowIPv6: false,
		hostAddrs: make(map[netip.Addr]bool),
	}
	g.RefreshHostAddrs()
	return g
}

// RefreshHostAddrs updates the set of local NIC addresses to block rebinding back to the host.
func (g *Guard) RefreshHostAddrs() {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	fresh := make(map[netip.Addr]bool)
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
			fresh[addr.Unmap()] = true
		}
	}
	g.hostAddrs = fresh
}

// CheckHost validates a target host (IP literal or domain name) before forwarding through a Safebox.
func (g *Guard) CheckHost(host string) error {
	h := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return fmt.Errorf("netguard: empty destination host")
	}

	// Literal IP check (including IPv4-mapped IPv6)
	if addr, err := netip.ParseAddr(h); err == nil {
		return g.CheckAddr(addr)
	}

	for _, bad := range blockedHostnames {
		if h == bad || strings.HasSuffix(h, "."+bad) {
			return fmt.Errorf("netguard: blocked local/metadata hostname %q", h)
		}
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".home.arpa", ".corp", ".localhost"} {
		if strings.HasSuffix(h, suffix) {
			return fmt.Errorf("netguard: blocked private domain suffix %q", h)
		}
	}
	return nil
}

// CheckAddr validates an IP address against private/metadata/IPv6/host-interface rules.
func (g *Guard) CheckAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("netguard: invalid ip")
	}
	if addr.Is6() && !g.AllowIPv6 {
		return fmt.Errorf("netguard: ipv6 egress suppressed (%s)", addr.String())
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("netguard: blocked private/reserved range %s (%s)", p.String(), addr.String())
		}
	}
	if g.hostAddrs[addr] {
		return fmt.Errorf("netguard: blocked host interface address (%s)", addr.String())
	}
	return nil
}

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}
