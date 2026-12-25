package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"vaultnet/internal/types"
)

// BuildVaultSingBoxConfig builds a modern sing-box 1.14+ Fail-Closed config for one Safebox sidecar.
// Backwards-compatible wrapper for a single transit node + optional exit hop.
func BuildVaultSingBoxConfig(vault types.VaultConfig, transit types.ProxyNode, exitHop *types.ProxyNode) ([]byte, error) {
	return BuildVaultChainSingBoxConfig(vault, []types.ProxyNode{transit}, vault.TransitStrategy, exitHop)
}

// BuildVaultChainSingBoxConfig builds a sing-box 1.14+ Fail-Closed config supporting a
// Multi-Node Transit Pool (urltest lowest-latency or priority fallback) chained to a Pinned Final Exit.
func BuildVaultChainSingBoxConfig(
	vault types.VaultConfig,
	transitPool []types.ProxyNode,
	strategy types.TransitStrategy,
	exitHop *types.ProxyNode,
) ([]byte, error) {
	if vault.SidecarPort <= 0 {
		return nil, errors.New("invalid vault sidecar port")
	}
	if len(transitPool) == 0 {
		return nil, errors.New("at least one transit node is required")
	}

	physNIC := strings.TrimSpace(vault.PhysicalNIC)
	if physNIC == "" {
		physNIC = DetectPhysicalNIC()
	}

	directBootstrap := map[string]any{
		"type": "direct",
		"tag":  "direct-bootstrap",
	}
	if physNIC != "" {
		directBootstrap["bind_interface"] = physNIC
	}

	outbounds, endpoints, transitTag, err := compileTransitOutbounds(directBootstrap, "vault-transit", transitPool, strategy, physNIC)
	if err != nil {
		return nil, err
	}

	finalTag := transitTag
	if exitHop != nil {
		if exitHop.Protocol == types.ProtoWireGuard {
			ep, err := wireGuardEndpoint("vault-exit", *exitHop, transitTag, "")
			if err != nil {
				return nil, fmt.Errorf("exit hop endpoint: %w", err)
			}
			endpoints = append(endpoints, ep)
		} else {
			hopOut, err := nodeToOutbound("vault-exit", *exitHop, transitTag, "")
			if err != nil {
				return nil, fmt.Errorf("exit hop outbound: %w", err)
			}
			outbounds = append(outbounds, hopOut)
		}
		finalTag = "vault-exit"
	}

	remotePrimary := firstNonEmpty(vault.CustomRemoteDoH, "1.1.1.1")
	dohHost1, dohPath1 := parseDoHEndpoint(remotePrimary)
	upstreamDomains, upstreamCIDRs := collectUpstreamBypasses(transitPool, exitHop)

	dnsRules := []map[string]any{}
	if len(upstreamDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain": upstreamDomains,
			"server": "bootstrap-doh",
		})
	}

	vaultRules := []map[string]any{
		{"action": "sniff"},
	}
	if len(upstreamCIDRs) > 0 {
		vaultRules = append(vaultRules, map[string]any{
			"ip_cidr":  upstreamCIDRs,
			"outbound": "direct-bootstrap",
		})
	}
	if len(upstreamDomains) > 0 {
		vaultRules = append(vaultRules, map[string]any{
			"domain":   upstreamDomains,
			"outbound": "direct-bootstrap",
		})
	}
	vaultDNSStrategy := "ipv4_only"
	if vault.AllowIPv6 {
		vaultDNSStrategy = "prefer_ipv6"
	}
	vaultRules = append(vaultRules,
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	)
	if !vault.AllowIPv6 {
		vaultRules = append(vaultRules, map[string]any{"ip_cidr": []string{"::/0"}, "action": "reject"})
	}
	vaultRules = append(vaultRules,
		map[string]any{"ip_is_private": true, "action": "reject"},
		map[string]any{
			"network":  []string{"tcp", "udp"},
			"action":   "resolve",
			"server":   "remote-doh-1",
			"strategy": vaultDNSStrategy,
		},
	)

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"tag":    "bootstrap-doh",
					"type":   "udp",
					"server": "77.88.8.8",
					"detour": "direct-bootstrap",
				},
				buildDoHServer("remote-doh-1", dohHost1, dohPath1, finalTag),
				buildDoHServer("remote-doh-2", "9.9.9.9", "/dns-query", finalTag),
			},
			"rules":    dnsRules,
			"final":    "remote-doh-1",
			"strategy": vaultDNSStrategy,
		},
		"inbounds": []map[string]any{
			{
				"type":        "mixed",
				"tag":         "egress-gate-in",
				"listen":      "127.0.0.1",
				"listen_port": vault.SidecarPort,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "bootstrap-doh",
			"rules":                   vaultRules,
			"final":                   finalTag,
		},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}

	return json.MarshalIndent(cfg, "", "  ")
}

// BuildSystemPreflightSingBoxConfig builds an unprivileged localhost mixed-inbound sing-box config
// using the exact System VPN chain so VaultNet can verify upstream connectivity before touching utun99.
func BuildSystemPreflightSingBoxConfig(
	routing types.RoutingConfig,
	transitPool []types.ProxyNode,
	exitHop *types.ProxyNode,
	listenPort int,
) ([]byte, error) {
	v := types.VaultConfig{
		ID:              "system-preflight",
		SidecarPort:     listenPort,
		PhysicalNIC:     routing.PhysicalNIC,
		TransitStrategy: routing.TransitStrategy,
		AllowIPv6:       routing.DNS.Strategy == "prefer_ipv6",
		CustomRemoteDoH: firstNonEmpty(routing.DNS.RemoteDoH, routing.RemoteDoH, "1.1.1.1"),
	}
	return BuildVaultChainSingBoxConfig(v, transitPool, routing.TransitStrategy, exitHop)
}

// BuildSystemVPNSingBoxConfig builds a modern sing-box 1.14+ TUN config for the daily-driver system VPN.
func BuildSystemVPNSingBoxConfig(routing types.RoutingConfig, transit types.ProxyNode, exitHop *types.ProxyNode) ([]byte, error) {
	return BuildSystemVPNChainConfig(routing, []types.ProxyNode{transit}, exitHop)
}

// BuildSystemVPNChainConfig supports a multi-node transit pool chained to a pinned final exit for System TUN.
func BuildSystemVPNChainConfig(routing types.RoutingConfig, transitPool []types.ProxyNode, exitHop *types.ProxyNode) ([]byte, error) {
	if routing.Mode == types.RoutingProxyOnly {
		return nil, errors.New("system VPN disabled in proxy_only mode")
	}
	if len(transitPool) == 0 {
		return nil, errors.New("at least one proxy node is required")
	}
	tunName := strings.TrimSpace(routing.TUNInterface)
	if tunName == "" {
		tunName = "utun99"
	}
	remoteDoH := firstNonEmpty(routing.DNS.RemoteDoH, routing.RemoteDoH, "1.1.1.1")
	strategy := firstNonEmpty(routing.DNS.Strategy, "ipv4_only")
	bootstrapIP := selectReliableBootstrapIP(routing.DNS.BootstrapServers)

	physNIC := strings.TrimSpace(routing.PhysicalNIC)
	if physNIC == "" {
		physNIC = DetectPhysicalNIC()
	}
	directOut := map[string]any{
		"type": "direct",
		"tag":  "direct",
	}
	if physNIC != "" {
		directOut["bind_interface"] = physNIC
	}

	outbounds, endpoints, transitTag, err := compileTransitOutbounds(directOut, "proxy-transit", transitPool, routing.TransitStrategy, physNIC)
	if err != nil {
		return nil, err
	}

	proxyTag := transitTag
	if exitHop != nil {
		if exitHop.Protocol == types.ProtoWireGuard {
			ep, err := wireGuardEndpoint("proxy-exit", *exitHop, transitTag, "")
			if err != nil {
				return nil, err
			}
			endpoints = append(endpoints, ep)
		} else {
			hopOut, err := nodeToOutbound("proxy-exit", *exitHop, transitTag, "")
			if err != nil {
				return nil, err
			}
			outbounds = append(outbounds, hopOut)
		}
		proxyTag = "proxy-exit"
	}

	upstreamDomains, upstreamCIDRs := collectUpstreamBypasses(transitPool, exitHop)

	// CRITICAL: Exempt VPN engines & upstream VPN server IPs/domains BEFORE hijack-dns
	// so Xray / sing-box / coexisting Happ Tunnel never deadlock on hijacked DNS or looped TUN routes.
	routeRules := []map[string]any{
		{"action": "sniff"},
		{"process_name": []string{"xray", "sing-box", "vaultnet-helper", "Tunnel", "Happ"}, "outbound": "direct"},
	}
	if len(upstreamCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  upstreamCIDRs,
			"outbound": "direct",
		})
	}
	if len(upstreamDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain":   upstreamDomains,
			"outbound": "direct",
		})
	}
	routeRules = append(routeRules,
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"port": []int{53}, "action": "hijack-dns"},
	)

	if strategy == "ipv4_only" {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr": []string{"::/0"},
			"action":  "reject",
		})
	}
	if routing.DNS.BlockDoT853 {
		routeRules = append(routeRules, map[string]any{
			"port":   []int{853},
			"action": "reject",
		})
	}
	if routing.RulePacks != nil && routing.RulePacks["block_quic_stun"] {
		routeRules = append(routeRules,
			map[string]any{
				"protocol": []string{"quic", "stun"},
				"action":   "reject",
			},
			// Also block raw UDP QUIC (443) and WebRTC STUN/TURN ports (3478/3479/5349/19302-19309)
			// so browsers cannot leak a secondary IPv4/WARP address via WebRTC ICE candidates.
			// Note: upstream VPN server IPs/domains are already exempted to "direct" above.
			map[string]any{
				"network": "udp",
				"port":    []int{443, 3478, 3479, 5349, 19302, 19305, 19307, 19309},
				"action":  "reject",
			},
		)
	}
	if len(routing.DNS.BlockedDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": routing.DNS.BlockedDomains,
			"action":        "reject",
		})
	}
	routeRules = append(routeRules, map[string]any{"ip_is_private": true, "outbound": "direct"})

	// Force AI desktop apps & CLI agents through proxy in Smart Split / Selective VPN
	isSplit := routing.Mode == types.RoutingSmartSplit || routing.Mode == types.RoutingSelectiveVPN
	tunnelDirectQueries := useTunnelDNSForDirectSites(routing)
	resolveStrategy := "ipv4_only"
	if strategy == "prefer_ipv6" {
		resolveStrategy = "prefer_ipv6"
	}
	if isSplit && (routing.RulePacks == nil || routing.RulePacks["ai_caged_apps"] || routing.RulePacks["google_antigravity"] || routing.RulePacks["anthropic_claude"] || routing.RulePacks["openai_codex"]) {
		aiProcs := []string{
			"T3 Code",
			"T3 Code (Nightly)",
			"T3 Code (Nightly) Helper",
			"t3-code",
			"Antigravity",
			"Antigravity Helper",
			"antigravity",
			"agy",
			"antigravity-acp",
			"language_server_macos_arm",
			"language_server_macos_x64",
			"Gemini",
			"Claude",
			"claude",
			"ChatGPT",
			"Cursor",
			"Windsurf",
			"codex",
			"Perplexity",
			"Notion",
		}
		if resolveStrategy != "" {
			routeRules = append(routeRules, map[string]any{
				"process_name": aiProcs,
				"action":       "resolve",
				"server":       "remote-doh",
				"strategy":     resolveStrategy,
			})
		}
		routeRules = append(routeRules, map[string]any{
			"process_name": aiProcs,
			"outbound":     proxyTag,
		})
	}

	// Telegram IP CIDRs when telegram_proxy rule pack is enabled
	if isSplit && routing.RulePacks != nil && routing.RulePacks["telegram_proxy"] {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr": []string{
				"149.154.160.0/20",
				"91.108.4.0/22",
				"91.108.8.0/22",
				"91.108.12.0/22",
				"91.108.16.0/22",
				"91.108.56.0/22",
			},
			"outbound": proxyTag,
		})
	}

	// Compile granular custom route rules (domain, ip_cidr, process_name, process_path, port, protocol)
	for _, cr := range routing.CustomRules {
		if !cr.Enabled {
			continue
		}
		ruleObj, ok := compileCustomRouteRule(cr, proxyTag)
		if ok {
			if cr.MatchType != "ip_cidr" {
				switch {
				case cr.Outbound == "direct" && tunnelDirectQueries:
					routeRules = append(routeRules, siteResolveRule(ruleObj))
				case cr.Outbound == "proxy" && resolveStrategy != "":
					resRule := siteResolveRule(ruleObj)
					resRule["server"] = "remote-doh"
					resRule["strategy"] = resolveStrategy
					routeRules = append(routeRules, resRule)
				}
			}
			routeRules = append(routeRules, ruleObj)
		}
	}

	proxyDoms, directDoms := EffectiveProxyAndDirectDomains(routing)
	directDomainRule := map[string]any{"domain_suffix": directDoms, "outbound": "direct"}
	finalOutbound := proxyTag
	switch routing.Mode {
	case types.RoutingSmartSplit:
		if len(proxyDoms) > 0 {
			if resolveStrategy != "" {
				routeRules = append(routeRules, map[string]any{
					"domain_suffix": proxyDoms,
					"action":        "resolve",
					"server":        "remote-doh",
					"strategy":      resolveStrategy,
				})
			}
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": proxyDoms,
				"outbound":      proxyTag,
			})
		}
		if len(directDoms) > 0 {
			if tunnelDirectQueries {
				routeRules = append(routeRules, siteResolveRule(directDomainRule))
			}
			routeRules = append(routeRules, directDomainRule)
		}
		if resolveStrategy != "" {
			routeRules = append(routeRules, map[string]any{
				"network":  []string{"tcp", "udp"},
				"action":   "resolve",
				"server":   "remote-doh",
				"strategy": resolveStrategy,
			})
		}
	case types.RoutingSelectiveVPN:
		finalOutbound = "direct"
		if len(directDoms) > 0 {
			if tunnelDirectQueries {
				routeRules = append(routeRules, siteResolveRule(directDomainRule))
			}
			routeRules = append(routeRules, directDomainRule)
		}
		if len(proxyDoms) > 0 {
			if resolveStrategy != "" {
				routeRules = append(routeRules, map[string]any{
					"domain_suffix": proxyDoms,
					"action":        "resolve",
					"server":        "remote-doh",
					"strategy":      resolveStrategy,
				})
			}
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": proxyDoms,
				"outbound":      proxyTag,
			})
		}
		if tunnelDirectQueries {
			routeRules = append(routeRules, siteResolveRule(map[string]any{"network": []string{"tcp", "udp"}}))
		}
	default: // RoutingFullTunnel
		if resolveStrategy != "" {
			routeRules = append(routeRules, map[string]any{
				"network":  []string{"tcp", "udp"},
				"action":   "resolve",
				"server":   "remote-doh",
				"strategy": resolveStrategy,
			})
		}
	}

	rHost, rPath := parseDoHEndpoint(remoteDoH)
	dnsServers := []map[string]any{
		{
			"tag":    "bootstrap-doh",
			"type":   "udp",
			"server": bootstrapIP,
			"detour": "direct",
		},
		buildDoHServer("remote-doh", rHost, rPath, proxyTag),
	}
	backups := routing.DNS.BackupDoHs
	if len(backups) == 0 {
		backups = routing.BackupDoHs
	}
	for i, b := range backups {
		if i >= 3 || strings.TrimSpace(b) == "" {
			continue
		}
		bh, bp := parseDoHEndpoint(b)
		dnsServers = append(dnsServers, buildDoHServer(fmt.Sprintf("remote-doh-backup-%d", i+1), bh, bp, proxyTag))
	}
	if len(routing.DNS.StaticHosts) > 0 {
		dnsServers = append(dnsServers, map[string]any{
			"tag":        "static-hosts",
			"type":       "hosts",
			"predefined": routing.DNS.StaticHosts,
		})
	}
	// FakeIP (198.18.0.0/15) preserves destination domain names into TUN so sing-box's
	// prefer_ipv6 resolver can actually dial IPv6 exits instead of being pinned to client IPv4 literals.
	// Direct domains stay on real remote-doh/bootstrap-doh answers so local sites/banking get real IPs.
	useFakeIP := routing.DNS.FakeIP
	if useFakeIP {
		fakeIPServer := map[string]any{
			"tag":         "fakeip-dns",
			"type":        "fakeip",
			"inet4_range": "198.18.0.0/15",
		}
		if strategy != "ipv4_only" {
			fakeIPServer["inet6_range"] = "fc00::/18"
		}
		dnsServers = append(dnsServers, fakeIPServer)
	}

	dnsRules := []map[string]any{}
	if len(upstreamDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain": upstreamDomains,
			"server": "bootstrap-doh",
		})
	}
	if len(routing.DNS.StaticHosts) > 0 {
		hostKeys := make([]string, 0, len(routing.DNS.StaticHosts))
		for k := range routing.DNS.StaticHosts {
			hostKeys = append(hostKeys, k)
		}
		dnsRules = append(dnsRules, map[string]any{
			"domain": hostKeys,
			"server": "static-hosts",
		})
	}
	if len(routing.DNS.BlockedDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": routing.DNS.BlockedDomains,
			"action":        "reject",
		})
	}
	directDNSServer := "bootstrap-doh"
	if tunnelDirectQueries {
		directDNSServer = "remote-doh"
	}
	if isSplit && len(directDoms) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": directDoms,
			"server":        directDNSServer,
		})
	}
	switch routing.Mode {
	case types.RoutingSelectiveVPN:
		if len(proxyDoms) > 0 {
			if useFakeIP {
				dnsRules = append(dnsRules, map[string]any{
					"domain_suffix": proxyDoms,
					"query_type":    []string{"A", "AAAA"},
					"server":        "fakeip-dns",
				})
			}
			dnsRules = append(dnsRules, map[string]any{
				"domain_suffix": proxyDoms,
				"server":        "remote-doh",
			})
		}
	default: // RoutingSmartSplit & RoutingFullTunnel
		if useFakeIP {
			dnsRules = append(dnsRules, map[string]any{
				"query_type": []string{"A", "AAAA"},
				"server":     "fakeip-dns",
			})
		}
	}

	dnsFinal := "remote-doh"
	if routing.Mode == types.RoutingSelectiveVPN && !tunnelDirectQueries {
		dnsFinal = "bootstrap-doh"
	}

	strictRoute := true
	if routing.StrictRoute != nil {
		strictRoute = *routing.StrictRoute
	}
	tunAddresses := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
	tunInbound := map[string]any{
		"type":           "tun",
		"tag":            "vaultnet-tun",
		"interface_name": tunName,
		"address":        tunAddresses,
		"auto_route":     true,
		"strict_route":   strictRoute,
		"stack":          "system",
	}
	if len(upstreamCIDRs) > 0 {
		tunInbound["route_exclude_address"] = upstreamCIDRs
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    dnsFinal,
			"strategy": strategy,
		},
		"inbounds": []map[string]any{
			tunInbound,
			{
				"type":        "mixed",
				"tag":         "system-mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 24880,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface":   true,
			"default_domain_resolver": "bootstrap-doh",
			"rules":                   routeRules,
			"final":                   finalOutbound,
		},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}

	return json.MarshalIndent(cfg, "", "  ")
}

// siteResolveRule uses the DNS rules and final server (including static-hosts),
// preferring IPv4 for direct physical-NIC connections so IPv4-only local ISPs never stall on AAAA.
func siteResolveRule(routeRule map[string]any) map[string]any {
	resolve := make(map[string]any, len(routeRule)+2)
	for key, value := range routeRule {
		if key != "outbound" {
			resolve[key] = value
		}
	}
	resolve["action"] = "resolve"
	resolve["strategy"] = "prefer_ipv4"
	return resolve
}

// compileTransitOutbounds builds either a single transit outbound/endpoint or a urltest pool over 2..N transit nodes.
func compileTransitOutbounds(
	directOut map[string]any,
	baseTag string,
	pool []types.ProxyNode,
	strategy types.TransitStrategy,
	physNIC string,
) ([]map[string]any, []map[string]any, string, error) {
	outbounds := []map[string]any{directOut}
	var endpoints []map[string]any
	if len(pool) == 1 {
		if pool[0].Protocol == types.ProtoWireGuard {
			ep, err := wireGuardEndpoint(baseTag, pool[0], "", physNIC)
			if err != nil {
				return nil, nil, "", err
			}
			endpoints = append(endpoints, ep)
			return outbounds, endpoints, baseTag, nil
		}
		out, err := nodeToOutbound(baseTag, pool[0], "", physNIC)
		if err != nil {
			return nil, nil, "", err
		}
		outbounds = append(outbounds, out)
		return outbounds, endpoints, baseTag, nil
	}

	memberTags := make([]string, 0, len(pool))
	for i, n := range pool {
		tag := fmt.Sprintf("%s-%d", baseTag, i+1)
		if n.Protocol == types.ProtoWireGuard {
			ep, err := wireGuardEndpoint(tag, n, "", physNIC)
			if err != nil {
				return nil, nil, "", fmt.Errorf("transit node %q: %w", n.Name, err)
			}
			endpoints = append(endpoints, ep)
			memberTags = append(memberTags, tag)
			continue
		}
		out, err := nodeToOutbound(tag, n, "", physNIC)
		if err != nil {
			return nil, nil, "", fmt.Errorf("transit node %q: %w", n.Name, err)
		}
		outbounds = append(outbounds, out)
		memberTags = append(memberTags, tag)
	}

	tolerance := 50
	if strategy == types.TransitFailover {
		// High tolerance keeps the first healthy node pinned in priority order until it actually fails.
		tolerance = 5000
	}
	poolTag := baseTag + "-pool"
	outbounds = append(outbounds, map[string]any{
		"type":                        "urltest",
		"tag":                         poolTag,
		"outbounds":                   memberTags,
		"url":                         "https://cp.cloudflare.com/generate_204",
		"interval":                    "30s",
		"tolerance":                   tolerance,
		"interrupt_exist_connections": false,
	})
	return outbounds, endpoints, poolTag, nil
}

func wireGuardEndpoint(tag string, n types.ProxyNode, detour, bindInterface string) (map[string]any, error) {
	if strings.TrimSpace(n.PrivateKey) == "" || strings.TrimSpace(n.PublicKey) == "" {
		return nil, errors.New("wireguard node requires private_key and public_key")
	}
	dialServer := n.Server
	if _, err := netip.ParseAddr(n.Server); err != nil && len(n.UpstreamIPs) > 0 && !isForbiddenLocalHost(n.Server) {
		dialServer = n.UpstreamIPs[0]
	}
	port := n.Port
	if port <= 0 {
		port = 51820
	}
	var addresses []string
	for _, rawAddr := range strings.Split(n.LocalAddress, ",") {
		a := strings.TrimSpace(rawAddr)
		if a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if ip, err := netip.ParseAddr(a); err == nil {
				if ip.Is6() {
					a += "/128"
				} else {
					a += "/32"
				}
			}
		}
		addresses = append(addresses, a)
	}
	if len(addresses) == 0 {
		addresses = []string{"10.0.0.2/32"}
	}
	peer := map[string]any{
		"address":     dialServer,
		"port":        port,
		"public_key":  strings.TrimSpace(n.PublicKey),
		"allowed_ips": []string{"0.0.0.0/0"},
	}
	if strings.TrimSpace(n.Password) != "" {
		peer["pre_shared_key"] = strings.TrimSpace(n.Password)
	}
	ep := map[string]any{
		"type":        "wireguard",
		"tag":         tag,
		"address":     addresses,
		"private_key": strings.TrimSpace(n.PrivateKey),
		"peers":       []map[string]any{peer},
	}
	if detour != "" {
		ep["detour"] = detour
	} else if bindInterface != "" && !isForbiddenLocalHost(dialServer) {
		ep["bind_interface"] = bindInterface
	}
	return ep, nil
}

func nodeToOutbound(tag string, n types.ProxyNode, detour, bindInterface string) (map[string]any, error) {
	dialServer := n.Server
	if _, err := netip.ParseAddr(n.Server); err != nil && len(n.UpstreamIPs) > 0 && !isForbiddenLocalHost(n.Server) {
		dialServer = n.UpstreamIPs[0]
	}
	defaultSNI := firstNonEmpty(n.SNI, n.UpstreamServer, n.Server)

	out := map[string]any{
		"tag":         tag,
		"server":      dialServer,
		"server_port": n.Port,
	}
	if detour != "" {
		out["detour"] = detour
	} else if bindInterface != "" && !isForbiddenLocalHost(dialServer) {
		// Never bind a socket targeting 127.0.0.1 (local Xray bridge) to a physical Wi-Fi/Ethernet NIC.
		out["bind_interface"] = bindInterface
	}

	switch n.Protocol {
	case types.ProtoVLESS:
		out["type"] = "vless"
		out["uuid"] = n.UUID
		if n.Flow != "" {
			out["flow"] = n.Flow
		}
		if n.SNI != "" || n.PublicKey != "" || n.Security == "tls" {
			tlsCfg := map[string]any{
				"enabled":     true,
				"server_name": defaultSNI,
				"insecure":    n.Insecure,
			}
			if n.Fingerprint != "" {
				tlsCfg["utls"] = map[string]any{
					"enabled":     true,
					"fingerprint": n.Fingerprint,
				}
			}
			if n.PublicKey != "" {
				tlsCfg["reality"] = map[string]any{
					"enabled":    true,
					"public_key": n.PublicKey,
					"short_id":   n.ShortID,
				}
			}
			out["tls"] = tlsCfg
		}
		attachTransport(out, n)
	case types.ProtoHysteria2:
		out["type"] = "hysteria2"
		out["password"] = n.Password
		if n.UpMbps > 0 {
			out["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			out["down_mbps"] = n.DownMbps
		}
		if n.Obfs != "" {
			out["obfs"] = map[string]any{
				"type":     n.Obfs,
				"password": n.ObfsPassword,
			}
		}
		out["tls"] = map[string]any{
			"enabled":     true,
			"server_name": defaultSNI,
			"alpn":        []string{"h3"},
			"insecure":    n.Insecure,
		}
	case types.ProtoTrojan:
		out["type"] = "trojan"
		out["password"] = n.Password
		out["tls"] = map[string]any{
			"enabled":     true,
			"server_name": defaultSNI,
			"insecure":    n.Insecure,
		}
		attachTransport(out, n)
	case types.ProtoVMess:
		out["type"] = "vmess"
		out["uuid"] = n.UUID
		out["security"] = firstNonEmpty(n.Method, "auto")
		out["alter_id"] = n.AlterID
		if n.SNI != "" {
			out["tls"] = map[string]any{
				"enabled":     true,
				"server_name": n.SNI,
				"insecure":    n.Insecure,
			}
		}
		attachTransport(out, n)
	case types.ProtoShadowsocks:
		out["type"] = "shadowsocks"
		out["method"] = n.Method
		out["password"] = n.Password
	case types.ProtoTUIC:
		out["type"] = "tuic"
		out["uuid"] = n.UUID
		out["password"] = n.Password
		out["congestion_control"] = firstNonEmpty(n.CongestionCtrl, "bbr")
		out["tls"] = map[string]any{
			"enabled":     true,
			"server_name": firstNonEmpty(n.SNI, n.Server),
			"insecure":    n.Insecure,
		}
	case types.ProtoSOCKS5:
		out["type"] = "socks"
		out["version"] = "5"
		if n.Username != "" {
			out["username"] = n.Username
			out["password"] = n.Password
		}
	case types.ProtoHTTP:
		out["type"] = "http"
		if n.Username != "" {
			out["username"] = n.Username
			out["password"] = n.Password
		}
	case types.ProtoSSH:
		out["type"] = "ssh"
		out["user"] = firstNonEmpty(n.Username, "root")
		if n.Password != "" {
			out["password"] = n.Password
		}
		if n.PrivateKey != "" {
			out["private_key"] = n.PrivateKey
		}
	default:
		return nil, fmt.Errorf("unsupported protocol %q", n.Protocol)
	}
	return out, nil
}

func attachTransport(out map[string]any, n types.ProxyNode) {
	switch n.Transport {
	case "ws":
		tr := map[string]any{
			"type": "ws",
			"path": firstNonEmpty(n.TransportPath, "/"),
		}
		if n.TransportHost != "" {
			tr["headers"] = map[string]any{"Host": n.TransportHost}
		}
		out["transport"] = tr
	case "grpc":
		out["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": n.TransportPath,
		}
	case "httpupgrade":
		tr := map[string]any{
			"type": "httpupgrade",
			"path": firstNonEmpty(n.TransportPath, "/"),
		}
		if n.TransportHost != "" {
			tr["host"] = n.TransportHost
		}
		out["transport"] = tr
	}
}

// ValidateWithSingBox runs `sing-box check -c <tmpfile>` if the local sing-box binary is available.
func ValidateWithSingBox(ctx context.Context, cfgJSON []byte) error {
	bin, err := exec.LookPath("sing-box")
	if err != nil {
		return fmt.Errorf("sing-box binary not found in PATH: %w", err)
	}
	f, err := os.CreateTemp("", "vaultnet-sb-check-*.json")
	if err != nil {
		return fmt.Errorf("create temp sing-box check config: %w", err)
	}
	tmpPath := f.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := f.Write(cfgJSON); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp sing-box check config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp sing-box check config: %w", err)
	}
	cmd := exec.CommandContext(ctx, bin, "check", "-c", tmpPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sing-box check failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DetectPhysicalNIC detects the default non-tunnel physical interface on macOS (e.g. en0),
// skipping utun*, wg*, tun*, vmnet*, bridge*, tailscale*, and loopback.
func DetectPhysicalNIC() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").CombinedOutput()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "interface:") {
				iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
				if !isVirtualInterface(iface) {
					return iface
				}
			}
		}
	}
	for _, candidate := range []string{"en0", "en1"} {
		if b, err := exec.CommandContext(ctx, "ifconfig", candidate).CombinedOutput(); err == nil {
			if strings.Contains(string(b), "status: active") {
				return candidate
			}
		}
	}
	return ""
}

func isVirtualInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	for _, prefix := range []string{"utun", "tun", "wg", "vmnet", "bridge", "tailscale", "lo", "awdl", "llw", "anpi", "gif", "stf"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func parseDoHEndpoint(raw string) (server, path string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	host, rest, hasSlash := strings.Cut(s, "/")
	host, _, hasPort := strings.Cut(host, ":")
	_ = hasPort
	if host == "" {
		host = "1.1.1.1"
	}
	if hasSlash && rest != "" {
		path = "/" + rest
	} else {
		path = "/dns-query"
	}
	return host, path
}

func buildDoHServer(tag, server, path, detour string) map[string]any {
	m := map[string]any{
		"tag":    tag,
		"type":   "https",
		"server": server,
		"detour": detour,
	}
	if path != "" && path != "/dns-query" {
		m["path"] = path
	}
	return m
}

func compileCustomRouteRule(cr types.CustomRouteRule, proxyTag string) (map[string]any, bool) {
	vals := splitMultiValue(cr.Value)
	if len(vals) == 0 {
		return nil, false
	}
	r := make(map[string]any)
	switch cr.MatchType {
	case "domain_suffix":
		clean := make([]string, 0, len(vals))
		for _, v := range vals {
			clean = append(clean, strings.TrimPrefix(v, "."))
		}
		r["domain_suffix"] = clean
	case "domain":
		r["domain"] = vals
	case "domain_keyword":
		r["domain_keyword"] = vals
	case "ip_cidr":
		r["ip_cidr"] = vals
	case "process_name":
		r["process_name"] = vals
	case "process_path":
		r["process_path"] = vals
	case "protocol":
		r["protocol"] = vals
	case "port":
		ports := make([]int, 0, len(vals))
		for _, v := range vals {
			var p int
			if _, err := fmt.Sscanf(v, "%d", &p); err == nil && p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		}
		if len(ports) == 0 {
			return nil, false
		}
		r["port"] = ports
	default:
		return nil, false
	}

	switch cr.Outbound {
	case "block":
		r["action"] = "reject"
	case "direct":
		r["outbound"] = "direct"
	default:
		r["outbound"] = proxyTag
	}
	return r, true
}

func selectReliableBootstrapIP(servers []string) string {
	// Prefer a reliable direct UDP bootstrap DNS for local RU & proxy-server lookups
	// (Cloudflare 1.1.1.1 and Quad9 9.9.9.9 over direct Russian ISP are frequently throttled/reset).
	for _, s := range servers {
		host, _ := parseDoHEndpoint(s)
		if host != "" && host != "1.1.1.1" && host != "1.0.0.1" && host != "9.9.9.9" {
			if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
				return addr.String()
			}
		}
	}
	return "77.88.8.8"
}

func collectUpstreamBypasses(pool []types.ProxyNode, exitHop *types.ProxyNode) (domains []string, cidrs []string) {
	domSeen := make(map[string]bool)
	ipSeen := make(map[string]bool)

	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || isForbiddenLocalHost(h) {
			return
		}
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap()
			if addr.Is4() && !isFakeOrLocalIP(addr) {
				cidr := addr.String() + "/32"
				if !ipSeen[cidr] {
					ipSeen[cidr] = true
					cidrs = append(cidrs, cidr)
				}
			}
			return
		}
		low := strings.ToLower(h)
		if !domSeen[low] {
			domSeen[low] = true
			domains = append(domains, low)
		}
	}

	for _, n := range pool {
		addHost(n.UpstreamServer)
		addHost(n.Server)
		ips := n.UpstreamIPs
		if len(ips) == 0 && !isForbiddenLocalHost(n.Server) {
			if _, err := netip.ParseAddr(n.Server); err != nil {
				ips = ResolveUpstreamServerIPs(context.Background(), n.Server)
			}
		}
		for _, ip := range ips {
			addHost(ip)
		}
	}
	if exitHop != nil {
		addHost(exitHop.UpstreamServer)
		addHost(exitHop.Server)
		ips := exitHop.UpstreamIPs
		if len(ips) == 0 && !isForbiddenLocalHost(exitHop.Server) {
			if _, err := netip.ParseAddr(exitHop.Server); err != nil {
				ips = ResolveUpstreamServerIPs(context.Background(), exitHop.Server)
			}
		}
		for _, ip := range ips {
			addHost(ip)
		}
	}
	return domains, cidrs
}
