package proxy

import (
	"net/netip"
	"strconv"
	"strings"

	"vaultnet/internal/types"
)

// RulePackDomains defines curated domain/protocol packs toggleable in 1 click.
var RulePackDomains = map[string][]string{
	"google_antigravity": {
		"antigravity.google", "antigravity.google.com", "antigravity-unleash.goog",
		"jetski-webchannel.googleapis.com", "aicode.googleapis.com",
		"daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
		"generativelanguage.googleapis.com", "google.dev", "ai.google.dev",
		"deepmind.google", "labs.google", "gemini.google",
		"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
		"goog", "google.ai", "withgoogle.com", "gvt1.com", "gvt2.com", "ggpht.com",
		"youtube.com", "googlevideo.com", "ytimg.com", "gmail.com", "recaptcha.net",
	},
	"anthropic_claude": {
		"claude.ai", "anthropic.com", "claude.com", "statsigapi.net",
	},
	"openai_codex": {
		"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
	},
	"cursor_dev": {
		"cursor.sh", "cursor.com", "windsurf.com", "codeium.com",
		"perplexity.ai", "grok.com", "x.ai", "mistral.ai", "openrouter.ai",
		"githubcopilot.com", "copilot.microsoft.com", "notion.so", "huggingface.co",
	},
	"youtube_media": {
		"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
		"youtubei.googleapis.com", "youtube-nocookie.com", "ggpht.com",
		"instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
		"x.com", "twitter.com", "twimg.com", "discord.com", "discordapp.com",
		"discord.gg", "spotify.com", "scdn.co",
	},
	"docker_dev": {
		"docker.io", "docker.com", "ghcr.io", "gcr.io", "quay.io", "k8s.io",
		"npmjs.org", "npmjs.com", "pypi.org", "pythonhosted.org",
		"golang.org", "pkg.go.dev", "crates.io",
	},
	"telegram_proxy": {
		"telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telesco.pe",
	},
	"ru_direct": {
		"ru", "su", "рф", "xn--p1ai",
		"yandex.ru", "yandex.net", "yastatic.net", "ya.ru", "dzen.ru", "kinopoisk.ru",
		"vk.com", "vk.ru", "userapi.com", "vk-cdn.net", "mycdn.me", "ok.ru", "mail.ru",
		"avito.ru", "sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru",
		"vtb.ru", "gazprombank.ru", "raiffeisen.ru",
		"ozon.ru", "ozone.ru", "wildberries.ru", "wb.ru", "wbstatic.net",
		"gosuslugi.ru", "mos.ru", "2gis.ru", "2gis.com", "hh.ru", "cian.ru", "rutube.ru",
		"mts.ru", "megafon.ru", "beeline.ru", "tele2.ru", "rzd.ru", "pochta.ru",
		"aeroflot.ru", "kaspersky.ru", "kaspersky.com",
	},
}

// EffectiveProxyAndDirectDomains merges active RulePacks with user ProxyDomains and DirectDomains.
func EffectiveProxyAndDirectDomains(routing types.RoutingConfig) (proxyDoms, directDoms []string) {
	pSeen := make(map[string]bool)
	dSeen := make(map[string]bool)

	addP := func(list []string) {
		for _, raw := range list {
			d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, ".")))
			if d != "" && !pSeen[d] {
				pSeen[d] = true
				proxyDoms = append(proxyDoms, d)
			}
		}
	}
	addD := func(list []string) {
		for _, raw := range list {
			d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, ".")))
			if d != "" && !dSeen[d] {
				dSeen[d] = true
				directDoms = append(directDoms, d)
			}
		}
	}

	defaultProxyPacks := []string{"google_antigravity", "anthropic_claude", "openai_codex", "cursor_dev"}
	for _, pack := range defaultProxyPacks {
		if routing.RulePacks == nil || routing.RulePacks[pack] {
			addP(RulePackDomains[pack])
		}
	}
	// Optional opt-in proxy packs (youtube_media defaults ON when unspecified; docker_dev & telegram_proxy opt-in)
	if routing.RulePacks == nil || routing.RulePacks["youtube_media"] {
		addP(RulePackDomains["youtube_media"])
	}
	for _, optPack := range []string{"docker_dev", "telegram_proxy"} {
		if routing.RulePacks != nil && routing.RulePacks[optPack] {
			addP(RulePackDomains[optPack])
		}
	}
	addP(routing.ProxyDomains)

	if routing.RulePacks == nil || routing.RulePacks["ru_direct"] {
		addD(RulePackDomains["ru_direct"])
	}
	addD(routing.DirectDomains)

	return proxyDoms, directDoms
}

// SimulateRoute evaluates a domain, IP, port, or macOS process name against the active RoutingConfig
// so the user can verify exact route & DNS behavior before connecting.
func SimulateRoute(routing types.RoutingConfig, query, processName string) types.RouteSimulationResult {
	q := strings.ToLower(strings.TrimSpace(query))
	proc := strings.TrimSpace(processName)

	res := types.RouteSimulationResult{
		Query:       query,
		ProcessName: proc,
	}

	if routing.Mode == types.RoutingProxyOnly {
		res.MatchedRule = "System TUN Off (Safeboxes Only)"
		res.Outbound = "direct"
		res.DNSServer = "system-default"
		res.Explanation = "System TUN is off; host apps use your Mac's normal ISP route while armed Safeboxes use their own isolated EgressGate."
		return res
	}

	// 1. Static DNS Hosts check
	if ip, ok := routing.DNS.StaticHosts[q]; ok && ip != "" {
		res.DNSServer = "static-hosts (" + ip + ")"
	}

	// 2. Blocked DNS/Domains check
	for _, bd := range routing.DNS.BlockedDomains {
		bd = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(bd, ".")))
		if bd != "" && domainMatchesSuffix(q, bd) {
			res.MatchedRule = "DNS Blocked Domains (" + bd + ")"
			res.Outbound = "block"
			res.DNSServer = "rejected"
			res.Explanation = "Rejected by Blocked Domains list at both DNS and routing layers."
			return res
		}
	}

	// 3. Private / LAN IP check
	if addr, err := netip.ParseAddr(q); err == nil {
		addr = addr.Unmap()
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			res.MatchedRule = "ip_is_private -> direct"
			res.Outbound = "direct"
			res.DNSServer = "none (literal IP)"
			res.Explanation = "Private/LAN IPs stay local on physical NIC."
			return res
		}
	}

	// 4. Custom Granular Rules (evaluated top-to-bottom in exact sing-box order)
	for _, rule := range routing.CustomRules {
		if !rule.Enabled {
			continue
		}
		if customRuleMatches(rule, q, proc) {
			res.MatchedRule = "Custom Rule: " + firstNonEmpty(rule.Name, rule.MatchType+"="+rule.Value)
			res.Outbound = rule.Outbound
			res.DNSServer = dnsForOutbound(res.DNSServer, rule.Outbound, routing)
			res.Explanation = "Matched user-defined custom route rule."
			return res
		}
	}

	// 5. Smart Split / Selective VPN domain rules
	if routing.Mode == types.RoutingSmartSplit || routing.Mode == types.RoutingSelectiveVPN {
		proxyDoms, directDoms := EffectiveProxyAndDirectDomains(routing)
		if routing.Mode == types.RoutingSelectiveVPN {
			for _, dd := range directDoms {
				if domainMatchesSuffix(q, dd) {
					res.MatchedRule = "Direct Domain Suffix (" + dd + ")"
					res.Outbound = "direct"
					res.DNSServer = dnsForOutbound(res.DNSServer, "direct", routing)
					res.Explanation = "Routed directly via physical ISP NIC."
					return res
				}
			}
			for _, pd := range proxyDoms {
				if domainMatchesSuffix(q, pd) {
					res.MatchedRule = "Proxy Domain Suffix (" + pd + ")"
					res.Outbound = "proxy"
					res.DNSServer = dnsForOutbound(res.DNSServer, "proxy", routing)
					res.Explanation = "Routed through VPN tunnel with encrypted Remote DoH."
					return res
				}
			}
			res.MatchedRule = "route.final (Selective VPN — Default Direct)"
			res.Outbound = "direct"
			res.DNSServer = dnsForOutbound(res.DNSServer, "direct", routing)
			res.Explanation = "Unmatched destinations bypass VPN in Selective VPN mode."
			return res
		}
		for _, pd := range proxyDoms {
			if domainMatchesSuffix(q, pd) {
				res.MatchedRule = "Proxy Domain Suffix (" + pd + ")"
				res.Outbound = "proxy"
				res.DNSServer = dnsForOutbound(res.DNSServer, "proxy", routing)
				res.Explanation = "Routed through encrypted proxy/multi-hop chain with Remote DoH inside tunnel."
				return res
			}
		}
		for _, dd := range directDoms {
			if domainMatchesSuffix(q, dd) {
				res.MatchedRule = "Direct Domain Suffix (" + dd + ")"
				res.Outbound = "direct"
				res.DNSServer = dnsForOutbound(res.DNSServer, "direct", routing)
				res.Explanation = "Routed directly via physical ISP NIC for fast local access."
				return res
			}
		}
	}

	// 6. Final fallback
	res.MatchedRule = "route.final (Default Tunnel)"
	res.Outbound = "proxy"
	res.DNSServer = dnsForOutbound(res.DNSServer, "proxy", routing)
	res.Explanation = "No direct override matched; defaults to encrypted proxy tunnel and Remote DoH."
	return res
}

func customRuleMatches(rule types.CustomRouteRule, q, proc string) bool {
	parts := splitMultiValue(rule.Value)
	if len(parts) == 0 {
		return false
	}
	switch rule.MatchType {
	case "domain_suffix":
		for _, p := range parts {
			if domainMatchesSuffix(q, strings.TrimPrefix(strings.ToLower(p), ".")) {
				return true
			}
		}
	case "domain":
		for _, p := range parts {
			if q == strings.ToLower(p) {
				return true
			}
		}
	case "domain_keyword":
		for _, p := range parts {
			if strings.Contains(q, strings.ToLower(p)) {
				return true
			}
		}
	case "ip_cidr":
		addr, err := netip.ParseAddr(q)
		if err != nil {
			return false
		}
		for _, p := range parts {
			if pfx, err := netip.ParsePrefix(p); err == nil && pfx.Contains(addr) {
				return true
			}
		}
	case "process_name":
		if proc == "" {
			return false
		}
		for _, p := range parts {
			if strings.EqualFold(proc, p) {
				return true
			}
		}
	case "process_path":
		if proc == "" {
			return false
		}
		for _, p := range parts {
			if strings.Contains(strings.ToLower(proc), strings.ToLower(p)) {
				return true
			}
		}
	case "port":
		for _, p := range parts {
			if _, err := strconv.Atoi(p); err == nil && q == p {
				return true
			}
		}
	case "protocol":
		for _, p := range parts {
			if q == strings.ToLower(p) {
				return true
			}
		}
	}
	return false
}

func domainMatchesSuffix(host, suffix string) bool {
	if host == "" || suffix == "" {
		return false
	}
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func useTunnelDNSForDirectSites(routing types.RoutingConfig) bool {
	return routing.DNS.TunnelDirectQueries &&
		(routing.Mode == types.RoutingSmartSplit || routing.Mode == types.RoutingSelectiveVPN)
}

func dnsForOutbound(existing, outbound string, routing types.RoutingConfig) string {
	if existing != "" {
		return existing
	}
	if outbound == "block" {
		return "rejected"
	}
	if outbound == "direct" && !useTunnelDNSForDirectSites(routing) {
		bs := selectReliableBootstrapIP(routing.DNS.BootstrapServers)
		return "bootstrap-doh (" + bs + " via direct UDP)"
	}
	rd := firstNonEmpty(routing.DNS.RemoteDoH, routing.RemoteDoH, "1.1.1.1")
	return "remote-doh (" + rd + " inside tunnel)"
}

func splitMultiValue(raw string) []string {
	f := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';'
	})
	var out []string
	for _, item := range f {
		if t := strings.TrimSpace(item); t != "" {
			out = append(out, t)
		}
	}
	return out
}
