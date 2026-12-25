package proxy

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestParseURIsAndClashStrippingDirect(t *testing.T) {
	vless := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=reality&sni=www.cloudflare.com&fp=chrome&pbk=abc123pbk&sid=01ab&flow=xtls-rprx-vision#My+NL+VPS"
	node, err := ParseURI(vless)
	if err != nil {
		t.Fatalf("parse vless: %v", err)
	}
	if node.Protocol != types.ProtoVLESS || node.PublicKey != "abc123pbk" || node.Flow != "xtls-rprx-vision" || node.Name != "My NL VPS" {
		t.Fatalf("unexpected vless node: %+v", node)
	}

	hy2 := "hy2://supersecret@203.0.113.5:8443?obfs=salamander&obfs-password=obfspw&sni=example.com#Hy2-LT"
	hnode, err := ParseURI(hy2)
	if err != nil {
		t.Fatalf("parse hy2: %v", err)
	}
	if hnode.Protocol != types.ProtoHysteria2 || hnode.Obfs != "salamander" || hnode.ObfsPassword != "obfspw" {
		t.Fatalf("unexpected hy2 node: %+v", hnode)
	}

	// Reject loopback proxy server
	if _, err := ParseURI("socks5://127.0.0.1:1080#local"); err == nil {
		t.Fatalf("expected loopback proxy to be rejected")
	}

	// Clash YAML strips DIRECT rules and skips 127.0.0.1 nodes
	clash := `
proxies:
  - name: "LocalBad"
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: "US-ISP"
    type: socks5
    server: 198.51.100.55
    port: 1080
    username: u1
    password: p1
rules:
  - DOMAIN-SUFFIX,ru,DIRECT
  - IP-CIDR,127.0.0.1/32,DIRECT
`
	nodes, stripped, err := ParseInput(clash)
	if err != nil {
		t.Fatalf("parse clash yaml: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Name != "US-ISP" {
		t.Fatalf("unexpected clash nodes: %+v", nodes)
	}
	if stripped < 2 {
		t.Fatalf("expected stripped directs >= 2, got %d", stripped)
	}
}

func TestSingBox114ConfigValidation(t *testing.T) {
	transit := types.ProxyNode{
		ID:          "n1",
		Name:        "VPS-NL",
		Protocol:    types.ProtoVLESS,
		Server:      "198.51.100.10",
		Port:        443,
		UUID:        "11111111-2222-3333-4444-555555555555",
		Flow:        "xtls-rprx-vision",
		SNI:         "www.cloudflare.com",
		Fingerprint: "chrome",
		PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ShortID:     "01ab",
	}
	exitHop := types.ProxyNode{
		ID:       "n2",
		Name:     "Static-US-ISP",
		Protocol: types.ProtoSOCKS5,
		Server:   "203.0.113.44",
		Port:     1080,
		Username: "ispuser",
		Password: "isppassword",
	}
	vault := types.VaultConfig{
		ID:          "vault-us",
		Name:        "AI Work US",
		SidecarPort: 24851,
		PhysicalNIC: "en0",
	}

	vaultJSON, err := BuildVaultSingBoxConfig(vault, transit, &exitHop)
	if err != nil {
		t.Fatalf("build vault config: %v", err)
	}
	if !strings.Contains(string(vaultJSON), `"detour": "vault-transit"`) {
		t.Fatalf("expected multi-hop detour in vault config:\n%s", string(vaultJSON))
	}

	routing := types.RoutingConfig{
		Mode:          types.RoutingSmartSplit,
		TUNInterface:  "utun99",
		RemoteDoH:     "1.1.1.1",
		ProxyDomains:  []string{"openai.com", "google.com", "claude.ai"},
		DirectDomains: []string{"ru", "ya.ru"},
	}
	sysJSON, err := BuildSystemVPNSingBoxConfig(routing, transit, nil)
	if err != nil {
		t.Fatalf("build system vpn config: %v", err)
	}

	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), vaultJSON); err != nil {
			t.Fatalf("vault config failed sing-box check: %v\n%s", err, string(vaultJSON))
		}
		if err := ValidateWithSingBox(context.Background(), sysJSON); err != nil {
			t.Fatalf("system vpn config failed sing-box check: %v\n%s", err, string(sysJSON))
		}

		// Validate Multi-Node Transit Pool (urltest) -> Pinned Final Exit chain
		transit2 := types.ProxyNode{
			ID:       "n3",
			Name:     "VPS-HY2",
			Protocol: types.ProtoHysteria2,
			Server:   "198.51.100.11",
			Port:     8443,
			Password: "hy2password",
			SNI:      "example.com",
		}
		poolJSON, err := BuildVaultChainSingBoxConfig(vault, []types.ProxyNode{transit, transit2}, types.TransitLowestLatency, &exitHop)
		if err != nil {
			t.Fatalf("build pool chain config: %v", err)
		}
		if !strings.Contains(string(poolJSON), `"type": "urltest"`) || !strings.Contains(string(poolJSON), `"detour": "vault-transit-pool"`) {
			t.Fatalf("expected urltest pool detoured by exit hop:\n%s", string(poolJSON))
		}
		if err := ValidateWithSingBox(context.Background(), poolJSON); err != nil {
			t.Fatalf("multi-hop transit pool failed sing-box check: %v\n%s", err, string(poolJSON))
		}

		// Validate Advanced DNS (Backup DoHs, StaticHosts, BlockedDomains, DoT 853 block) + Custom Granular Routes
		advRouting := types.RoutingConfig{
			Mode:         types.RoutingSmartSplit,
			TUNInterface: "utun99",
			DNS: types.DNSConfig{
				BootstrapServers: []string{"1.1.1.1"},
				RemoteDoH:        "https://dns.quad9.net/dns-query",
				BackupDoHs:       []string{"9.9.9.9", "1.1.1.1"},
				Strategy:         "ipv4_only",
				BlockDoT853:      true,
				BlockedDomains:   []string{"telemetry.example.com"},
				StaticHosts:      map[string]string{"internal.dev": "10.10.0.5"},
			},
			RulePacks: map[string]bool{
				"google_antigravity": true,
				"ru_direct":          true,
				"block_quic_stun":    true,
			},
			CustomRules: []types.CustomRouteRule{
				{ID: "r1", Name: "Claude App Proxy", Enabled: true, MatchType: "process_name", Value: "Claude, Cursor", Outbound: "proxy"},
				{ID: "r2", Name: "Telegram Direct", Enabled: true, MatchType: "process_name", Value: "Telegram", Outbound: "direct"},
				{ID: "r3", Name: "Block Bad CIDR", Enabled: true, MatchType: "ip_cidr", Value: "203.0.113.0/24", Outbound: "block"},
			},
		}
		advJSON, err := BuildSystemVPNChainConfig(advRouting, []types.ProxyNode{transit}, nil)
		if err != nil {
			t.Fatalf("build advanced routing config: %v", err)
		}
		if err := ValidateWithSingBox(context.Background(), advJSON); err != nil {
			t.Fatalf("advanced DNS/routes failed sing-box check: %v\n%s", err, string(advJSON))
		}

		sim1 := SimulateRoute(advRouting, "aicode.googleapis.com", "")
		if sim1.Outbound != "proxy" {
			t.Fatalf("expected googleapis to route via proxy, got %+v", sim1)
		}
		sim2 := SimulateRoute(advRouting, "sberbank.ru", "")
		if sim2.Outbound != "direct" {
			t.Fatalf("expected sberbank.ru to route direct, got %+v", sim2)
		}
		sim3 := SimulateRoute(advRouting, "anything.com", "Telegram")
		if sim3.Outbound != "direct" {
			t.Fatalf("expected Telegram process rule to route direct, got %+v", sim3)
		}
	}
}

func TestParseExtendedProtocolsAndPlaceholders(t *testing.T) {
	raw := strings.Join([]string{
		"socks5://8.8.8.8:8#Remaining+Traffic:+84GB",
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@198.51.100.20:8388#SS-DE",
		"tuic://11111111-2222-3333-4444-555555555555:secret@198.51.100.21:443?sni=example.com&congestion_control=bbr#TUIC-NL",
		"vmess://eyJ2IjoiMiIsInBzIjoiVk1lc3MtRkkiLCJhZGQiOiIxOTguNTEuMTAwLjIyIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwiYWlkIjoiMCIsIm5ldCI6IndzIiwidGxzIjoidGxzIiwic25pIjoiZXhhbXBsZS5jb20ifQ==",
	}, "\n")

	nodes, audit, err := ParseInputWithAudit(raw, "TestSub")
	if err != nil {
		t.Fatalf("parse extended protocols: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 real nodes, got %d (%+v)", len(nodes), nodes)
	}
	if audit.PlaceholdersSkipped != 1 {
		t.Fatalf("expected 1 placeholder skipped, got %+v", audit)
	}
}

func TestXHTTPRealityJSONAndAntiLoopSingBoxRules(t *testing.T) {
	// 1. Verify '+' inside REALITY pbk is never corrupted into a space
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:2096?security=reality&sni=example.com&fp=safari&pbk=abc+def/123_456&sid=01020304&type=xhttp&path=%2Fapi%2Fv2%2Fsync&mode=auto#NL+Amsterdam"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI xhttp: %v", err)
	}
	if n.PublicKey != "abc+def/123_456" || n.Transport != "xhttp" || n.XHTTPMode != "auto" || n.Country != "NL" {
		t.Fatalf("unexpected xhttp node: %+v", n)
	}

	// 2. Verify Happ / Xray JSON outbound config parses cleanly and strips freedom/blackhole
	happJSON := `{
		"remarks": "🇳🇱 Amsterdam XHTTP",
		"outbounds": [
			{
				"protocol": "vless",
				"settings": {
					"vnext": [{"address": "edge.example.com", "port": 2096, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]
				},
				"streamSettings": {
					"network": "xhttp",
					"security": "reality",
					"realitySettings": {"serverName": "edge.example.com", "fingerprint": "safari", "publicKey": "pbkValue+123", "shortId": "abcd1234"},
					"xhttpSettings": {"path": "/api/v2/sync", "mode": "auto"}
				}
			},
			{"protocol": "freedom", "tag": "direct"}
		]
	}`
	jNodes, jAudit, err := ParseInputWithAudit(happJSON, "Happ")
	if err != nil || len(jNodes) != 1 || jAudit.StrippedDirects != 1 {
		t.Fatalf("parse Xray JSON failed: err=%v count=%d audit=%+v", err, len(jNodes), jAudit)
	}
	if jNodes[0].PublicKey != "pbkValue+123" || jNodes[0].Country != "NL" {
		t.Fatalf("unexpected parsed Xray JSON node: %+v", jNodes[0])
	}

	// 3. Verify subscription URL detection
	if !LooksLikeSubscriptionURL("https://panel.example.com/api/v1/client/subscribe?token=xyz") {
		t.Fatalf("expected subscription URL to be detected")
	}

	// 4. Verify bridged 127.0.0.1 SOCKS5 outbound omits bind_interface and places anti-loop rules before hijack-dns
	bridged := types.ProxyNode{
		ID:             "b1",
		Name:           "Bridged-XHTTP",
		Protocol:       types.ProtoSOCKS5,
		Server:         "127.0.0.1",
		Port:           24950,
		UpstreamServer: "edge.example.com",
		UpstreamIPs:    []string{"198.51.100.77"},
	}
	routing := types.RoutingConfig{
		Mode:         types.RoutingSelectiveVPN,
		TUNInterface: "utun99",
		PhysicalNIC:  "en0",
		DNS:          types.DNSConfig{Strategy: "ipv4_only", RemoteDoH: "1.1.1.1"},
	}
	cfgBytes, err := BuildSystemVPNChainConfig(routing, []types.ProxyNode{bridged}, nil)
	if err != nil {
		t.Fatalf("BuildSystemVPNChainConfig bridged: %v", err)
	}
	cfgStr := string(cfgBytes)
	if !strings.Contains(cfgStr, `"198.51.100.77/32"`) || !strings.Contains(cfgStr, `"route_exclude_address"`) {
		t.Fatalf("expected upstream server CIDR exclusion in TUN config:\n%s", cfgStr)
	}
	idxXray := strings.Index(cfgStr, `"xray"`)
	idxHijack := strings.Index(cfgStr, `"hijack-dns"`)
	if idxXray <= 0 || idxHijack <= 0 || idxXray > idxHijack {
		t.Fatalf("expected xray process bypass BEFORE hijack-dns (xray=%d hijack=%d)", idxXray, idxHijack)
	}
	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), cfgBytes); err != nil {
			t.Fatalf("selective_vpn bridged config failed sing-box check: %v\n%s", err, cfgStr)
		}
	}
}

func TestXrayBridgeVLESSVisionAndHysteria2Salamander(t *testing.T) {
	multiJSON := `{
		"remarks": "🇳🇱 Family Anti-DPI",
		"outbounds": [
			{
				"protocol": "vless",
				"settings": {
					"vnext": [{"address": "edge.example.com", "port": 444, "users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "encryption": "none"}]}]
				},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {"serverName": "edge.example.com", "fingerprint": "safari", "publicKey": "pbkVision123", "shortId": "01020304"}
				}
			},
			{
				"protocol": "hysteria",
				"settings": {"address": "edge.example.com", "port": 443, "version": 2},
				"streamSettings": {
					"network": "hysteria",
					"security": "tls",
					"hysteriaSettings": {"auth": "hy2AuthSecret", "version": 2},
					"tlsSettings": {"alpn": ["h3"], "fingerprint": "chrome", "serverName": "edge.example.com"},
					"finalmask": {
						"quicParams": {"congestion": "bbr", "keepAlivePeriod": 20, "maxIdleTimeout": 60},
						"udp": [{"type": "salamander", "settings": {"password": "salamanderPassword123"}}]
					}
				}
			}
		]
	}`

	nodes, _, err := ParseInputWithAudit(multiJSON, "Happ")
	if err != nil || len(nodes) != 2 {
		t.Fatalf("parse multi-protocol JSON failed: err=%v count=%d", err, len(nodes))
	}
	if nodes[0].Flow != "xtls-rprx-vision" || nodes[0].Transport != "tcp" {
		t.Fatalf("unexpected VLESS TCP Vision node: %+v", nodes[0])
	}
	if nodes[1].Protocol != types.ProtoHysteria2 || nodes[1].Obfs != "salamander" || nodes[1].ObfsPassword != "salamanderPassword123" || nodes[1].ALPN != "h3" {
		t.Fatalf("expected Hysteria2 Salamander obfs & h3 ALPN to be parsed, got: %+v", nodes[1])
	}

	for i, n := range nodes {
		cfg, err := BuildXrayBridgeConfigWithIPs(n, 25910+i, "en0", []string{"198.51.100.88"})
		if err != nil {
			t.Fatalf("BuildXrayBridgeConfigWithIPs[%d] (%s): %v", i, n.Protocol, err)
		}
		if i == 0 && !strings.Contains(string(cfg), `"tlshello"`) {
			t.Fatalf("expected tlshello anti-TSPU fragmentation in VLESS REALITY xray bridge config:\n%s", string(cfg))
		}
		if i == 1 && !strings.Contains(string(cfg), `"salamander"`) {
			t.Fatalf("expected finalmask salamander in Hysteria2 xray bridge config:\n%s", string(cfg))
		}
	}
}

func TestStopXrayBridgesByPrefixDoesNotKillWarmSlots(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write dummy pidfiles (PID 999999 won't match an xray process, so StopXrayBridge only removes matching pidfiles)
	files := []string{
		"xray-system-0.pid",
		"xray-system-1.pid",
		"xray-system-a-0.pid",
		"xray-system-b-0.pid",
		"xray-vault-1-0.pid",
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(runDir, f), []byte("999999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	StopXrayBridgesByPrefix(dir, "system")

	for _, removed := range []string{"xray-system-0.pid", "xray-system-1.pid"} {
		if _, err := os.Stat(filepath.Join(runDir, removed)); !os.IsNotExist(err) {
			t.Fatalf("expected legacy %s to be removed", removed)
		}
	}
	for _, kept := range []string{"xray-system-a-0.pid", "xray-system-b-0.pid", "xray-vault-1-0.pid"} {
		if _, err := os.Stat(filepath.Join(runDir, kept)); err != nil {
			t.Fatalf("expected warm slot %s to stay untouched, got err=%v", kept, err)
		}
	}

	StopXrayBridgesByPrefix(dir, "system-a")
	if _, err := os.Stat(filepath.Join(runDir, "xray-system-a-0.pid")); !os.IsNotExist(err) {
		t.Fatalf("expected system-a-0 to be removed")
	}
	if _, err := os.Stat(filepath.Join(runDir, "xray-system-b-0.pid")); err != nil {
		t.Fatalf("expected system-b-0 to stay untouched")
	}
}

func TestSystemVPNPreferIPv4StillForcesIPv4ResolveAndStrictRoute(t *testing.T) {
	bridged := types.ProxyNode{
		ID:             "b2",
		Name:           "Bridged-VLESS",
		Protocol:       types.ProtoSOCKS5,
		Server:         "127.0.0.1",
		Port:           24950,
		UpstreamServer: "edge.example.com",
		UpstreamIPs:    []string{"198.51.100.77"},
	}
	routing := types.RoutingConfig{
		Mode:         types.RoutingSmartSplit,
		TUNInterface: "utun99",
		PhysicalNIC:  "en0",
		DNS:          types.DNSConfig{Strategy: "prefer_ipv4", RemoteDoH: "1.1.1.1"},
	}
	cfgBytes, err := BuildSystemVPNChainConfig(routing, []types.ProxyNode{bridged}, nil)
	if err != nil {
		t.Fatalf("BuildSystemVPNChainConfig: %v", err)
	}
	cfgStr := string(cfgBytes)
	for _, want := range []string{
		`"strict_route": true`,
		`"fdfe:dcba:9876::1/126"`,
		`"T3 Code (Nightly)"`,
		`"action": "resolve"`,
		`"strategy": "ipv4_only"`,
	} {
		if !strings.Contains(cfgStr, want) {
			t.Fatalf("expected %s in System VPN sing-box config:\n%s", want, cfgStr)
		}
	}
	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), cfgBytes); err != nil {
			t.Fatalf("sing-box check failed: %v\n%s", err, cfgStr)
		}
	}
}

func TestTunnelDNSForDirectSites(t *testing.T) {
	transit := types.ProxyNode{
		Protocol: types.ProtoSOCKS5, Server: "vpn.example.ru", Port: 1080,
		UpstreamIPs: []string{"198.51.100.10"},
	}
	for _, tc := range []struct {
		mode       types.RoutingMode
		routeFinal string
		dnsFinal   string
	}{
		{types.RoutingSmartSplit, "proxy-transit", "remote-doh"},
		{types.RoutingSelectiveVPN, "direct", "bootstrap-doh"},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			routing := types.RoutingConfig{
				Mode: tc.mode, PhysicalNIC: "en0",
				RulePacks:     map[string]bool{"ru_direct": false},
				DirectDomains: []string{"ru"},
				ProxyDomains:  []string{"proxy.example"},
				CustomRules: []types.CustomRouteRule{
					{Enabled: true, MatchType: "domain", Value: "custom.example", Outbound: "direct"},
				},
				DNS: types.DNSConfig{
					Strategy: "prefer_ipv6", RemoteDoH: "https://dns.example.net/dns-query",
					BackupDoHs:     []string{"https://backup.example.net/dns-query"},
					FakeIP:         true,
					StaticHosts:    map[string]string{"local.example.ru": "192.0.2.10"},
					BlockedDomains: []string{"blocked.example.ru"},
				},
			}

			type rule = map[string]any
			type generatedConfig struct {
				DNS struct {
					Final   string
					Rules   []rule
					Servers []rule
				}
				Route struct {
					Final                 string
					Rules                 []rule
					DefaultDomainResolver string `json:"default_domain_resolver"`
				}
			}
			build := func(t *testing.T) generatedConfig {
				t.Helper()
				var cfg generatedConfig
				data, err := BuildSystemVPNSingBoxConfig(routing, transit, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &cfg); err != nil {
					t.Fatal(err)
				}
				if _, err := exec.LookPath("sing-box"); err == nil {
					if err := ValidateWithSingBox(context.Background(), data); err != nil {
						t.Fatal(err)
					}
				}
				return cfg
			}

			legacy := build(t)
			if legacy.DNS.Final != tc.dnsFinal || legacy.DNS.Rules[3]["server"] != "bootstrap-doh" {
				t.Fatalf("unexpected default DNS policy: %+v", legacy.DNS)
			}
			if got := SimulateRoute(routing, "ya.ru", ""); !strings.HasPrefix(got.DNSServer, "bootstrap-doh") {
				t.Fatalf("unexpected default simulation: %+v", got)
			}

			routing.DNS.TunnelDirectQueries = true
			cfg := build(t)
			wantDNSRules := []rule{
				{"domain": []any{"vpn.example.ru"}, "server": "bootstrap-doh"},
				{"domain": []any{"local.example.ru"}, "server": "static-hosts"},
				{"domain_suffix": []any{"blocked.example.ru"}, "action": "reject"},
				{"domain_suffix": []any{"ru"}, "server": "remote-doh"},
			}
			if tc.mode == types.RoutingSelectiveVPN {
				wantDNSRules = append(wantDNSRules,
					rule{"domain_suffix": []any{"proxy.example"}, "query_type": []any{"A", "AAAA"}, "server": "fakeip-dns"},
					rule{"domain_suffix": []any{"proxy.example"}, "server": "remote-doh"},
				)
			} else {
				wantDNSRules = append(wantDNSRules,
					rule{"query_type": []any{"A", "AAAA"}, "server": "fakeip-dns"},
				)
			}
			if cfg.DNS.Final != "remote-doh" || !reflect.DeepEqual(cfg.DNS.Rules, wantDNSRules) {
				t.Fatalf("unexpected tunnel DNS policy: %+v", cfg.DNS)
			}
			if cfg.Route.DefaultDomainResolver != "bootstrap-doh" || cfg.Route.Final != tc.routeFinal {
				t.Fatalf("unexpected route defaults: %+v", cfg.Route)
			}
			for i, tag := range []string{"remote-doh", "remote-doh-backup-1"} {
				server := cfg.DNS.Servers[i+1]
				if server["tag"] != tag || server["type"] != "https" || server["detour"] != "proxy-transit" {
					t.Fatalf("unexpected tunnel DNS server: %+v", server)
				}
			}

			wantDirectRules := []rule{
				{"domain": []any{"custom.example"}, "action": "resolve", "strategy": "prefer_ipv4"},
				{"domain": []any{"custom.example"}, "outbound": "direct"},
				{"domain_suffix": []any{"ru"}, "action": "resolve", "strategy": "prefer_ipv4"},
				{"domain_suffix": []any{"ru"}, "outbound": "direct"},
			}
			for i := 0; i < len(wantDirectRules); i += 2 {
				found := false
				for j := 0; j+1 < len(cfg.Route.Rules); j++ {
					if reflect.DeepEqual(cfg.Route.Rules[j:j+2], wantDirectRules[i:i+2]) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("missing resolve/direct pair: %+v", wantDirectRules[i:i+2])
				}
			}
			if tc.mode == types.RoutingSelectiveVPN {
				want := rule{"network": []any{"tcp", "udp"}, "action": "resolve", "strategy": "prefer_ipv4"}
				if got := cfg.Route.Rules[len(cfg.Route.Rules)-1]; !reflect.DeepEqual(got, want) {
					t.Fatalf("unexpected final direct resolve rule: %+v", got)
				}
			}

			for domain, want := range map[string]string{
				"ya.ru": "remote-doh", "custom.example": "remote-doh",
				"local.example.ru": "static-hosts", "blocked.example.ru": "rejected",
			} {
				got := SimulateRoute(routing, domain, "")
				if !strings.HasPrefix(got.DNSServer, want) || (want != "rejected" && got.Outbound != "direct") {
					t.Errorf("unexpected simulation for %s: %+v", domain, got)
				}
			}
			if tc.mode == types.RoutingSelectiveVPN {
				got := SimulateRoute(routing, "unmatched.example", "")
				if got.Outbound != "direct" || !strings.HasPrefix(got.DNSServer, "remote-doh") {
					t.Errorf("unexpected Selective VPN fallback: %+v", got)
				}
			}
		})
	}
}

func TestVaultSidecarIPv6Toggle(t *testing.T) {
	transit := types.ProxyNode{
		Protocol: types.ProtoSOCKS5, Server: "198.51.100.20", Port: 1080,
	}
	v4 := types.VaultConfig{ID: "v4", SidecarPort: 24861, PhysicalNIC: "en0", AllowIPv6: false}
	b4, err := BuildVaultSingBoxConfig(v4, transit, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b4), `"::/0"`) || !strings.Contains(string(b4), `"strategy": "ipv4_only"`) {
		t.Fatalf("expected ipv4_only + ::/0 reject when AllowIPv6=false:\n%s", string(b4))
	}

	v6 := types.VaultConfig{ID: "v6", SidecarPort: 24862, PhysicalNIC: "en0", AllowIPv6: true}
	b6, err := BuildVaultSingBoxConfig(v6, transit, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b6), `"::/0"`) || !strings.Contains(string(b6), `"strategy": "prefer_ipv6"`) {
		t.Fatalf("expected prefer_ipv6 without ::/0 reject when AllowIPv6=true:\n%s", string(b6))
	}
	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), b6); err != nil {
			t.Fatalf("sing-box check failed for IPv6 vault config: %v\n%s", err, string(b6))
		}
	}

	// Verify block_quic_stun emits UDP STUN/QUIC port rejection and passes sing-box check
	sysCfg, err := BuildSystemVPNSingBoxConfig(types.RoutingConfig{
		Mode:        types.RoutingSmartSplit,
		PhysicalNIC: "en0",
		DNS:         types.DNSConfig{Strategy: "prefer_ipv6", RemoteDoH: "1.1.1.1", TunnelDirectQueries: true},
		RulePacks:   map[string]bool{"ru_direct": true, "block_quic_stun": true},
	}, transit, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sysCfg), "19302") || !strings.Contains(string(sysCfg), "3478") {
		t.Fatalf("expected WebRTC STUN ports (3478, 19302) rejected when block_quic_stun=true:\n%s", string(sysCfg))
	}
	if _, err := exec.LookPath("sing-box"); err == nil {
		if err := ValidateWithSingBox(context.Background(), sysCfg); err != nil {
			t.Fatalf("sing-box check failed for block_quic_stun config: %v\n%s", err, string(sysCfg))
		}
	}
}

func TestStopXrayBridgeAndCleanupOrphans(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(runDir, name), []byte("999999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		"xray-vault-agy-1-0.pid",
		"xray-vault-agy-1-0.json",
		"xray-vault-agy-1-0.log",
		"xray-ping-abc.pid",
		"xray-ping-abc.json",
		"xray-ping-abc.log",
		"xray-system-a-0.pid",
		"xray-system-a-0.json",
		"xray-system-a-0.log",
		"xray-stale-orphan.json",
	} {
		write(f)
	}

	// Keep active system-a-0 while cleaning orphan vault/ping/stale files.
	CleanupOrphanXrayBridges(dir, true)

	for _, gone := range []string{
		"xray-vault-agy-1-0.pid",
		"xray-vault-agy-1-0.json",
		"xray-vault-agy-1-0.log",
		"xray-ping-abc.pid",
		"xray-ping-abc.json",
		"xray-ping-abc.log",
		"xray-stale-orphan.json",
	} {
		if _, err := os.Stat(filepath.Join(runDir, gone)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be cleaned up", gone)
		}
	}
	for _, kept := range []string{"xray-system-a-0.pid", "xray-system-a-0.json", "xray-system-a-0.log"} {
		if _, err := os.Stat(filepath.Join(runDir, kept)); err != nil {
			t.Fatalf("expected active system file %s to remain while keepSystem=true: %v", kept, err)
		}
	}

	// Stopping system-a-0 cleans pid and json, preserving system log for diagnostics.
	StopXrayBridge(dir, "system-a-0")
	for _, gone := range []string{"xray-system-a-0.pid", "xray-system-a-0.json"} {
		if _, err := os.Stat(filepath.Join(runDir, gone)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed on StopXrayBridge", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(runDir, "xray-system-a-0.log")); err != nil {
		t.Fatalf("expected system bridge log to be preserved for diagnostics: %v", err)
	}
}
