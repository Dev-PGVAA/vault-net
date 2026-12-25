package scanner

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestParseCFTrace(t *testing.T) {
	body := "fl=29f12\nh=chatgpt.com\nip=198.51.100.42\nts=1730000000.123\nloc=NL\ncolo=AMS\n"
	kv := ParseCFTrace(body)
	if kv["ip"] != "198.51.100.42" || kv["loc"] != "NL" || kv["colo"] != "AMS" {
		t.Fatalf("unexpected parsed trace: %+v", kv)
	}
}

func TestClassifyMultiIP_Scenarios(t *testing.T) {
	t.Run("single consistent exit ignores control_ru", func(t *testing.T) {
		svcs := []types.ServiceProbeResult{
			{Key: "chatgpt", Name: "ChatGPT", Category: "ai", IP: "198.51.100.10", Country: "NL", Colo: "AMS"},
			{Key: "claude", Name: "Claude", Category: "ai", IP: "198.51.100.10", Country: "NL", Colo: "AMS"},
			{Key: "control-ru", Name: "Яндекс", Category: "control_ru", IP: "95.108.213.1", Country: "RU"},
		}
		diag := ClassifyMultiIP(svcs, nil)
		if diag.UniqueCount != 1 || diag.Cause != types.MultiIPNone {
			t.Fatalf("expected single clean IP, got %+v", diag)
		}
	})

	t.Run("direct leak to RU", func(t *testing.T) {
		svcs := []types.ServiceProbeResult{
			{Key: "chatgpt", Name: "ChatGPT", Category: "ai", IP: "198.51.100.10", Country: "NL", Colo: "AMS"},
			{Key: "claude", Name: "Claude", Category: "ai", IP: "91.198.174.1", Country: "RU"},
		}
		diag := ClassifyMultiIP(svcs, nil)
		if diag.UniqueCount != 2 || diag.Cause != types.MultiIPDirectLeak {
			t.Fatalf("expected direct_leak, got %+v", diag)
		}
	})

	t.Run("ipv4 and ipv6 split", func(t *testing.T) {
		svcs := []types.ServiceProbeResult{
			{Key: "chatgpt", Name: "ChatGPT", Category: "ai", IP: "198.51.100.10", Country: "NL", Colo: "AMS"},
			{Key: "claude", Name: "Claude", Category: "ai", IP: "2001:db8::1", Country: "NL", Colo: "AMS"},
		}
		diag := ClassifyMultiIP(svcs, nil)
		if diag.Cause != types.MultiIPDualStackV4V6 {
			t.Fatalf("expected ipv4_ipv6_split, got %+v", diag)
		}
	})

	t.Run("cloudflare warp split", func(t *testing.T) {
		svcs := []types.ServiceProbeResult{
			{Key: "chatgpt", Name: "ChatGPT", Category: "ai", IP: "104.28.1.5", Country: "DE", Colo: "FRA"},
			{Key: "claude", Name: "Claude", Category: "ai", IP: "198.51.100.77", Country: "LT"},
		}
		intel := map[string]types.IPIntel{
			"104.28.1.5":    {IP: "104.28.1.5", Country: "DE", Org: "Cloudflare, Inc."},
			"198.51.100.77": {IP: "198.51.100.77", Country: "LT", Org: "VPS Provider"},
		}
		diag := ClassifyMultiIP(svcs, intel)
		if diag.Cause != types.MultiIPWarpCFSplit {
			t.Fatalf("expected warp_cf_split, got %+v", diag)
		}
	})

	t.Run("vpn multi-exit pool rotation", func(t *testing.T) {
		svcs := []types.ServiceProbeResult{
			{Key: "chatgpt", Name: "ChatGPT", Category: "ai", IP: "198.51.100.10", Country: "NL", Colo: "AMS"},
			{Key: "claude", Name: "Claude", Category: "ai", IP: "203.0.113.20", Country: "DE", Colo: "FRA"},
		}
		diag := ClassifyMultiIP(svcs, nil)
		if diag.Cause != types.MultiIPPoolRotation {
			t.Fatalf("expected multi_exit_pool, got %+v", diag)
		}
	})
}

func TestFormatMarkdownHideIP(t *testing.T) {
	ok := true
	rep := types.ScanReport{
		Score:          90,
		Grade:          "ok",
		TargetLabel:    "Сейф US",
		PrimaryIP:      "198.51.100.42",
		PrimaryCountry: "US",
		MultiIP: types.MultiIPDiagnosis{
			UniqueCount: 1,
			Cause:       types.MultiIPNone,
		},
		Services: []types.ServiceProbeResult{
			{Name: "ChatGPT", Host: "chatgpt.com", IP: "198.51.100.42", Country: "US", Colo: "EWR", Allowed: &ok, RTTMs: 42},
		},
	}
	md := FormatMarkdown(rep, true)
	if strings.Contains(md, "198.51.100.42") {
		t.Fatalf("expected IP to be masked in markdown output:\n%s", md)
	}
	if !strings.Contains(md, "198.•••.•••.42") {
		t.Fatalf("expected masked IP pattern in markdown output:\n%s", md)
	}
}

type probeTransport func(*http.Request) (int, string)

func (transport probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status, body := transport(req)
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
}

func TestProbeEvidence(t *testing.T) {
	ctx := context.Background()
	client := &http.Client{Transport: probeTransport(func(req *http.Request) (int, string) {
		switch req.URL.Host {
		case "dns.google":
			return 200, `{"Status":0,"Answer":[{"data":"\"192.0.2.90\""},{"data":"\"edns0-client-subnet 104.28.200.181/24\""}]}`
		case "chatgpt.com":
			return 200, "ip=104.28.200.181\nloc=NL\ncolo=AMS"
		case "claude.ai":
			return 200, "ip=104.28.200.181:80\nloc=RU"
		case "ya.ru":
			return 200, ""
		default:
			return 503, "ip=104.28.200.181\nloc=NL"
		}
	})}
	got := make(map[string]types.ServiceProbeResult)
	for _, target := range DefaultServiceTargets {
		got[target.Key], _, _ = probeService(ctx, client, target)
	}
	doh, trace, control := got["google-gemini"], got["chatgpt"], got["control-ru"]
	if doh.IP != "" || doh.Allowed != nil || doh.DoHResolverIP != "192.0.2.90" || doh.EDNSSubnet != "104.28.200.0/24" || doh.Error != "" {
		t.Fatalf("unexpected DoH evidence: %+v", doh)
	}
	if trace.IP != "104.28.200.181" || got["claude"].IP != "" || got["claude"].Allowed != nil {
		t.Fatalf("trace validation failed: valid=%+v invalid=%+v", trace, got["claude"])
	}
	if control.HTTPStatus != 200 || control.Error != "" || control.IP != "" || control.IsDirectSignal {
		t.Fatalf("unexpected HTTP control: %+v", control)
	}
	if got["sora"].Error == "" || got["sora"].IP != "" {
		t.Fatalf("failed trace accepted: %+v", got["sora"])
	}
	// Include legacy DoH rows that stored a resolver or subnet as the service IP.
	legacy := doh
	legacy.IP, legacy.Country, legacy.EDNSSubnet = "192.0.2.90", "RU", ""
	svcs := []types.ServiceProbeResult{trace, control, doh, legacy}
	if ips := collectUniqueServiceIPs(svcs); len(ips) != 1 || ips[0] != trace.IP {
		t.Fatalf("unexpected lookup set: %v", ips)
	}
	if diag := ClassifyMultiIP(svcs, nil); diag.UniqueCount != 1 {
		t.Fatalf("unexpected exit grouping: %+v", diag)
	}
}

func TestReputationCoverageFallbackAndScore(t *testing.T) {
	for _, tc := range []struct {
		name, payload, source string
		known, score          int
		grade                 string
	}{
		{"Geo only", `{"error":"rate limited"}`, "ipwho.is", 0, 100, "warn"},
		{"Partial proxy flag with fallback geo", `{"is_proxy":true,"is_tor":null,"is_vpn":false}`, "api.ipapi.is", 2, 75, "bad"},
		{"Complete flags with fallback geo", `{"is_proxy":false,"is_tor":false,"is_vpn":false,"is_datacenter":false,"is_abuser":false}`, "api.ipapi.is", 5, 100, "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: probeTransport(func(req *http.Request) (int, string) {
				if req.URL.Host == "api.ipapi.is" {
					return 200, tc.payload
				}
				return 200, `{"success":true,"country_code":"NL"}`
			})}
			const ip = "104.28.200.181"
			intel := lookupIPIntel(context.Background(), client, ip)
			if intel.Country != "NL" || intel.GeoSource != "ipwho.is" || intel.Source != tc.source || len(intel.KnownFlags) != tc.known {
				t.Fatalf("incorrect provider metadata: %+v", intel)
			}
			rep := types.ScanReport{
				PrimaryIP: ip, PrimaryCountry: "NL",
				Services: []types.ServiceProbeResult{
					{Key: "chatgpt", ProbeType: "cf_trace", IP: ip, HTTPStatus: 200},
					{Key: "control-ru", Category: "control_ru", ProbeType: "http_status", HTTPStatus: 200},
					{Key: "google-gemini", ProbeType: "google_dns_txt", EDNSSubnet: "104.28.200.0/24", HTTPStatus: 200},
				},
				IPIntel: map[string]types.IPIntel{ip: intel},
				Leaks:   types.LeakCheckSummary{ClockChecked: true, IPv6Reachable: true, DNSLeakSuspected: true},
			}
			score, grade, findings := evaluateFindings(rep, Options{})
			if score != tc.score || grade != tc.grade {
				t.Fatalf("score=%d grade=%s findings=%+v", score, grade, findings)
			}
			for _, finding := range findings {
				if finding.Category == "ipv6" && finding.Penalty != 0 || finding.ID == "dns-ru-leak" || finding.ID == "rep-clean" {
					t.Fatalf("unsupported finding: %+v", finding)
				}
			}
		})
	}
}

func TestFormatMarkdownCurrentAndLegacy(t *testing.T) {
	rep := types.ScanReport{
		MethodVersion: 2, Score: 75, PrimaryIP: "104.28.200.181",
		Findings: []types.ScanFinding{{TitleSimple: "Proxy flag", Penalty: 25, DetailSimple: "Address 2001:db8::cafe."}},
		Services: []types.ServiceProbeResult{
			{Key: "google-gemini", HTTPStatus: 200, DoHResolverIP: "192.0.2.90", EDNSSubnet: "104.28.200.0/24"},
			{Category: "control_ru", HTTPStatus: 200},
			{Error: "dial tcp 198.51.100.42:443: timeout"},
		},
	}
	md := FormatMarkdown(rep, true)
	for _, ip := range []string{"104.28.200.181", "2001:db8::cafe", "192.0.2.90", "104.28.200.0", "198.51.100.42"} {
		if strings.Contains(md, ip) {
			t.Fatalf("found raw address %s in %s", ip, md)
		}
	}
	for _, phrase := range []string{"75/100", "−25", "EDNS client subnet", "Yandex (HTTP Control)", "WebRTC"} {
		if !strings.Contains(md, phrase) {
			t.Fatalf("missing %s in %s", phrase, md)
		}
	}
	rep.MethodVersion, rep.Score = 0, 85
	rep.Findings[0].TitleSimple = "Clean IP reputation"
	md = FormatMarkdown(rep, false)
	if strings.Contains(md, "85/100") || strings.Contains(md, "Clean IP") || strings.Contains(md, "192.0.2.90") || !strings.Contains(md, "older method") {
		t.Fatalf("legacy claims retained: %s", md)
	}
}

func TestIPAPIIsFreeAndPaidDecode(t *testing.T) {
	ctx := context.Background()
	freeJSON := `{"ip":"104.28.251.180","company":"Cloudflare, Inc.","asn":"AS13335 Cloudflare, Inc.","city":"Rotterdam","country":"The Netherlands","timezone":"Europe/Brussels"}`
	cFree := &http.Client{Transport: probeTransport(func(req *http.Request) (int, string) { return 200, freeJSON })}
	gotFree := lookupIPAPIIs(ctx, cFree, "104.28.251.180")
	if gotFree.Error != "" || gotFree.ASN != "AS13335" || gotFree.Org != "Cloudflare, Inc." {
		t.Fatalf("free tier decode failed: %+v", gotFree)
	}

	paidJSON := `{"ip":"104.28.251.180","is_vpn":true,"is_datacenter":true,"is_abuser":true,"company":{"name":"Cloudflare, Inc."},"asn":{"asn":13335,"org":"Cloudflare, Inc."},"location":{"country_code":"NL"}}`
	cPaid := &http.Client{Transport: probeTransport(func(req *http.Request) (int, string) { return 200, paidJSON })}
	gotPaid := lookupIPAPIIs(ctx, cPaid, "104.28.251.180")
	if gotPaid.Error != "" || gotPaid.Country != "NL" || !gotPaid.IsVPN || !gotPaid.IsHosting || !gotPaid.IsAbuser {
		t.Fatalf("paid tier decode failed: %+v", gotPaid)
	}
}

func TestSTUNBindingResponseParser(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	// Construct Binding Success Response (0x0101) with XOR-MAPPED-ADDRESS (0x0020) for 104.28.219.180
	// Cookie = 0x21 0x12 0xA4 0x42
	resp := []byte{
		0x01, 0x01, 0x00, 0x0c, // type, length=12
		0x21, 0x12, 0xa4, 0x42, // magic cookie
	}
	resp = append(resp, txID[:]...)
	resp = append(resp,
		0x00, 0x20, 0x00, 0x08, // XOR-MAPPED-ADDRESS, len 8
		0x00, 0x01, 0x00, 0x00, // reserved, IPv4, port
		104^0x21, 28^0x12, 219^0xa4, 180^0x42,
	)
	ip, ok := parseSTUNBindingResponse(resp, txID)
	if !ok || ip != "104.28.219.180" {
		t.Fatalf("expected 104.28.219.180, got ok=%v ip=%q", ok, ip)
	}
}

func TestEvaluateFindingsMatchesIndependentAuditPenalties(t *testing.T) {
	rep := types.ScanReport{
		PrimaryIP:      "104.28.251.180",
		PrimaryCountry: "NL",
		Services: []types.ServiceProbeResult{
			{Key: "chatgpt", ProbeType: "cf_trace", IP: "104.28.251.180", Country: "NL", HTTPStatus: 200},
		},
		IPIntel: map[string]types.IPIntel{
			"104.28.251.180": {
				IP: "104.28.251.180", Country: "NL", Source: "proxycheck.io",
				IsAbuser: true, IsVPN: true, IsHosting: true,
				KnownFlags: []string{"abuse", "hosting", "proxy", "tor", "vpn"},
				Providers: []types.IPProviderObservation{
					{Provider: "dnsbl", Status: "ok", IsAbuser: true},
					{Provider: "ip-api.com", Status: "ok", IsVPN: true},
					{Provider: "proxycheck.io", Status: "ok", IsHosting: true},
				},
			},
		},
		Leaks: types.LeakCheckSummary{
			ClockChecked:     true,
			DNSChecked:       true,
			DNSResolverIP:    "2a02:6b8:c43:845c::1",
			DNSCountry:       "RU",
			DNSOrg:           "YANDEX LLC",
			DNSLeakSuspected: true,
			WebRTCChecked:    true,
			WebRTCBlocked:    true,
		},
	}
	score, grade, _ := evaluateFindings(rep, Options{Target: "host"})
	// 100 - 25 (abuse) - 15 (vpn) - 15 (hosting) - 10 (RU DNS leak) = 35
	if score != 35 || grade != "bad" {
		t.Fatalf("expected 35/bad for abused IPv4 + RU DNS leak, got %d/%s", score, grade)
	}

	// Now clean IPv6 exit without abuse or DNS leak -> 100 - 15 (vpn) - 15 (hosting) = 70
	rep.IPIntel["104.28.251.180"] = types.IPIntel{
		IP: "2a09:bac5:4e57:26fa::3e2:4c", Country: "NL", Source: "proxycheck.io",
		IsVPN: true, IsHosting: true,
		KnownFlags: []string{"abuse", "hosting", "proxy", "tor", "vpn"},
	}
	rep.Leaks.DNSCountry = "NL"
	rep.Leaks.DNSOrg = "Cloudflare"
	rep.Leaks.DNSAnycast = true
	rep.Leaks.DNSLeakSuspected = false
	score2, grade2, _ := evaluateFindings(rep, Options{Target: "host"})
	if score2 != 70 || grade2 != "warn" {
		t.Fatalf("expected 70/warn for clean IPv6 WARP without DNS/STUN leak, got %d/%s", score2, grade2)
	}
}
