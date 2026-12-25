package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestExportDiagnostics(t *testing.T) {
	const (
		ipv4       = "192.0.2.45"
		ipv6       = "2001:db8::45"
		urlIPv4    = "198.51.100.46"
		urlIPv6    = "2001:db8::46"
		nodeName   = "private node name"
		proxyUUID  = "11111111-2222-3333-4444-555555555555"
		dohToken   = "diagnostics-doh-token"
		auditToken = "diagnostics-audit-token"
	)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(state *types.AppState) error {
		state.Nodes = []types.ProxyNode{{Name: nodeName, Server: ipv4, UUID: proxyUUID}}
		state.Routing.DNS = types.DNSConfig{
			BootstrapServers: []string{ipv4, ipv6},
			RemoteDoH:        "https://[" + urlIPv6 + "]/dns-query?token=" + dohToken,
			BackupDoHs:       []string{"https://" + urlIPv4 + "/dns-query"},
			StaticHosts:      map[string]string{ipv4: ipv6, ipv6: ipv4},
		}
		state.KillSwitch.Enabled = true
		state.LastScans = []types.ScanReport{{
			Score:     91,
			PrimaryIP: ipv4,
			IPIntel:   map[string]types.IPIntel{ipv4: {}, ipv6: {}},
			Limitations: []string{
				`audit token="` + auditToken + `" at ` + ipv6,
			},
		}}
		state.LastChannels = []types.ChannelTestReport{{
			ExitIP:       ipv6,
			MedianRTTMs:  42,
			SpeedTested:  true,
			DownloadMbps: 85.5,
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	handler := (&Server{store: st}).Handler()

	for _, tt := range []struct {
		name  string
		query string
	}{
		{name: "hide IP", query: "?hide_ip=1"},
		{name: "default export"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/diagnostics/export"+tt.query, nil))
			body := rec.Body.String()
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, body)
			}
			var payload struct {
				NodesCount    int             `json:"nodes_count"`
				NodesMeta     []sanitizedNode `json:"nodes_meta"`
				DNSConfig     json.RawMessage `json:"dns_config"`
				LatestScan    json.RawMessage `json:"latest_scan"`
				LatestChannel json.RawMessage `json:"latest_channel"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("invalid diagnostics JSON: %v", err)
			}
			for _, secret := range []string{proxyUUID, dohToken, auditToken} {
				if strings.Contains(body, secret) {
					t.Errorf("export contains %q", secret)
				}
			}
			if payload.NodesCount != 1 {
				t.Errorf("nodes_count = %d, want 1", payload.NodesCount)
			}

			if tt.query != "" {
				for _, sensitive := range []string{ipv4, ipv6, urlIPv4, urlIPv6, nodeName, "nodes_meta", "remote_doh", "ip_intel", "limitations"} {
					if strings.Contains(body, sensitive) {
						t.Errorf("summary contains %q", sensitive)
					}
				}
				for _, metric := range []string{`"static_hosts_count": 2`, `"score": 91`, `"median_rtt_ms": 42`, `"download_mbps": 85.5`} {
					if !strings.Contains(body, metric) {
						t.Errorf("summary is missing %s", metric)
					}
				}
				return
			}

			if len(payload.NodesMeta) != 1 || payload.NodesMeta[0].Name != nodeName || payload.NodesMeta[0].Server != ipv4 {
				t.Errorf("unexpected nodes_meta: %+v", payload.NodesMeta)
			}
			var dns types.DNSConfig
			if err := json.Unmarshal(payload.DNSConfig, &dns); err != nil {
				t.Fatal(err)
			}
			if dns.StaticHosts[ipv4] != ipv6 || dns.StaticHosts[ipv6] != ipv4 || dns.RemoteDoH != "https://<redacted>" {
				t.Errorf("unexpected DNS config: %+v", dns)
			}
			var scan types.ScanReport
			if err := json.Unmarshal(payload.LatestScan, &scan); err != nil {
				t.Fatal(err)
			}
			if scan.PrimaryIP != ipv4 || len(scan.IPIntel) != 2 {
				t.Errorf("unexpected latest scan: %+v", scan)
			}
			var channel types.ChannelTestReport
			if err := json.Unmarshal(payload.LatestChannel, &channel); err != nil {
				t.Fatal(err)
			}
			if channel.ExitIP != ipv6 || channel.MedianRTTMs != 42 {
				t.Errorf("unexpected latest channel: %+v", channel)
			}
		})
	}
}
