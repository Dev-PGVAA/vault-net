package aggregator

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestDiscoverLocalClientsAndEncryptedFlag(t *testing.T) {
	home := t.TempDir()

	// 1. Simulated Clash Verge Rev profile
	clashDir := filepath.Join(home, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles")
	if err := os.MkdirAll(clashDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clashYAML := `
proxies:
  - name: "Remaining Traffic: 84 GB"
    type: socks5
    server: 8.8.8.8
    port: 8
  - name: "LT-REALITY"
    type: vless
    server: 198.51.100.12
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 01ab
rules:
  - DOMAIN-SUFFIX,ru,DIRECT
`
	if err := os.WriteFile(filepath.Join(clashDir, "work.yaml"), []byte(clashYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Simulated encrypted FlClash profile
	flDir := filepath.Join(home, "Library/Application Support/com.follow.clash/profiles")
	if err := os.MkdirAll(flDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flDir, "locked.yaml"), []byte("age-encryption.org/v1\n-> scrypt ...\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Simulated Surge Mac profile
	surgeDir := filepath.Join(home, "Library/Application Support/com.nssurge.surge-mac")
	if err := os.MkdirAll(surgeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	surgeConf := `
[Proxy]
Direct = direct
US-ISP = socks5, 203.0.113.40, 1080, user1, pass1, underlying-proxy=LT-REALITY
`
	if err := os.WriteFile(filepath.Join(surgeDir, "main.conf"), []byte(surgeConf), 0o600); err != nil {
		t.Fatal(err)
	}

	sources := DiscoverLocalClients(home)
	if len(sources) != 3 {
		t.Fatalf("expected 3 discovered local sources, got %d: %+v", len(sources), sources)
	}

	var importedClash, sawEncrypted, importedSurge bool
	for _, s := range sources {
		if s.AppName == "FlClash" && s.Encrypted {
			sawEncrypted = true
			if _, _, err := ImportLocalSource(s); err == nil {
				t.Errorf("expected encrypted FlClash profile import to fail cleanly")
			}
		}
		if s.AppName == "Clash Verge Rev" {
			nodes, audit, err := ImportLocalSource(s)
			if err != nil {
				t.Fatalf("import clash verge: %v", err)
			}
			if len(nodes) != 1 || audit.PlaceholdersSkipped != 1 || audit.StrippedDirects < 1 {
				t.Fatalf("unexpected clash import result: nodes=%d audit=%+v", len(nodes), audit)
			}
			importedClash = true
		}
		if s.AppName == "Surge Mac" {
			nodes, _, err := ImportLocalSource(s)
			if err != nil {
				t.Fatalf("import surge: %v", err)
			}
			if len(nodes) != 1 || nodes[0].UnderlyingProxy != "LT-REALITY" {
				t.Fatalf("unexpected surge nodes: %+v", nodes)
			}
			importedSurge = true
		}
	}
	if !importedClash || !sawEncrypted || !importedSurge {
		t.Fatalf("missing expected source coverage: clash=%v enc=%v surge=%v", importedClash, sawEncrypted, importedSurge)
	}
}

func TestMergeSubscriptionRetainsPinnedExit(t *testing.T) {
	st := &types.AppState{
		Nodes: []types.ProxyNode{
			{ID: "pinned-exit", Name: "US-ISP", SubscriptionID: "sub-1"},
			{ID: "old-transit", Name: "Old-NL", SubscriptionID: "sub-1"},
			{ID: "manual-vps", Name: "My-VPS"},
		},
		Vaults: []types.VaultConfig{
			{ID: "v1", ExitHopNodeID: "pinned-exit"},
		},
	}
	kept, err := MergeSubscriptionNodes(st, "sub-1", []types.ProxyNode{
		{ID: "new-transit", Name: "New-LT", SubscriptionID: "sub-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatalf("expected 1 pinned exit retained, got %d", kept)
	}
	if len(st.Nodes) != 3 {
		t.Fatalf("expected 3 nodes (pinned + manual + new), got %d", len(st.Nodes))
	}
}

func TestFilterNodesBySmartRules(t *testing.T) {
	nodes := []types.ProxyNode{
		{ID: "1", Name: "🇩🇪 Germany Reality", Country: "DE", Protocol: types.ProtoVLESS},
		{ID: "2", Name: "🇳🇱 Netherlands HY2", Country: "NL", Protocol: types.ProtoHysteria2},
		{ID: "3", Name: "🇷🇺 Russia Relay", Country: "RU", Protocol: types.ProtoVLESS},
		{ID: "4", Name: "Traffic Info 50GB", Protocol: types.ProtoSOCKS5},
	}

	kept, skipped, err := FilterNodesBySmartRules(nodes, "DE, NL, RU", "RU|Info")
	if err != nil {
		t.Fatalf("FilterNodesBySmartRules: %v", err)
	}
	if len(kept) != 2 || len(skipped) != 2 {
		t.Fatalf("expected 2 kept and 2 skipped, got kept=%d skipped=%d", len(kept), len(skipped))
	}
	if _, _, err := FilterNodesBySmartRules(nodes, "JP", ""); err == nil {
		t.Fatalf("expected error when filter removes all nodes")
	}
}

func TestParseSubscriptionHeaders(t *testing.T) {
	h := http.Header{}
	wantTitle := "🇳🇱 Family Anti-DPI VPN"
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(wantTitle)))
	h.Set("Profile-Update-Interval", "12")
	h.Set("Profile-Web-Page-Url", "https://panel.example.com/sub")
	h.Set("Subscription-Userinfo", "upload=10737418240; download=92341796864; total=1073741824000; expire=2147472000")

	meta := parseSubscriptionHeaders(h, "panel.example.com")
	if !meta.HasUserinfo {
		t.Fatalf("expected HasUserinfo=true")
	}
	if meta.Title != wantTitle {
		t.Fatalf("unexpected decoded title: %q", meta.Title)
	}
	if meta.UpdateHours != 12 {
		t.Fatalf("expected UpdateHours=12, got %d", meta.UpdateHours)
	}
	if meta.UploadBytes != 10737418240 || meta.DownloadBytes != 92341796864 || meta.TotalBytes != 1073741824000 {
		t.Fatalf("unexpected byte counters: %+v", meta)
	}
	if meta.ExpireUnix != 2147472000 || meta.SupportURL != "https://panel.example.com/sub" {
		t.Fatalf("unexpected expire/support: %+v", meta)
	}

	// X-Subscription-Userinfo with zero/unlimited counters still sets HasUserinfo=true
	h2 := http.Header{}
	h2.Set("X-Subscription-Userinfo", "upload=0; download=0; total=0; expire=0")
	meta2 := parseSubscriptionHeaders(h2, "unlimited.example.com")
	if !meta2.HasUserinfo || meta2.TotalBytes != 0 {
		t.Fatalf("expected HasUserinfo=true for unlimited zero-counter header, got %+v", meta2)
	}
}

func TestParseSubscriptionBodyMetaAndPlaceholders(t *testing.T) {
	raw := strings.Join([]string{
		"#profile-title: base64:" + base64.StdEncoding.EncodeToString([]byte("My NL Sub")),
		"#profile-update-interval: 8",
		"#subscription-userinfo: upload=1073741824; download=4294967296; total=107374182400; expire=1893456000",
		"socks5://1.2.3.4:1080#NL-1",
	}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	meta := parseSubscriptionBodyMeta(encoded, types.ImportAudit{})
	if !meta.HasUserinfo || meta.Title != "My NL Sub" || meta.UpdateHours != 8 {
		t.Fatalf("unexpected base64 body meta: %+v", meta)
	}
	if meta.UploadBytes != 1073741824 || meta.DownloadBytes != 4294967296 || meta.TotalBytes != 107374182400 || meta.ExpireUnix != 1893456000 {
		t.Fatalf("unexpected byte/expire meta: %+v", meta)
	}

	// Fallback from placeholder nodes (used / total + expiry)
	pairMeta := parseSubscriptionBodyMeta("", types.ImportAudit{
		Skipped: []types.SkippedItem{
			{Name: "Трафик: 12.5 / 100 ГБ"},
			{Name: "Истекает: 15.01.2027"},
		},
	})
	if !pairMeta.HasUserinfo || pairMeta.TotalBytes != 100*1024*1024*1024 || pairMeta.DownloadBytes != int64(12.5*1024*1024*1024) {
		t.Fatalf("unexpected placeholder pair meta: %+v", pairMeta)
	}
	if pairMeta.ExpireUnix <= 0 {
		t.Fatalf("expected parsed expire unix from Russian date, got %+v", pairMeta)
	}

	// Single remaining-traffic placeholder produces clean QuotaNote without faking 0 used bytes
	noteMeta := parseSubscriptionBodyMeta("", types.ImportAudit{
		Skipped: []types.SkippedItem{
			{Name: "Остаток трафика: 84.5 ГБ"},
		},
	})
	if noteMeta.QuotaNote != "Remaining: 84.5 GB" {
		t.Fatalf("expected QuotaNote='Remaining: 84.5 GB', got %+v", noteMeta)
	}
}

func TestFetchSubscriptionWithMetaFallsBackForUserinfoHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToLower(r.Header.Get("User-Agent")), "clash") {
			w.Header().Set("Subscription-Userinfo", "upload=536870912; download=2147483648; total=53687091200; expire=1893456000")
		}
		_, _ = w.Write([]byte("socks5://198.51.100.20:1080#NL-Node\n"))
	}))
	defer srv.Close()

	nodes, meta, _, err := FetchSubscriptionWithMeta(context.Background(), types.Subscription{
		ID:   "sub-test",
		Name: "FallbackTest",
		URL:  srv.URL + "/sub/token",
	}, "")
	if err != nil {
		t.Fatalf("FetchSubscriptionWithMeta: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	if !meta.HasUserinfo || meta.TotalBytes != 53687091200 {
		t.Fatalf("expected fallback UA probe to capture Subscription-Userinfo, got %+v", meta)
	}
}
