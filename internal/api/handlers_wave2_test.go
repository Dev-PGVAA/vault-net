package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestWave2_SessionAuthAndMetaInjection(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ui := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><head><title>VaultNet</title></head><body></body></html>")},
	}
	srv, err := New(st, ui)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.EnableSessionAuth()
	h := srv.Handler()

	// 1. HTML index injects the session token meta tag without requiring auth
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: want 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<meta name="vaultnet-token" content="`+srv.SessionToken()+`"`) {
		t.Fatalf("index.html missing injected session token meta tag: %s", rec.Body.String())
	}

	// 2. Unauthenticated /api/state must return 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/state: want 401, got %d", rec.Code)
	}

	// 3. Valid X-VaultNet-Token header succeeds
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Header.Set("X-VaultNet-Token", srv.SessionToken())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /api/state (header): want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Valid ?token= query param succeeds (used by EventSource SSE)
	req = httptest.NewRequest(http.MethodGet, "/api/state?token="+srv.SessionToken(), nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /api/state (query): want 200, got %d", rec.Code)
	}
}

func TestWave2_VaultCloneBundleAndHarnesses(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Update(func(s *types.AppState) error {
		s.Vaults = append(s.Vaults, types.VaultConfig{
			ID:          "v-1",
			Name:        "DE Safebox",
			CountryCode: "DE",
			Timezone:    "Europe/Berlin",
			ListenPort:  24811,
			SidecarPort: 24861,
		})
		s.Cages = append(s.Cages, types.AGYCageConfig{
			ID:          "claude-de",
			Name:        "Claude DE",
			VaultID:     "v-1",
			RuntimeMode: types.CageModeNative,
			Program:     "claude",
			HomeDir:     t.TempDir(),
		})
		return nil
	})
	srv, err := New(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Add Vault entry with password + TOTP
	payload := `{"label":"Anthropic","username":"a@b.io","password":"secret-pw-123","totp_secret":"JBSWY3DPEHPK3PXP"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/claude-de/vault", strings.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST vault: got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-pw-123") || strings.Contains(rec.Body.String(), "JBSWY3DPEHPK3PXP") {
		t.Fatalf("POST vault leaked raw secret in response: %s", rec.Body.String())
	}
	var upsertResp struct {
		Entry types.VaultEntrySummary `json:"entry"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &upsertResp)
	if len(upsertResp.Entry.TOTPCode) != 6 || !upsertResp.Entry.HasPassword {
		t.Fatalf("unexpected vault summary: %+v", upsertResp.Entry)
	}

	// 2. Reveal password explicitly
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/claude-de/vault/"+upsertResp.Entry.ID+"/reveal", strings.NewReader(`{"field":"password"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "secret-pw-123") {
		t.Fatalf("POST reveal: got %d %s", rec.Code, rec.Body.String())
	}

	// 3. List harnesses
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cages/claude-de/harnesses", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"claude"`) {
		t.Fatalf("GET harnesses: got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Clone profile
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/claude-de/clone", strings.NewReader(`{"name":"Claude DE Clone"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "claude-de-clone") {
		t.Fatalf("POST clone: got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Export encrypted .vaultnet bundle and re-import it
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/claude-de/export-bundle", strings.NewReader(`{"passphrase":"my-strong-pass"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST export-bundle: got %d %s", rec.Code, rec.Body.String())
	}
	var expResp struct {
		Filename     string `json:"filename"`
		BundleBase64 string `json:"bundle_base64"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &expResp)
	if expResp.Filename != "claude-de.vaultnet" || expResp.BundleBase64 == "" {
		t.Fatalf("unexpected export resp: %+v", expResp)
	}

	impBody, _ := json.Marshal(map[string]string{
		"bundle_base64": expResp.BundleBase64,
		"passphrase":    "my-strong-pass",
		"vault_id":      "v-1",
		"name":          "Imported Claude",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/import-bundle", bytes.NewReader(impBody)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "imported-claude") {
		t.Fatalf("POST import-bundle: got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Idle snooze endpoint
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cages/claude-de/idle/snooze", strings.NewReader(`{"minutes":30}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "snoozed_until") {
		t.Fatalf("POST idle/snooze: got %d %s", rec.Code, rec.Body.String())
	}

	// 7. Toggle per-Safebox IPv6 support
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vaults/v-1/ipv6", strings.NewReader(`{"allow_ipv6":true}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allow_ipv6":true`) {
		t.Fatalf("POST vaults/v-1/ipv6: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSmartSubscriptionAndPerServerPing(t *testing.T) {
	// Local loopback TCP listener acting as a live reachable server for deterministic ping tests.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	livePort := ln.Addr().(*net.TCPAddr).Port

	// Mock subscription server returning 3 nodes (1 DE, 1 excluded RU, 1 NL) using public TEST-NET-2 IPs
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Profile-Title", "Smart-VPN")
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=10000; expire=1999999999")
		fmt.Fprintln(w, "socks5://198.51.100.21:1080#DE-Fast")
		fmt.Fprintln(w, "socks5://198.51.100.22:1080#RU-Skip")
		fmt.Fprintln(w, "socks5://198.51.100.23:1080#NL-Backup")
	}))
	defer subSrv.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Add Smart Subscription with ExcludeFilter="RU" (disable auto-ping on TEST-NET-2 to keep unit test instant)
	addBody, _ := json.Marshal(map[string]any{
		"url":               subSrv.URL,
		"smart_enabled":     true,
		"smart_strategy":    "lowest_latency",
		"exclude_filter":    "RU",
		"auto_ping_on_sync": false,
		"auto_select_best":  false,
		"update_hours":      3,
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/subscriptions", bytes.NewReader(addBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/subscriptions: got %d %s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		Subscription types.Subscription `json:"subscription"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if !addResp.Subscription.SmartEnabled || addResp.Subscription.NodeCount != 2 {
		t.Fatalf("expected smart sub with 2 filtered nodes (RU excluded), got %+v", addResp.Subscription)
	}

	// Point imported nodes at our local loopback TCP listener so ping succeeds deterministically in <5ms
	var targetNodeID string
	_ = st.Update(func(s *types.AppState) error {
		for i := range s.Nodes {
			if s.Nodes[i].SubscriptionID == addResp.Subscription.ID {
				s.Nodes[i].Server = "127.0.0.1"
				s.Nodes[i].Port = livePort
				if targetNodeID == "" {
					targetNodeID = s.Nodes[i].ID
				}
			}
		}
		return nil
	})

	// 2. Ping a single node by node_id
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/nodes/ping", strings.NewReader(fmt.Sprintf(`{"node_id":%q}`, targetNodeID))))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reachable":true`) {
		t.Fatalf("POST /api/nodes/ping single: got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Ping entire subscription via /api/subscriptions/{id}/ping
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+addResp.Subscription.ID+"/ping", strings.NewReader(`{"mode":"tcp"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"best_node_id"`) {
		t.Fatalf("POST /api/subscriptions/{id}/ping: got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Activate best / smart pool via /api/subscriptions/{id}/activate-best
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+addResp.Subscription.ID+"/activate-best", strings.NewReader(`{"use_pool":true}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"transit_node_ids"`) {
		t.Fatalf("POST activate-best: got %d %s", rec.Code, rec.Body.String())
	}
}
