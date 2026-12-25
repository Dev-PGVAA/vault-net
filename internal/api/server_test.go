package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func TestAPIOriginGuardAndNodeImport(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	srv, err := New(st, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Cross-origin request from untrusted website must be rejected (403).
	reqBad := httptest.NewRequest(http.MethodPost, "/api/nodes/import", bytes.NewBufferString(`{"input":""}`))
	reqBad.Header.Set("Origin", "https://evil.example")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted origin, got %d", recBad.Code)
	}

	// 2. Import VLESS node locally, verify secret UUID is NOT leaked by GET /api/state.
	payload := `{"input":"vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=reality&sni=www.cloudflare.com&pbk=secretpbk&sid=01ab#NL-VPS"}`
	reqImp := httptest.NewRequest(http.MethodPost, "/api/nodes/import", bytes.NewBufferString(payload))
	recImp := httptest.NewRecorder()
	h.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on import, got %d: %s", recImp.Code, recImp.Body.String())
	}

	reqState := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, reqState)
	if recState.Code != http.StatusOK {
		t.Fatalf("expected 200 on state, got %d", recState.Code)
	}
	body := recState.Body.String()
	if bytes.Contains([]byte(body), []byte("11111111-2222-3333-4444-555555555555")) || bytes.Contains([]byte(body), []byte("secretpbk")) {
		t.Fatalf("secret UUID or reality pbk leaked in /api/state response: %s", body)
	}

	// 3. VPS script generator returns valid bootstrap script.
	reqVPS := httptest.NewRequest(http.MethodPost, "/api/vps/script", bytes.NewBufferString(`{"server_host":"198.51.100.10","reality_sni":"www.cloudflare.com"}`))
	recVPS := httptest.NewRecorder()
	h.ServeHTTP(recVPS, reqVPS)
	if recVPS.Code != http.StatusOK {
		t.Fatalf("expected 200 on vps script, got %d", recVPS.Code)
	}
	var vpsResp map[string]string
	_ = json.Unmarshal(recVPS.Body.Bytes(), &vpsResp)
	if !bytes.Contains([]byte(vpsResp["script"]), []byte("xtls-rprx-vision")) {
		t.Fatalf("expected VLESS-REALITY bootstrap script, got: %v", vpsResp)
	}
	if vpsResp["ssh_command"] != "ssh root@198.51.100.10 'bash -s' < vaultnet-vps-setup.sh" {
		t.Fatalf("expected server_host to populate ssh_command, got: %q", vpsResp["ssh_command"])
	}
	if bytes.Contains([]byte(body), []byte(`"last_scans":null`)) || bytes.Contains([]byte(body), []byte(`"accounts":null`)) || bytes.Contains([]byte(body), []byte(`"last_channels":null`)) {
		t.Fatalf("expected array fields to serialize as [] rather than null")
	}

	// 4. Create Safebox with Multi-Hop + TLS Split and bind an Account profile.
	reqVault := httptest.NewRequest(http.MethodPost, "/api/vaults", bytes.NewBufferString(`{"name":"Claude US","account_label":"claude-main","country_code":"US","timezone":"America/New_York","tls_split":true,"auto_sync_tz":true}`))
	recVault := httptest.NewRecorder()
	h.ServeHTTP(recVault, reqVault)
	if recVault.Code != http.StatusOK {
		t.Fatalf("expected 200 creating vault, got %d: %s", recVault.Code, recVault.Body.String())
	}
	var createdVault map[string]any
	_ = json.Unmarshal(recVault.Body.Bytes(), &createdVault)
	vid, _ := createdVault["id"].(string)
	if vid == "" {
		t.Fatalf("missing vault id")
	}

	reqAcct := httptest.NewRequest(http.MethodPost, "/api/accounts", bytes.NewBufferString(`{"name":"claude-main","provider":"claude","vault_id":"`+vid+`"}`))
	recAcct := httptest.NewRecorder()
	h.ServeHTTP(recAcct, reqAcct)
	if recAcct.Code != http.StatusOK {
		t.Fatalf("expected 200 creating account, got %d: %s", recAcct.Code, recAcct.Body.String())
	}

	// 5. Local aggregator endpoint returns JSON array.
	reqAgg := httptest.NewRequest(http.MethodGet, "/api/aggregator/local", nil)
	recAgg := httptest.NewRecorder()
	h.ServeHTTP(recAgg, reqAgg)
	if recAgg.Code != http.StatusOK {
		t.Fatalf("expected 200 on local aggregator, got %d", recAgg.Code)
	}

	// 6. SSH deploy without pinned fingerprint must be rejected.
	reqDeploy := httptest.NewRequest(http.MethodPost, "/api/vps/deploy", bytes.NewBufferString(`{"host":"198.51.100.10"}`))
	recDeploy := httptest.NewRecorder()
	h.ServeHTTP(recDeploy, reqDeploy)
	if recDeploy.Code == http.StatusOK {
		t.Fatalf("expected ssh deploy without fingerprint to fail")
	}
}

func TestKillSwitchCachedTargetedSwitchAndVaultProtocolSwitch(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	// Pre-populate cached killswitch_cidrs.txt so offline targeted-mode transitions require zero external fetches.
	var cb strings.Builder
	cb.WriteString("# cached cidrs\n")
	for i := 0; i < 125; i++ {
		fmt.Fprintf(&cb, "203.0.%d.0/24\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, "killswitch_cidrs.txt"), []byte(cb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = st.Update(func(s *types.AppState) error {
		s.KillSwitch.Enabled = false
		s.KillSwitch.ProtectedRanges = 125
		return nil
	})

	srv, err := New(st, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Import 3 protocols (XHTTP, VLESS TCP, Hysteria2)
	links := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.10:2096?type=xhttp&security=reality&sni=example.com&pbk=testpbk&sid=01ab&path=%2Fxhttp#NL-XHTTP",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.10:444?type=tcp&flow=xtls-rprx-vision&security=reality&sni=example.com&pbk=testpbk&sid=01ab#NL-TCP",
		"hy2://secretpass@198.51.100.10:443?sni=example.com&obfs=salamander&obfs-password=obfspass#NL-HY2",
	}, "\n")
	impBody, _ := json.Marshal(map[string]string{"input": links, "source": "Test"})
	recImp := httptest.NewRecorder()
	h.ServeHTTP(recImp, httptest.NewRequest(http.MethodPost, "/api/nodes/import", bytes.NewReader(impBody)))
	if recImp.Code != http.StatusOK {
		t.Fatalf("import 3 nodes failed (%d): %s", recImp.Code, recImp.Body.String())
	}

	snap := st.Snapshot()
	if len(snap.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(snap.Nodes))
	}

	// Create Safebox pinned to node 0 with an existing ExpectedIP, then switch it across node 1 and node 2
	recV := httptest.NewRecorder()
	h.ServeHTTP(recV, httptest.NewRequest(http.MethodPost, "/api/vaults", bytes.NewBufferString(
		fmt.Sprintf(`{"name":"SwitchBox","country_code":"NL","node_id":%q,"anchor_policy":"static"}`, snap.Nodes[0].ID),
	)))
	if recV.Code != http.StatusOK {
		t.Fatalf("create vault failed: %d %s", recV.Code, recV.Body.String())
	}
	var vCreated types.VaultConfig
	_ = json.Unmarshal(recV.Body.Bytes(), &vCreated)

	_ = st.Update(func(s *types.AppState) error {
		s.Vaults[0].Anchor.ExpectedIP = "104.28.251.181"
		return nil
	})

	for _, n := range snap.Nodes[1:] {
		recSw := httptest.NewRecorder()
		h.ServeHTTP(recSw, httptest.NewRequest(
			http.MethodPost,
			"/api/vaults/"+vCreated.ID+"/node",
			bytes.NewBufferString(fmt.Sprintf(`{"node_id":%q}`, n.ID)),
		))
		if recSw.Code != http.StatusOK {
			t.Fatalf("switch vault node to %s failed (%d): %s", n.Protocol, recSw.Code, recSw.Body.String())
		}
	}
	afterVault := st.Snapshot().Vaults[0]
	if afterVault.NodeID != snap.Nodes[2].ID || afterVault.Anchor.ExpectedIP != "" {
		t.Fatalf("expected vault node switched to %s with reset static anchor, got node=%s ip=%q",
			snap.Nodes[2].ID, afterVault.NodeID, afterVault.Anchor.ExpectedIP)
	}

	// Verify effectiveSystemRouting upgrades split modes to full_tunnel only while strict PF is armed
	effStrict := effectiveSystemRouting(
		types.RoutingConfig{Mode: types.RoutingSelectiveVPN},
		types.KillSwitchConfig{Mode: "strict"},
		true,
	)
	if effStrict.Mode != types.RoutingFullTunnel {
		t.Fatalf("expected strict PF to upgrade selective_vpn -> full_tunnel, got %s", effStrict.Mode)
	}
	effTargeted := effectiveSystemRouting(
		types.RoutingConfig{Mode: types.RoutingSelectiveVPN},
		types.KillSwitchConfig{Mode: "targeted"},
		true,
	)
	if effTargeted.Mode != types.RoutingSelectiveVPN {
		t.Fatalf("expected targeted PF to preserve selective_vpn, got %s", effTargeted.Mode)
	}

	// Switching Kill Switch mode strict -> targeted -> strict with pre-cached CIDRs must return 200 OK (never 502)
	for _, m := range []string{"strict", "targeted", "strict"} {
		recMode := httptest.NewRecorder()
		h.ServeHTTP(recMode, httptest.NewRequest(
			http.MethodPost,
			"/api/killswitch/mode",
			bytes.NewBufferString(fmt.Sprintf(`{"mode":%q}`, m)),
		))
		if recMode.Code != http.StatusOK {
			t.Fatalf("POST /api/killswitch/mode (%s) failed with %d: %s", m, recMode.Code, recMode.Body.String())
		}
	}
}

func TestPreferencesAndRedactedLogsAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	srv, err := New(st, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// 1. Read initial preferences via /api/state
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /api/state failed (%d): %s", recState.Code, recState.Body.String())
	}
	var initial struct {
		Preferences types.AppPreferences `json:"preferences"`
	}
	if err := json.Unmarshal(recState.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if initial.Preferences.PollIntervalSec != 3 || initial.Preferences.DefaultBenchProbes != 24 {
		t.Fatalf("unexpected default preferences: %+v", initial.Preferences)
	}

	// 2. Update preferences (preserving launch_at_login so host LaunchAgents stay untouched)
	next := initial.Preferences
	next.AutoConnectOnStart = true
	next.ScanTimeoutSec = 15
	next.DefaultBenchProbes = 48
	next.PollIntervalSec = 5
	next.DefaultStartTab = "routing"
	next.DefaultAnchorPol = "same_city"
	body, _ := json.Marshal(next)

	recUpd := httptest.NewRecorder()
	h.ServeHTTP(recUpd, httptest.NewRequest(http.MethodPost, "/api/preferences", bytes.NewReader(body)))
	if recUpd.Code != http.StatusOK {
		t.Fatalf("POST /api/preferences failed (%d): %s", recUpd.Code, recUpd.Body.String())
	}
	var updated types.AppPreferences
	if err := json.Unmarshal(recUpd.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated prefs: %v", err)
	}
	if !updated.AutoConnectOnStart || updated.ScanTimeoutSec != 15 || updated.DefaultBenchProbes != 48 || updated.DefaultStartTab != "routing" {
		t.Fatalf("preferences did not persist: %+v", updated)
	}

	// 3. Verify GET /api/system/logs redacts proxy UUIDs and secrets
	runDir := filepath.Join(dir, "run")
	_ = os.MkdirAll(runDir, 0o700)
	_ = os.WriteFile(
		filepath.Join(runDir, "system-tun.log"),
		[]byte("INFO starting tun utun99 uuid=11111111-2222-3333-4444-555555555555\n"),
		0o600,
	)
	recLogs := httptest.NewRecorder()
	h.ServeHTTP(recLogs, httptest.NewRequest(http.MethodGet, "/api/system/logs", nil))
	if recLogs.Code != http.StatusOK {
		t.Fatalf("GET /api/system/logs failed (%d): %s", recLogs.Code, recLogs.Body.String())
	}
	var logResp struct {
		TunLog  string `json:"tun_log"`
		XrayLog string `json:"xray_log"`
	}
	if err := json.Unmarshal(recLogs.Body.Bytes(), &logResp); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if !strings.Contains(logResp.TunLog, "utun99") {
		t.Fatalf("expected tun log output, got %q", logResp.TunLog)
	}
	if strings.Contains(logResp.TunLog, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("UUID leaked into /api/system/logs: %q", logResp.TunLog)
	}
}

func TestDeleteNodePrunesTransitPoolAndVaultRefs(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *types.AppState) error {
		s.Nodes = []types.ProxyNode{
			{ID: "n1", Name: "Node 1", Protocol: types.ProtoSOCKS5, Server: "198.51.100.1", Port: 1080},
			{ID: "n2", Name: "Node 2", Protocol: types.ProtoSOCKS5, Server: "198.51.100.2", Port: 1080},
		}
		s.Routing.ActiveNodeID = "n1"
		s.Routing.TransitNodeIDs = []string{"n1", "n2"}
		s.Routing.ExitHopNodeID = "n1"
		s.Vaults = []types.VaultConfig{
			{ID: "v1", Name: "Box 1", NodeID: "n1", TransitNodeIDs: []string{"n1", "n2"}, ExitHopNodeID: "n1"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := New(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/nodes/n1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/nodes/n1 failed (%d): %s", rec.Code, rec.Body.String())
	}

	after := st.Snapshot()
	if after.Routing.ActiveNodeID != "n2" || after.Routing.ExitHopNodeID != "" {
		t.Fatalf("unexpected routing refs after node delete: %+v", after.Routing)
	}
	if len(after.Routing.TransitNodeIDs) != 1 || after.Routing.TransitNodeIDs[0] != "n2" {
		t.Fatalf("expected TransitNodeIDs=[n2], got %+v", after.Routing.TransitNodeIDs)
	}
	if after.Vaults[0].NodeID != "n2" || after.Vaults[0].ExitHopNodeID != "" || len(after.Vaults[0].TransitNodeIDs) != 1 {
		t.Fatalf("expected vault refs pruned to n2, got %+v", after.Vaults[0])
	}
}
