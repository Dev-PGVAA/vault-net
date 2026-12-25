package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vaultnet/internal/egressgate"
	"vaultnet/internal/proxy"
	"vaultnet/internal/scanner"
	"vaultnet/internal/store"
	"vaultnet/internal/types"
)

func newScanVaultTestServer(t *testing.T) (*Server, types.VaultConfig) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pm, err := proxy.NewManager(filepath.Join(st.DataDir(), "run"))
	if err != nil {
		t.Fatal(err)
	}
	vault := types.VaultConfig{
		ID: "vault-test", Name: "Test Safebox",
		ListenPort: 24801, SidecarPort: 24851,
		CountryCode: "US", Timezone: "America/New_York",
		Disposable: true, ProfileDir: filepath.Join(st.DataDir(), "profile"),
	}
	if err := st.Update(func(state *types.AppState) error {
		state.Vaults = []types.VaultConfig{vault}
		state.Routing.Mode = types.RoutingFullTunnel
		prefs := store.DefaultPreferences()
		prefs.ScanTimeoutSec = 12
		state.Preferences = &prefs
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gate := egressgate.New(vault.ID, "", "", types.ExitAnchor{Policy: types.AnchorStatic})
	if err := gate.GrantLease("192.0.2.10", "US"); err != nil {
		t.Fatal(err)
	}
	return &Server{store: st, proxyMgr: pm, gates: map[string]*egressgate.Gate{vault.ID: gate}}, vault
}

func TestScanOptionsUseHostRoutingOrExplicitSafebox(t *testing.T) {
	s, vault := newScanVaultTestServer(t)
	for _, target := range []string{"", "host"} {
		opts, err := s.buildScanOptions(target)
		if err != nil || opts.Target != "host" || opts.ProxyURL != "" || opts.TargetLabel != "Host Network (OS Routing)" || opts.Timeout != 12*time.Second {
			t.Fatalf("buildScanOptions(%q) = %+v, %v", target, opts, err)
		}
	}
	target := "vault:" + vault.ID
	opts, err := s.buildScanOptions(target)
	if err != nil || opts.Target != target || opts.ProxyURL != "socks5://127.0.0.1:24801" ||
		opts.ExpectedAnchorIP != "192.0.2.10" || opts.ExpectedCountry != vault.CountryCode || opts.ExpectedTimezone != vault.Timezone {
		t.Fatalf("buildScanOptions(%q) = %+v, %v", target, opts, err)
	}
	s.gates[vault.ID].CloseGate("test")
	for _, target := range []string{"unknown", "vault:", "vault:missing", target} {
		opts, err := s.buildScanOptions(target)
		if err == nil || opts.Target != "" || opts.ProxyURL != "" {
			t.Fatalf("buildScanOptions(%q) = %+v, %v, want target error", target, opts, err)
		}
	}
}

func TestScanEndpointsRejectInvalidTargets(t *testing.T) {
	s, _ := newScanVaultTestServer(t)
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/scan", `{"target":5}`},
		{"POST", "/api/scan", `{"target":null}`},
		{"POST", "/api/scan", `null`},
		{"POST", "/api/scan", `{"target":"host"} {}`},
		{"POST", "/api/scan", `{"target":`},
		{"POST", "/api/scan", `{"target":"unknown"}`},
		{"GET", "/api/scan/stream?target=unknown", ""},
		{"GET", "/api/channeltest/stream?target=unknown", ""},
		{"POST", "/api/scan/compare", `{"vault_id":"missing"}`},
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s %s with %q returned %d: %s", tc.method, tc.path, tc.body, rec.Code, rec.Body)
		}
	}
}

func TestScanCompareReportsPrimaryIPResultsAndErrors(t *testing.T) {
	s, vault := newScanVaultTestServer(t)
	for _, tc := range []struct {
		name, hostIP, vaultIP, failedTarget, summary string
		different                                    bool
	}{
		{name: "different", hostIP: "192.0.2.1", vaultIP: "192.0.2.10", summary: "only the primary IPs", different: true},
		{name: "same", hostIP: "2001:db8::1", vaultIP: "2001:db8:0::1", summary: "same primary IP"},
		{name: "missing", vaultIP: "192.0.2.10", summary: "Could not verify"},
		{name: "invalid", hostIP: "unknown", vaultIP: "192.0.2.10", summary: "Could not verify"},
		{name: "host error", failedTarget: "host"},
		{name: "safebox error", failedTarget: "vault:" + vault.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, opts scanner.Options) (types.ScanReport, error) {
				if opts.Target == tc.failedTarget {
					return types.ScanReport{}, errors.New("test scan failure")
				}
				switch opts.Target {
				case "host":
					if opts.ProxyURL == "" {
						return types.ScanReport{Target: opts.Target, PrimaryIP: tc.hostIP}, nil
					}
				case "vault:" + vault.ID:
					if opts.ProxyURL == "socks5://127.0.0.1:24801" {
						return types.ScanReport{Target: opts.Target, PrimaryIP: tc.vaultIP}, nil
					}
				}
				t.Errorf("unexpected scan options: %+v", opts)
				return types.ScanReport{}, errors.New("unexpected scan options")
			}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/scan/compare", strings.NewReader(`{"vault_id":"`+vault.ID+`"}`))
			s.scanCompare(rec, req, run)
			if tc.failedTarget != "" {
				if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "test scan failure") {
					t.Fatalf("got %d: %s, want scan error", rec.Code, rec.Body)
				}
				return
			}
			var got types.ScanCompareReport
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatalf("got %d: %s, want compare report", rec.Code, rec.Body)
			}
			if got.Host.Target != "host" || got.Safebox.Target != "vault:"+vault.ID ||
				got.IPsIsolated != tc.different || !strings.Contains(got.Summary, tc.summary) {
				t.Fatalf("unexpected compare report: %+v", got)
			}
		})
	}
}

func TestDeleteVaultProtectsLinkedCagesAndAccounts(t *testing.T) {
	for _, linkedType := range []string{"cage", "account", ""} {
		name := linkedType
		if name == "" {
			name = "unlinked"
		}
		t.Run(name, func(t *testing.T) {
			s, vault := newScanVaultTestServer(t)
			if err := os.Mkdir(vault.ProfileDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := s.store.Update(func(state *types.AppState) error {
				switch linkedType {
				case "cage":
					state.Cages = []types.AGYCageConfig{{ID: "cage-test", Name: "Linked Cage", VaultID: vault.ID}}
				case "account":
					state.Accounts = []types.AccountProfile{{ID: "acct-test", Name: "Linked Account", VaultID: vault.ID}}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, httptest.NewRequest("DELETE", "/api/vaults/"+vault.ID, nil))
			_, exists := findVault(s.store.Snapshot().Vaults, vault.ID)
			gate := s.gates[vault.ID]
			_, profileErr := os.Stat(vault.ProfileDir)
			if linkedType == "" {
				if rec.Code != http.StatusOK || exists || gate != nil || !os.IsNotExist(profileErr) {
					t.Fatalf("delete returned %d: %s (vault present=%v, gate present=%v, profile error=%v)", rec.Code, rec.Body, exists, gate != nil, profileErr)
				}
				return
			}
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "linked to "+linkedType) ||
				!exists || gate == nil || gate.Runtime().State != types.GateOpen || profileErr != nil {
				t.Fatalf("delete returned %d: %s (vault present=%v, gate present=%v, profile error=%v)", rec.Code, rec.Body, exists, gate != nil, profileErr)
			}
		})
	}
}

func TestCreateVaultPreservesPortsOfLinkedSafebox(t *testing.T) {
	s, vault := newScanVaultTestServer(t)
	if err := s.store.Update(func(state *types.AppState) error {
		state.Cages = []types.AGYCageConfig{{ID: "cage-test", VaultID: vault.ID}}
		state.Accounts = []types.AccountProfile{{ID: "acct-test", VaultID: vault.ID}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := s.store.Snapshot()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/vaults", strings.NewReader(`{"name":"New Safebox"}`)))
	after := s.store.Snapshot()
	if rec.Code != http.StatusOK || len(after.Vaults) != 2 {
		t.Fatalf("create returned %d: %s (vaults=%v)", rec.Code, rec.Body, after.Vaults)
	}
	if !reflect.DeepEqual(before.Vaults[0], after.Vaults[0]) ||
		!reflect.DeepEqual(before.Cages, after.Cages) || !reflect.DeepEqual(before.Accounts, after.Accounts) {
		t.Fatal("creating a safebox changed the existing safebox or its cage or account links")
	}
	created := after.Vaults[1]
	if created.ListenPort == vault.ListenPort || created.SidecarPort == vault.SidecarPort {
		t.Fatalf("new safebox reused existing ports: %+v", created)
	}
}

func TestCreateAccountRejectsMissingSafebox(t *testing.T) {
	s, _ := newScanVaultTestServer(t)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/accounts", strings.NewReader(`{"name":"test-account","vault_id":"missing"}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "safebox not found") || len(s.store.Snapshot().Accounts) != 0 {
		t.Fatalf("create account returned %d: %s", rec.Code, rec.Body)
	}
}

func TestAllocateVaultPortsAvoidsConfiguredAndSystemPorts(t *testing.T) {
	s := &Server{}
	available := func(int) bool { return true }
	var vaults []types.VaultConfig
	for i := 0; i < 80; i++ {
		used := s.usedVaultPorts(vaults)
		gate, sidecar, err := allocateVaultPorts(used, available)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range []int{gate, sidecar} {
			if used[port] || port == 24880 || port == 24895 || port < vaultPortPoolFirst || port >= 24900 {
				t.Fatalf("Safebox %d got unavailable port %d", i+1, port)
			}
		}
		if gate == sidecar {
			t.Fatalf("Safebox %d got the same port for gate and sidecar: %d", i+1, gate)
		}
		vaults = append(vaults, types.VaultConfig{ListenPort: gate, SidecarPort: sidecar})
	}
}

func TestAllocateVaultBridgeRangesUseActualPoolSize(t *testing.T) {
	s := &Server{vaultBridges: make(map[string]vaultBridgeRange)}
	vaults := []types.VaultConfig{
		{ID: "first", ListenPort: 24801, SidecarPort: vaultPortPoolFirst},
		{ID: "second", ListenPort: 24802, SidecarPort: 24880},
	}
	xray := types.ProxyNode{Transport: "xhttp"}
	native := types.ProxyNode{Protocol: types.ProtoShadowsocks}
	available := func(port int) bool { return port != vaultPortPoolFirst+2 }

	first, err := allocateVaultBridgeRange(s.usedVaultPorts(vaults), []types.ProxyNode{xray, native, xray}, available)
	if err != nil || first != (vaultBridgeRange{base: vaultPortPoolFirst + 3, count: 2}) {
		t.Fatalf("first bridge allocation = %+v, %v", first, err)
	}
	s.vaultBridges["first"] = first

	second, err := allocateVaultBridgeRange(s.usedVaultPorts(vaults), []types.ProxyNode{xray, xray, xray}, available)
	if err != nil || second != (vaultBridgeRange{base: first.base + first.count, count: 3}) {
		t.Fatalf("second bridge allocation = %+v, %v", second, err)
	}
	if _, err := allocateVaultBridgeRange(s.usedVaultPorts(vaults), []types.ProxyNode{xray, xray}, func(port int) bool {
		return port == vaultPortPoolFirst+1 || port == vaultPortPoolLast
	}); err == nil {
		t.Fatal("allocated bridges without enough contiguous ports")
	}
	if got, err := allocateVaultBridgeRange(s.usedVaultPorts(vaults), []types.ProxyNode{native}, available); err != nil || got != (vaultBridgeRange{}) {
		t.Fatalf("allocated bridge ports for native-only pool: %+v, %v", got, err)
	}
}

func TestCreateVaultReportsPortExhaustion(t *testing.T) {
	s, existing := newScanVaultTestServer(t)
	// Reserve the fallback pool for an active bridge range without opening listeners.
	s.vaultBridges = map[string]vaultBridgeRange{
		existing.ID: {base: vaultPortPoolFirst, count: vaultPortPoolLast - vaultPortPoolFirst + 1},
	}
	if err := s.store.Update(func(state *types.AppState) error {
		for port := 24802; port <= 24850; port++ {
			state.Vaults = append(state.Vaults, types.VaultConfig{ListenPort: port})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := s.store.Snapshot()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/vaults", strings.NewReader(`{"name":"New Safebox"}`)))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no available ports") ||
		!reflect.DeepEqual(before.Vaults, s.store.Snapshot().Vaults) {
		t.Fatalf("create returned %d: %s", rec.Code, rec.Body)
	}
}
