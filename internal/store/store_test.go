package store

import (
	"os"
	"path/filepath"
	"testing"

	"vaultnet/internal/types"
)

func TestOpenMigratesV1DNSDefaultsOnce(t *testing.T) {
	dir := t.TempDir()
	v1 := `{
  "version": 1,
  "nodes": [{"id": "n1", "name": "NL Node", "protocol": "vless", "server": "example.com", "port": 443}],
  "routing": {
    "mode": "smart_split",
    "active_node_id": "n1",
    "tun_interface": "utun99",
    "dns": {
      "bootstrap_servers": ["1.1.1.1", "223.5.5.5"],
      "remote_doh": "1.1.1.1",
      "strategy": "prefer_ipv6",
      "tunnel_direct_queries": false,
      "fake_ip": false,
      "block_dot_853": true
    },
    "rule_packs": {"ru_direct": true, "block_quic_stun": false}
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	if snap.Version != currentVersion {
		t.Fatalf("expected version %d, got %d", currentVersion, snap.Version)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].ID != "n1" {
		t.Fatalf("expected existing node preserved, got %+v", snap.Nodes)
	}
	if !snap.Routing.DNS.TunnelDirectQueries || !snap.Routing.DNS.FakeIP || !snap.Routing.RulePacks["block_quic_stun"] {
		t.Fatalf("expected v2 leak-proof defaults applied, got dns=%+v packs=%+v", snap.Routing.DNS, snap.Routing.RulePacks)
	}

	// Verify user can turn FakeIP off after migration and reopening preserves that choice.
	if err := s.Update(func(st *types.AppState) error {
		st.Routing.DNS.FakeIP = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Snapshot().Routing.DNS.FakeIP {
		t.Fatalf("expected user override FakeIP=false to persist after v2 migration")
	}
}
