package selfcheck

import (
	"context"
	"testing"

	"vaultnet/internal/egressgate"
	"vaultnet/internal/types"
)

func TestUDPAssociateRejectedAndEgressGuard(t *testing.T) {
	g := egressgate.New("v-self", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{Policy: types.AnchorAny})
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer g.Stop()
	if err := g.GrantLease("198.51.100.42", "NL"); err != nil {
		t.Fatal(err)
	}

	if !probeSOCKS5UDPRejected(g.ListenAddr) {
		t.Fatalf("expected SOCKS5 UDP ASSOCIATE to be rejected by EgressGate")
	}
	if !probeSOCKS5IPv6Rejected(g.ListenAddr) {
		t.Fatalf("expected SOCKS5 IPv6 literal CONNECT to be rejected by EgressGate")
	}
}

func TestSelfCheckShowsIncompleteEvidence(t *testing.T) {
	status, detail := reputationResult(types.IPIntel{Source: "ipwho.is", Country: "NL"})
	if status != "warn" || detail != "0 of 5 flags available from ipwho.is. Remaining flags are unknown." {
		t.Fatalf("geo-only result: %s %s", status, detail)
	}
	status, _ = reputationResult(types.IPIntel{Source: "api.ipapi.is", KnownFlags: []string{"proxy"}, IsProxy: true})
	if status != "fail" {
		t.Fatalf("known proxy flag should fail the reputation check, got %s", status)
	}
	detail = dnsProbeDetail([]types.ServiceProbeResult{{ProbeType: "google_dns_txt", HTTPStatus: 200}})
	if detail != "Google returned a DNS-over-HTTPS response. System and browser DNS were not tested." {
		t.Fatalf("unexpected DNS claim: %s", detail)
	}
}
