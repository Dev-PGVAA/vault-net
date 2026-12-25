package egressgate

import (
	"context"
	"net"
	"testing"
	"time"

	"vaultnet/internal/types"
)

func TestGateFailClosedAndDualClockLease(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	g := New("v1", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{
		Policy: types.AnchorStatic,
	})
	g.nowFn = func() time.Time { return now }

	ctx := context.Background()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("start gate: %v", err)
	}
	defer g.Stop()

	// 1. Starts Fail-Closed: connection must be dropped immediately.
	conn, err := net.DialTimeout("tcp", g.ListenAddr, time.Second)
	if err != nil {
		t.Fatalf("dial gate: %v", err)
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, _ := conn.Read(buf)
	conn.Close()
	if n != 0 {
		t.Fatalf("expected fail-closed drop with 0 bytes, got %d bytes", n)
	}
	if g.Runtime().BlockedConns == 0 {
		t.Fatalf("expected blocked_conns > 0")
	}

	// 2. Grant lease pins static anchor on first check and opens gate.
	if err := g.GrantLease("198.51.100.42", "NL"); err != nil {
		t.Fatalf("grant lease: %v", err)
	}
	if rt := g.Runtime(); rt.State != types.GateOpen || rt.LeaseSecsLeft < 85 {
		t.Fatalf("expected GateOpen with ~90s lease, got %+v", rt)
	}
	if g.Anchor().ExpectedIP != "198.51.100.42" {
		t.Fatalf("expected static anchor to pin 198.51.100.42, got %+v", g.Anchor())
	}

	// 3. Exit IP drift must be rejected and immediately close gate.
	if err := g.GrantLease("203.0.113.99", "DE"); err == nil {
		t.Fatalf("expected exit anchor drift error")
	}
	if g.Runtime().State != types.GateClosed {
		t.Fatalf("expected GateClosed after drift, got %s", g.Runtime().State)
	}

	// 4. Re-grant valid IP, then simulate laptop sleep (+95s wall jump).
	if err := g.GrantLease("198.51.100.42", "NL"); err != nil {
		t.Fatalf("re-grant lease: %v", err)
	}
	now = now.Add(95 * time.Second)
	if g.Runtime().State != types.GateClosed {
		t.Fatalf("expected expired lease after 95s sleep jump, got %s", g.Runtime().State)
	}
}

func TestGateHoldQueueResumesOnGrant(t *testing.T) {
	g := New("v2", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{Policy: types.AnchorAny})
	g.HoldWindow = 2 * time.Second
	if err := g.GrantLease("198.51.100.1", "US"); err != nil {
		t.Fatal(err)
	}
	g.EnterHold("reconnecting")

	resCh := make(chan error, 1)
	go func() {
		resCh <- g.waitUntilAllowed(context.Background())
	}()

	time.Sleep(80 * time.Millisecond)
	if g.Runtime().HeldConns != 1 {
		t.Fatalf("expected 1 held connection, got %d", g.Runtime().HeldConns)
	}
	if err := g.GrantLease("198.51.100.1", "US"); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-resCh:
		if err != nil {
			t.Fatalf("expected held conn to resume cleanly, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for held conn to resume")
	}
}

func TestGateFailClosedSelfTestRestoresState(t *testing.T) {
	g := New("v3", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{Policy: types.AnchorAny})
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer g.Stop()
	if err := g.GrantLease("198.51.100.99", "NL"); err != nil {
		t.Fatal(err)
	}

	ok, err := g.RunFailClosedSelfTest()
	if err != nil || !ok {
		t.Fatalf("expected fail-closed self-test to pass, ok=%v err=%v", ok, err)
	}
	if g.Runtime().State != types.GateOpen {
		t.Fatalf("expected gate to restore ACTIVE_GUARDED after self-test, got %s", g.Runtime().State)
	}
}

func TestGateCityRegionAnchorAndTransientStrikes(t *testing.T) {
	g := New("v4", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{Policy: types.AnchorCity})
	if err := g.GrantLeaseWithLocation("198.51.100.20", "DE", "Hesse", "Frankfurt"); err != nil {
		t.Fatalf("initial city pin failed: %v", err)
	}
	if g.Anchor().City != "Frankfurt" {
		t.Fatalf("expected pinned city Frankfurt, got %q", g.Anchor().City)
	}
	// Same city passes
	if err := g.GrantLeaseWithLocation("198.51.100.21", "DE", "Hesse", "Frankfurt"); err != nil {
		t.Fatalf("same city should pass: %v", err)
	}
	// 1st and 2nd transient failures hold without closing
	if closed := g.RecordTransientFailure("429"); closed || g.Runtime().State != types.GateDegraded {
		t.Fatalf("expected 1st strike DEGRADED_HOLD, got closed=%v state=%s", closed, g.Runtime().State)
	}
	if closed := g.RecordTransientFailure("502"); closed || g.Runtime().State != types.GateDegraded {
		t.Fatalf("expected 2nd strike DEGRADED_HOLD, got closed=%v state=%s", closed, g.Runtime().State)
	}
	// 3rd transient failure closes fail-closed
	if closed := g.RecordTransientFailure("timeout"); !closed || g.Runtime().State != types.GateClosed {
		t.Fatalf("expected 3rd strike GateClosed, got closed=%v state=%s", closed, g.Runtime().State)
	}
	// Re-open, then verify city drift closes immediately
	if err := g.GrantLeaseWithLocation("198.51.100.20", "DE", "Hesse", "Frankfurt"); err != nil {
		t.Fatal(err)
	}
	if err := g.GrantLeaseWithLocation("198.51.100.30", "DE", "Bavaria", "Munich"); err == nil {
		t.Fatalf("expected city drift error")
	}
	if g.Runtime().State != types.GateClosed {
		t.Fatalf("expected GateClosed after city drift, got %s", g.Runtime().State)
	}
}

func TestGateJournalBlocklistAndSelfExitAntiSSRF(t *testing.T) {
	g := New("v5", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{Policy: types.AnchorAny})
	if err := g.GrantLease("198.51.100.77", "NL"); err != nil {
		t.Fatal(err)
	}
	g.BlockHost("telemetry.example.com")
	if err := g.checkDestination("sub.telemetry.example.com"); err == nil {
		t.Fatalf("expected subdomain of blocked host to be refused")
	}
	if err := g.checkDestination("198.51.100.77"); err == nil {
		t.Fatalf("expected self-exit IP to be refused (anti-SSRF)")
	}
	if err := g.checkDestination("api.anthropic.com"); err != nil {
		t.Fatalf("expected allowed destination to pass: %v", err)
	}
	g.recordJournal("socks5", "api.anthropic.com", 443, true, "")
	g.recordJournal("http", "telemetry.example.com", 443, false, "blocked")
	entries := g.Journal(10)
	if len(entries) != 2 || entries[0].Host != "telemetry.example.com" || entries[0].Allowed {
		t.Fatalf("unexpected journal entries: %+v", entries)
	}
	g.UnblockHost("telemetry.example.com")
	if err := g.checkDestination("telemetry.example.com"); err != nil {
		t.Fatalf("expected unblocked host to pass: %v", err)
	}
}

func TestGateUpdateAnchorLive(t *testing.T) {
	g := New("v-repin", "127.0.0.1:0", "127.0.0.1:1", types.ExitAnchor{
		Policy:     types.AnchorStatic,
		ExpectedIP: "198.51.100.1",
	})
	if err := g.GrantLease("198.51.100.1", "NL"); err != nil {
		t.Fatalf("initial lease: %v", err)
	}
	g.UpdateAnchor("203.0.113.42")
	if got := g.Anchor().ExpectedIP; got != "203.0.113.42" {
		t.Fatalf("expected updated anchor 203.0.113.42, got %q", got)
	}
	if err := g.GrantLease("203.0.113.42", "DE"); err != nil {
		t.Fatalf("expected lease to accept repinned IP: %v", err)
	}
	if err := g.GrantLease("198.51.100.1", "NL"); err == nil {
		t.Fatalf("expected old IP to be rejected after live UpdateAnchor")
	}
}
