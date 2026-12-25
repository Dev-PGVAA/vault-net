package egressgate

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vaultnet/internal/netguard"
	"vaultnet/internal/types"
)

const (
	DefaultLeaseTTL       = 90 * time.Second
	DefaultHoldWindow     = 15 * time.Second
	MaxHeldConns          = 64
	MaxJournalEntries     = 500
	TransientFailureLimit = 3
)

// Gate is the Fail-Closed SOCKS5 + HTTP proxy gateway sitting in front of a Safebox sing-box sidecar.
type Gate struct {
	VaultID      string
	ListenAddr   string
	UpstreamAddr string // Local sing-box mixed/socks5 inbound (e.g. 127.0.0.1:24851)
	LeaseTTL     time.Duration
	HoldWindow   time.Duration
	TLSSplit     bool // Fragment TLS ClientHello > 1000B into 2 segments to avoid PQ-TLS EOF resets

	guard *netguard.Guard
	nowFn func() time.Time // injectable for deterministic dual-clock sleep tests

	mu                sync.RWMutex
	state             types.GateState
	anchor            types.ExitAnchor
	exitIP            string
	exitCountry       string
	exitRegion        string
	exitCity          string
	transientFailures int
	leaseMonoAt       time.Time
	leaseWallAt       time.Time
	lastCheckAt       *time.Time
	lastError         string
	holdCond          *sync.Cond
	activeConns       map[net.Conn]struct{}
	heldConns         int
	blockedConns      atomic.Int64
	blockedHosts      map[string]struct{}
	journal           []types.JournalEntry
	journalSeq        uint64

	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// New creates a fail-closed EgressGate (starts in LOCKED_IDLE).
func New(vaultID, listenAddr, upstreamAddr string, anchor types.ExitAnchor) *Gate {
	g := &Gate{
		VaultID:      vaultID,
		ListenAddr:   listenAddr,
		UpstreamAddr: upstreamAddr,
		LeaseTTL:     DefaultLeaseTTL,
		HoldWindow:   DefaultHoldWindow,
		guard:        netguard.New(),
		nowFn:        time.Now,
		state:        types.GateClosed,
		anchor:       anchor,
		activeConns:  make(map[net.Conn]struct{}),
		blockedHosts: make(map[string]struct{}),
	}
	g.holdCond = sync.NewCond(&g.mu)
	return g
}

// SetAllowIPv6 configures whether the gate permits public IPv6 destinations through the tunnel.
func (g *Gate) SetAllowIPv6(allow bool) {
	g.mu.Lock()
	g.guard.AllowIPv6 = allow
	g.mu.Unlock()
}

// Start binds 127.0.0.1:<port> and serves incoming SOCKS5/HTTP requests in Fail-Closed mode.
func (g *Gate) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", g.ListenAddr)
	if err != nil {
		return fmt.Errorf("egressgate listen %s: %w", g.ListenAddr, err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	g.mu.Lock()
	g.listener = ln
	g.ListenAddr = ln.Addr().String()
	g.cancel = cancel
	g.mu.Unlock()

	g.wg.Add(1)
	go g.acceptLoop(runCtx, ln)
	return nil
}

// Stop closes the listener and severs all active/held connections.
func (g *Gate) Stop() error {
	g.CloseGate("stopped")
	g.mu.Lock()
	cancel := g.cancel
	ln := g.listener
	g.listener = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	g.wg.Wait()
	return nil
}

// MarkChecking transitions the gate into ARMING_VERIFYING.
func (g *Gate) MarkChecking() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = types.GateChecking
	g.lastError = ""
}

// GrantLease validates the observed Exit IP against the ExitAnchor and opens the gate for LeaseTTL.
// Both monotonic and wall-clock timestamps are stored so laptop sleep immediately expires the lease.
func (g *Gate) GrantLease(observedIP, observedCountry string) error {
	return g.GrantLeaseWithLocation(observedIP, observedCountry, "", "")
}

// GrantLeaseWithLocation validates IP, country, region, and city against the ExitAnchor.
func (g *Gate) GrantLeaseWithLocation(observedIP, observedCountry, observedRegion, observedCity string) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.nowFn()
	ts := now.UTC()
	g.lastCheckAt = &ts

	if err := g.checkAnchorLocked(observedIP, observedCountry, observedRegion, observedCity); err != nil {
		g.transientFailures = 0
		g.state = types.GateClosed
		g.lastError = err.Error()
		g.dropAllActiveLocked()
		g.holdCond.Broadcast()
		return err
	}

	// Pin anchor fields on first successful verification if none were set yet.
	switch g.anchor.Policy {
	case types.AnchorStatic:
		if g.anchor.ExpectedIP == "" && observedIP != "" {
			g.anchor.ExpectedIP = observedIP
			g.anchor.Country = observedCountry
			g.anchor.Region = observedRegion
			g.anchor.City = observedCity
			g.anchor.LockedAt = &ts
		}
	case types.AnchorCountry:
		if g.anchor.Country == "" && observedCountry != "" {
			g.anchor.Country = observedCountry
			g.anchor.LockedAt = &ts
		}
	case types.AnchorRegion:
		if g.anchor.Region == "" && observedRegion != "" {
			g.anchor.Region = observedRegion
			g.anchor.Country = observedCountry
			g.anchor.LockedAt = &ts
		}
	case types.AnchorCity:
		if g.anchor.City == "" && observedCity != "" {
			g.anchor.City = observedCity
			g.anchor.Region = observedRegion
			g.anchor.Country = observedCountry
			g.anchor.LockedAt = &ts
		}
	}

	g.exitIP = observedIP
	g.exitCountry = observedCountry
	if observedRegion != "" {
		g.exitRegion = observedRegion
	}
	if observedCity != "" {
		g.exitCity = observedCity
	}
	g.transientFailures = 0
	g.leaseMonoAt = now
	g.leaseWallAt = now.Round(0) // strip monotonic reading to store pure wall clock
	g.state = types.GateOpen
	g.lastError = ""
	g.holdCond.Broadcast()
	return nil
}

// RecordTransientFailure implements anclav-style 3-strike tolerance on an already-open gate:
// 1-2 consecutive transient probe errors keep active streams alive in DEGRADED_HOLD;
// reaching TransientFailureLimit (3) or failing while not Open closes fail-closed immediately.
func (g *Gate) RecordTransientFailure(reason string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != types.GateOpen && g.state != types.GateDegraded {
		g.transientFailures = 0
		g.state = types.GateClosed
		g.lastError = reason
		g.dropAllActiveLocked()
		g.holdCond.Broadcast()
		return true
	}
	g.transientFailures++
	if g.transientFailures >= TransientFailureLimit {
		g.transientFailures = 0
		g.state = types.GateClosed
		g.lastError = reason
		g.dropAllActiveLocked()
		g.holdCond.Broadcast()
		return true
	}
	g.state = types.GateDegraded
	g.lastError = fmt.Sprintf("%s (transient %d/%d)", reason, g.transientFailures, TransientFailureLimit)
	return false
}

// EnterHold transitions the gate to DEGRADED_HOLD so transient reconnects pause new connections instead of failing immediately.
func (g *Gate) EnterHold(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state == types.GateOpen {
		g.state = types.GateDegraded
		g.lastError = reason
	}
}

// CloseGate transitions to LOCKED_IDLE and severs all active connections immediately.
func (g *Gate) CloseGate(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = types.GateClosed
	g.lastError = reason
	g.dropAllActiveLocked()
	g.holdCond.Broadcast()
}

// Freeze transitions to FROZEN_PAUSED and severs all active connections.
func (g *Gate) Freeze(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = types.GateFrozen
	g.lastError = reason
	g.dropAllActiveLocked()
	g.holdCond.Broadcast()
}

// RunFailClosedSelfTest briefly forces the gate into Fail-Closed for 250ms and verifies that
// a live TCP probe to ListenAddr receives 0 bytes and increments blocked_conns, then restores state.
func (g *Gate) RunFailClosedSelfTest() (bool, error) {
	g.mu.Lock()
	prevState := g.state
	prevErr := g.lastError
	listenAddr := g.ListenAddr
	g.state = types.GateClosed
	g.lastError = "fail-closed fault injection self-test"
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		g.state = prevState
		g.lastError = prevErr
		g.holdCond.Broadcast()
		g.mu.Unlock()
	}()

	before := g.blockedConns.Load()
	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		return false, err
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	_ = conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
	buf := make([]byte, 4)
	n, _ := conn.Read(buf)
	_ = conn.Close()

	time.Sleep(40 * time.Millisecond)
	after := g.blockedConns.Load()
	return n == 0 && after > before, nil
}

// Runtime returns a snapshot of the gate's live operational state.
func (g *Gate) Runtime() types.VaultRuntime {
	g.mu.RLock()
	defer g.mu.RUnlock()

	state := g.effectiveStateLocked()
	rt := types.VaultRuntime{
		VaultID:      g.VaultID,
		State:        state,
		ExitIP:       g.exitIP,
		ExitCountry:  g.exitCountry,
		ActiveConns:  len(g.activeConns),
		HeldConns:    g.heldConns,
		BlockedConns: g.blockedConns.Load(),
		LastError:    g.lastError,
		LastCheckAt:  g.lastCheckAt,
	}
	if state == types.GateOpen {
		exp := g.leaseWallAt.Add(g.LeaseTTL)
		rt.LeaseExpires = &exp
		left := int(g.leaseRemainingLocked().Seconds())
		if left < 0 {
			left = 0
		}
		rt.LeaseSecsLeft = left
	}
	return rt
}

// Anchor returns the current (possibly newly pinned) ExitAnchor.
func (g *Gate) Anchor() types.ExitAnchor {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.anchor
}

// UpdateAnchor updates the live gate's pinned ExpectedIP (used by Re-Pin Anchor).
func (g *Gate) UpdateAnchor(expectedIP string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.anchor.ExpectedIP = strings.TrimSpace(expectedIP)
	if g.anchor.ExpectedIP != "" {
		now := g.nowFn().UTC()
		g.anchor.LockedAt = &now
	} else {
		g.anchor.LockedAt = nil
	}
}

func (g *Gate) checkAnchorLocked(ip, country, region, city string) error {
	if ip == "" {
		return errors.New("exit anchor check failed: empty exit IP")
	}
	switch g.anchor.Policy {
	case types.AnchorStatic:
		if g.anchor.ExpectedIP != "" && g.anchor.ExpectedIP != ip {
			return fmt.Errorf("exit anchor drift: expected %s, got %s", g.anchor.ExpectedIP, ip)
		}
	case types.AnchorCountry:
		if g.anchor.Country != "" && !strings.EqualFold(g.anchor.Country, country) {
			return fmt.Errorf("exit country drift: expected %s, got %s", g.anchor.Country, country)
		}
	case types.AnchorRegion:
		if g.anchor.Country != "" && country != "" && !strings.EqualFold(g.anchor.Country, country) {
			return fmt.Errorf("exit country drift: expected %s, got %s", g.anchor.Country, country)
		}
		if g.anchor.Region != "" && region != "" && !strings.EqualFold(g.anchor.Region, region) {
			return fmt.Errorf("exit region drift: expected %s, got %s", g.anchor.Region, region)
		}
	case types.AnchorCity:
		if g.anchor.Country != "" && country != "" && !strings.EqualFold(g.anchor.Country, country) {
			return fmt.Errorf("exit country drift: expected %s, got %s", g.anchor.Country, country)
		}
		if g.anchor.City != "" && city != "" && !strings.EqualFold(g.anchor.City, city) {
			return fmt.Errorf("exit city drift: expected %s, got %s", g.anchor.City, city)
		}
	}
	return nil
}

// SetBlockedHosts replaces the per-Safebox host blocklist.
func (g *Gate) SetBlockedHosts(hosts []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.blockedHosts = make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		norm := normalizeBlockHost(h)
		if norm != "" {
			g.blockedHosts[norm] = struct{}{}
		}
	}
}

// BlockHost adds a domain or IP to this Safebox's blocklist.
func (g *Gate) BlockHost(host string) string {
	norm := normalizeBlockHost(host)
	if norm == "" {
		return ""
	}
	g.mu.Lock()
	g.blockedHosts[norm] = struct{}{}
	g.mu.Unlock()
	return norm
}

// UnblockHost removes a domain or IP from this Safebox's blocklist.
func (g *Gate) UnblockHost(host string) {
	norm := normalizeBlockHost(host)
	if norm == "" {
		return
	}
	g.mu.Lock()
	delete(g.blockedHosts, norm)
	g.mu.Unlock()
}

// BlockedHosts returns the sorted list of blocked hosts for this Safebox.
func (g *Gate) BlockedHosts() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.blockedHosts))
	for h := range g.blockedHosts {
		out = append(out, h)
	}
	return out
}

func normalizeBlockHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	return h
}

func (g *Gate) checkDestination(host string) error {
	if err := g.guard.CheckHost(host); err != nil {
		return err
	}
	norm := normalizeBlockHost(host)
	g.mu.RLock()
	exitIP := g.exitIP
	_, exact := g.blockedHosts[norm]
	suffixBlocked := false
	if !exact && len(g.blockedHosts) > 0 {
		for blocked := range g.blockedHosts {
			if strings.HasSuffix(norm, "."+blocked) {
				suffixBlocked = true
				break
			}
		}
	}
	g.mu.RUnlock()
	if exitIP != "" && strings.EqualFold(norm, exitIP) {
		return fmt.Errorf("blocked self-exit IP %q (anti-SSRF)", host)
	}
	if exact || suffixBlocked {
		return fmt.Errorf("blocked by profile host rule: %s", host)
	}
	return nil
}

func (g *Gate) recordJournal(protocol, host string, port int, allowed bool, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.journalSeq++
	entry := types.JournalEntry{
		Seq:       g.journalSeq,
		Timestamp: g.nowFn().UTC(),
		Protocol:  protocol,
		Host:      host,
		Port:      port,
		Allowed:   allowed,
		Reason:    reason,
	}
	if len(g.journal) >= MaxJournalEntries {
		copy(g.journal, g.journal[1:])
		g.journal[len(g.journal)-1] = entry
	} else {
		g.journal = append(g.journal, entry)
	}
}

// Journal returns up to limit most recent outbound requests (newest first).
func (g *Gate) Journal(limit int) []types.JournalEntry {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if limit <= 0 || limit > len(g.journal) {
		limit = len(g.journal)
	}
	out := make([]types.JournalEntry, 0, limit)
	for i := len(g.journal) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, g.journal[i])
	}
	return out
}

// ClearJournal empties the in-memory request log for this Safebox.
func (g *Gate) ClearJournal() {
	g.mu.Lock()
	g.journal = nil
	g.mu.Unlock()
}

func (g *Gate) leaseRemainingLocked() time.Duration {
	if g.leaseMonoAt.IsZero() || g.leaseWallAt.IsZero() {
		return 0
	}
	now := g.nowFn()
	monoElapsed := now.Sub(g.leaseMonoAt)
	wallElapsed := now.Round(0).Sub(g.leaseWallAt)

	// Dual-clock guard: if wall clock jumped forward (laptop sleep) or backward, expire immediately.
	if wallElapsed < -5*time.Second || wallElapsed > g.LeaseTTL || monoElapsed > g.LeaseTTL {
		return 0
	}
	elapsed := monoElapsed
	if wallElapsed > elapsed {
		elapsed = wallElapsed
	}
	rem := g.LeaseTTL - elapsed
	if rem < 0 {
		return 0
	}
	return rem
}

func (g *Gate) effectiveStateLocked() types.GateState {
	if g.state == types.GateOpen && g.leaseRemainingLocked() <= 0 {
		return types.GateClosed
	}
	return g.state
}

func (g *Gate) waitUntilAllowed(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.effectiveStateLocked() == types.GateOpen {
		return nil
	}
	if g.state != types.GateDegraded {
		return fmt.Errorf("gate is %s (fail-closed)", g.effectiveStateLocked())
	}
	if g.heldConns >= MaxHeldConns {
		return errors.New("hold queue full")
	}

	g.heldConns++
	defer func() { g.heldConns-- }()

	deadline := g.nowFn().Add(g.HoldWindow)
	done := make(chan struct{})
	go func() {
		timer := time.NewTimer(g.HoldWindow)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-done:
			return
		}
		g.mu.Lock()
		g.holdCond.Broadcast()
		g.mu.Unlock()
	}()
	defer close(done)

	for {
		if st := g.effectiveStateLocked(); st == types.GateOpen {
			return nil
		} else if st != types.GateDegraded {
			return fmt.Errorf("gate closed during hold (%s)", st)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if g.nowFn().After(deadline) {
			return errors.New("hold window expired")
		}
		g.holdCond.Wait()
	}
}

func (g *Gate) dropAllActiveLocked() {
	for c := range g.activeConns {
		_ = c.Close()
		delete(g.activeConns, c)
	}
}

func (g *Gate) trackConn(c net.Conn) {
	g.mu.Lock()
	g.activeConns[c] = struct{}{}
	g.mu.Unlock()
}

func (g *Gate) untrackConn(c net.Conn) {
	g.mu.Lock()
	delete(g.activeConns, c)
	g.mu.Unlock()
}

func (g *Gate) acceptLoop(ctx context.Context, ln net.Listener) {
	defer g.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		g.wg.Add(1)
		go func(c net.Conn) {
			defer g.wg.Done()
			g.handleConn(ctx, c)
		}(conn)
	}
}

func (g *Gate) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()

	if err := g.waitUntilAllowed(ctx); err != nil {
		g.blockedConns.Add(1)
		return
	}

	g.trackConn(client)
	defer g.untrackConn(client)

	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == 0x05 {
		g.handleSOCKS5(ctx, client, br)
		return
	}
	g.handleHTTP(ctx, client, br)
}

func (g *Gate) handleSOCKS5(ctx context.Context, client net.Conn, br *bufio.Reader) {
	// Client greeting: VER NMETHODS METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: NO AUTH (0x00)
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // CONNECT only (block UDP ASSOCIATE to prevent unproxied UDP tricks)
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		g.blockedConns.Add(1)
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		addr, _ := netip.AddrFromSlice(ip)
		host = addr.String()
	case 0x03: // Domain
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(l))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6 — suppressed by netguard
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		addr, _ := netip.AddrFromSlice(ip)
		host = addr.String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	if err := g.checkDestination(host); err != nil {
		g.blockedConns.Add(1)
		g.recordJournal("socks5", host, port, false, err.Error())
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // Connection not allowed by ruleset
		return
	}

	upstream, err := dialUpstreamSOCKS5(ctx, g.UpstreamAddr, host, port)
	if err != nil {
		g.recordJournal("socks5", host, port, false, "upstream dial failed")
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	g.recordJournal("socks5", host, port, true, "")
	defer upstream.Close()
	g.trackConn(upstream)
	defer g.untrackConn(upstream)

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBoth(client, br, upstream, g.TLSSplit)
}

func (g *Gate) handleHTTP(ctx context.Context, client net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	targetHost := req.Host
	if targetHost == "" {
		targetHost = req.URL.Host
	}
	host, portStr, err := net.SplitHostPort(targetHost)
	if err != nil {
		host = targetHost
		if req.Method == http.MethodConnect {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = 80
	}

	if err := g.checkDestination(host); err != nil {
		g.blockedConns.Add(1)
		g.recordJournal("http", host, port, false, err.Error())
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nVaultNet EgressGate blocked destination\r\n")
		return
	}

	upstream, err := dialUpstreamSOCKS5(ctx, g.UpstreamAddr, host, port)
	if err != nil {
		g.recordJournal("http", host, port, false, "upstream dial failed")
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	g.recordJournal("http", host, port, true, "")
	defer upstream.Close()
	g.trackConn(upstream)
	defer g.untrackConn(upstream)

	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		pipeBoth(client, br, upstream, g.TLSSplit)
		return
	}

	// Plain HTTP proxy request forwarded over the upstream tunnel.
	req.RequestURI = ""
	if err := req.Write(upstream); err != nil {
		return
	}
	pipeBoth(client, br, upstream, false)
}

// dialUpstreamSOCKS5 connects to the local sing-box mixed/socks5 inbound and performs a SOCKS5 CONNECT.
func dialUpstreamSOCKS5(ctx context.Context, proxyAddr, destHost string, destPort int) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Greeting: NO AUTH
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("upstream socks5 auth rejected")
	}

	// Build CONNECT request (IPv4 ATYP=0x01, IPv6 ATYP=0x04, or domain ATYP=0x03 so DNS resolves remotely inside sing-box)
	var buf []byte
	buf = append(buf, 0x05, 0x01, 0x00)
	if addr, err := netip.ParseAddr(destHost); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			b4 := addr.As4()
			buf = append(buf, 0x01, b4[0], b4[1], b4[2], b4[3])
		} else {
			b16 := addr.As16()
			buf = append(buf, 0x04)
			buf = append(buf, b16[:]...)
		}
	} else {
		if len(destHost) > 255 {
			conn.Close()
			return nil, errors.New("host too long")
		}
		buf = append(buf, 0x03, byte(len(destHost)))
		buf = append(buf, destHost...)
	}
	buf = append(buf, byte(destPort>>8), byte(destPort&0xff))
	if _, err := conn.Write(buf); err != nil {
		conn.Close()
		return nil, err
	}

	replyHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, replyHdr); err != nil || replyHdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("upstream socks5 connect failed (rep=%d)", replyHdr[1])
	}
	switch replyHdr[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, conn, 4+2)
	case 0x03:
		l := make([]byte, 1)
		_, _ = io.ReadFull(conn, l)
		_, _ = io.CopyN(io.Discard, conn, int64(l[0])+2)
	case 0x04:
		_, _ = io.CopyN(io.Discard, conn, 16+2)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func pipeBoth(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, tlsSplit bool) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if tlsSplit {
			// Split large post-quantum TLS ClientHello (>1000B) into 2 TCP segments (~30ms gap)
			// to prevent DPI/middlebox EOF resets (Claude-Cage pattern).
			firstBuf := make([]byte, 4096)
			n, err := clientReader.Read(firstBuf)
			if n > 0 {
				chunk := firstBuf[:n]
				if len(chunk) > 1000 && chunk[0] == 0x16 && chunk[1] == 0x03 {
					splitAt := 512
					_, _ = upstream.Write(chunk[:splitAt])
					time.Sleep(30 * time.Millisecond)
					_, _ = upstream.Write(chunk[splitAt:])
				} else {
					_, _ = upstream.Write(chunk)
				}
			}
			if err != nil {
				if tc, ok := upstream.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
