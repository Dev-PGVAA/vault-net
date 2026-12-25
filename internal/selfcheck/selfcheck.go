package selfcheck

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"vaultnet/internal/egressgate"
	"vaultnet/internal/launcher"
	"vaultnet/internal/netguard"
	"vaultnet/internal/proxy"
	"vaultnet/internal/scanner"
	"vaultnet/internal/types"
)

// Run11Vectors executes the complete 11-vector `vault-safety/1` hermetic audit defined in VaultNet_Safebox.md.
func Run11Vectors(
	ctx context.Context,
	vault types.VaultConfig,
	gate *egressgate.Gate,
	sidecarPID int,
	selfBinary string,
) types.SelfCheckReport {
	started := time.Now().UTC()
	vectors := make([]types.VectorCheckResult, 0, 11)
	proxyURL := fmt.Sprintf("socks5://127.0.0.1:%d", vault.ListenPort)

	add := func(idx int, id, title, status, detail string, d time.Duration) {
		vectors = append(vectors, types.VectorCheckResult{
			Index:    idx,
			ID:       id,
			Title:    title,
			Status:   status,
			Detail:   detail,
			Duration: d.Milliseconds(),
		})
	}

	// Vector 1: egress_policy (RFC1918, loopback, cloud metadata 169.254.169.254, CGNAT 100.64.0.1, NAT64)
	t0 := time.Now()
	g := netguard.New()
	badTargets := []string{"127.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "64:ff9b::1.1.1.1", "metadata.google.internal"}
	egressOK, liveRejected := true, false
	for _, bt := range badTargets {
		if g.CheckHost(bt) == nil {
			egressOK = false
			break
		}
	}
	// Also live-probe HTTP CONNECT 169.254.169.254:80 against the live EgressGate if running
	if egressOK && gate != nil {
		if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vault.ListenPort), time.Second); err == nil {
			_, _ = io.WriteString(conn, "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
			_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			_ = conn.Close()
			liveRejected = strings.HasPrefix(string(buf[:n]), "HTTP/1.1 403 ")
			if n > 0 && !liveRejected {
				egressOK = false
			}
		}
	}
	switch {
	case egressOK && liveRejected:
		add(1, "egress_policy", "LAN, Metadata & NAT64 Rules", "pass", "The host policy rejected the test targets. The gate returned HTTP 403 for the metadata request.", time.Since(t0))
	case egressOK:
		add(1, "egress_policy", "LAN, Metadata & NAT64 Rules", "warn", "The host policy rejected the test targets. No live rejection response was verified.", time.Since(t0))
	default:
		add(1, "egress_policy", "LAN, Metadata & NAT64 Rules", "fail", "A test target did not return the expected rejection.", time.Since(t0))
	}

	// Vector 2: live gate reachability, sidecar process liveness, and configured physical interface.
	t0 = time.Now()
	nic := vault.PhysicalNIC
	if nic == "" {
		nic = proxy.DetectPhysicalNIC()
	}
	gateOpen := gate != nil && gate.Runtime().State == types.GateOpen
	loopbackOK := false
	if gateOpen {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vault.ListenPort), 800*time.Millisecond); err == nil {
			loopbackOK = true
			_ = c.Close()
		}
	}
	sidecarAlive := sidecarPID > 0 && syscall.Kill(sidecarPID, 0) == nil
	switch {
	case !gateOpen:
		add(2, "proxy_transport", "Gate Status & Network Interface", "fail", "The Safebox gate is not open.", time.Since(t0))
	case loopbackOK && sidecarAlive && nic != "":
		add(2, "proxy_transport", "Gate Status & Network Interface", "pass", fmt.Sprintf("Gate active on 127.0.0.1:%d, sidecar PID %d alive, physical NIC %q pinned.", vault.ListenPort, sidecarPID, nic), time.Since(t0))
	default:
		add(2, "proxy_transport", "Gate Status & Network Interface", "warn", fmt.Sprintf("Gate open (loopback=%v), sidecar PID %d alive=%v, interface %q.", loopbackOK, sidecarPID, sidecarAlive, nic), time.Since(t0))
	}

	// Run focused cascade scan through the Safebox EgressGate for Vectors 3, 5, 7, 8, 9, 10
	tScan := time.Now()
	cascadeTargets := []scanner.ServiceTarget{
		{Key: "cf", Name: "Cloudflare", Host: "1.1.1.1", Vendor: "Cloudflare", Category: "ai", ProbeType: "cf_trace"},
		{Key: "chatgpt", Name: "ChatGPT", Host: "chatgpt.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
		{Key: "openai-api", Name: "OpenAI API", Host: "api.openai.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
		{Key: "claude", Name: "Claude", Host: "claude.ai", Vendor: "Anthropic", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "anthropic"},
		{Key: "claude-api", Name: "Claude API", Host: "api.anthropic.com", Vendor: "Anthropic", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "anthropic"},
		{Key: "google-gemini", Name: "Google DoH (TXT)", Host: "dns.google", Vendor: "Google", Category: "google", ProbeType: "google_dns_txt"},
	}
	rep, scanErr := scanner.Run(ctx, scanner.Options{
		Target:           "vault:" + vault.ID,
		TargetLabel:      vault.Name,
		ProxyURL:         proxyURL,
		ExpectedAnchorIP: vault.Anchor.ExpectedIP,
		ExpectedCountry:  vault.CountryCode,
		ExpectedTimezone: vault.Timezone,
		Targets:          cascadeTargets,
		Timeout:          7 * time.Second,
	})
	scanDur := time.Since(tScan) / 5

	// Vector 3: Google DoH TXT probe over the Safebox tunnel + DNS leak classification.
	dnsOK := dnsProbeSucceeded(rep.Services) && !rep.Leaks.DNSLeakSuspected
	dnsStatus := "warn"
	if rep.Leaks.DNSLeakSuspected {
		dnsStatus = "fail"
	} else if dnsOK {
		dnsStatus = "pass"
	}
	add(3, "dns_transport", "Google DoH & DNS Coverage", dnsStatus, dnsProbeDetail(rep.Services), scanDur)

	// Vector 4: fail_closed (live fault-injection)
	t0 = time.Now()
	if gate != nil {
		fcOK, fcErr := gate.RunFailClosedSelfTest()
		if fcErr == nil && fcOK {
			add(4, "fail_closed", "Fail-Closed Fault Injection", "pass", "The gate rejected the test request while locked and restored the lease.", time.Since(t0))
		} else {
			add(4, "fail_closed", "Fail-Closed Fault Injection", "fail", fmt.Sprintf("Fault injection failed: ok=%v err=%v", fcOK, fcErr), time.Since(t0))
		}
	} else {
		add(4, "fail_closed", "Fail-Closed Fault Injection", "fail", "Gate unavailable.", time.Since(t0))
	}

	// Vector 5: IPv6 policy — either strict IPv6 suppression or user-enabled IPv6 dual-stack mode.
	tIPv6 := time.Now()
	if vault.AllowIPv6 {
		if rep.Leaks.IPv6Reachable {
			add(5, "ipv6_policy", "IPv6 Egress Policy", "pass", fmt.Sprintf("IPv6 egress enabled by Safebox policy; observed IPv6 exit %s.", rep.Leaks.IPv6Address), time.Since(tIPv6))
		} else {
			add(5, "ipv6_policy", "IPv6 Egress Policy", "pass", "IPv6 egress enabled by Safebox policy (upstream exit currently responded over IPv4 fallback).", time.Since(tIPv6))
		}
	} else {
		ipv6Rejected := gate != nil && probeSOCKS5IPv6Rejected(fmt.Sprintf("127.0.0.1:%d", vault.ListenPort))
		switch {
		case rep.Leaks.IPv6Reachable:
			add(5, "ipv6_policy", "IPv6 Suppression Policy", "fail", "An IPv6 exit address was observed in the HTTP probes.", time.Since(tIPv6))
		case ipv6Rejected:
			add(5, "ipv6_policy", "IPv6 Suppression Policy", "pass", "EgressGate rejected live SOCKS5 IPv6 literal CONNECT (ATYP 0x04) and no IPv6 exit address appeared in HTTP probes.", time.Since(tIPv6))
		default:
			add(5, "ipv6_policy", "IPv6 Suppression Policy", "warn", "No IPv6 exit address observed in HTTP probes, but live SOCKS5 IPv6 rejection could not be verified.", time.Since(tIPv6))
		}
	}

	// Vector 6: udp_webrtc_policy (live SOCKS5 UDP ASSOCIATE 0x03 rejection + Chromium flags)
	t0 = time.Now()
	udpBlocked := probeSOCKS5UDPRejected(fmt.Sprintf("127.0.0.1:%d", vault.ListenPort))
	bArgs := strings.Join(launcher.BuildBrowserArgs(vault, ""), " ")
	flagsOK := strings.Contains(bArgs, "--disable-quic") && strings.Contains(bArgs, "disable_non_proxied_udp")
	if udpBlocked && flagsOK {
		add(6, "udp_webrtc_policy", "SOCKS5 UDP & Browser Flags", "pass", "The SOCKS5 listener rejected UDP ASSOCIATE. Generated Chromium arguments include QUIC and WebRTC restrictions. Live browser traffic was not tested.", time.Since(t0))
	} else {
		add(6, "udp_webrtc_policy", "SOCKS5 UDP & Browser Flags", "fail", fmt.Sprintf("udpBlocked=%v flagsOK=%v", udpBlocked, flagsOK), time.Since(t0))
	}

	// Vector 7: compare only trace responses that actually supplied an address.
	traceCount, observedCount := 0, 0
	for _, svc := range rep.Services {
		if svc.ProbeType == "cf_trace" {
			traceCount++
			if svc.IP != "" && svc.Error == "" {
				observedCount++
			}
		}
	}
	coverage := fmt.Sprintf("%d of %d HTTP traces returned an address.", observedCount, traceCount)
	switch {
	case rep.MultiIP.UniqueCount > 1:
		add(7, "exit_consistency", "HTTP Trace Address Consistency", "fail", fmt.Sprintf("%s Observed %d distinct addresses.", coverage, rep.MultiIP.UniqueCount), scanDur)
	case scanErr == nil && rep.MultiIP.UniqueCount == 1 && observedCount == traceCount && observedCount > 1:
		add(7, "exit_consistency", "HTTP Trace Address Consistency", "pass", coverage+" The observed addresses agree.", scanDur)
	default:
		add(7, "exit_consistency", "HTTP Trace Address Consistency", "warn", coverage, scanDur)
	}

	anchor := vault.Anchor
	if gate != nil {
		anchor = gate.Anchor()
	}
	switch {
	case anchor.ExpectedIP == "":
		add(8, "exit_anchor", "Exit Anchor Comparison", "warn", "No exit address is pinned for comparison.", scanDur)
	case rep.PrimaryIP == "":
		add(8, "exit_anchor", "Exit Anchor Comparison", "warn", "No primary trace address was available.", scanDur)
	case anchor.ExpectedIP == rep.PrimaryIP:
		add(8, "exit_anchor", "Exit Anchor Comparison", "pass", "The primary trace address matched the pinned address.", scanDur)
	default:
		add(8, "exit_anchor", "Exit Anchor Comparison", "fail", "The primary trace address differed from the pinned address.", scanDur)
	}

	status, detail := reputationResult(rep.IPIntel[rep.PrimaryIP])
	add(9, "ip_purity_asn", "Primary Exit Reputation", status, detail, scanDur)

	// Vector 10: clock_and_os_env
	t0 = time.Now()
	envJoined := strings.Join(launcher.BuildVaultEnv([]string{"HTTP_PROXY=http://bad:1"}, vault, selfBinary), "\n")
	envClean := !strings.Contains(envJoined, "bad:1") &&
		strings.Contains(envJoined, "TZ="+vault.Timezone) &&
		strings.Contains(envJoined, "BROWSER=")
	absDrift := rep.Leaks.ClockDriftMs
	if absDrift < 0 {
		absDrift = -absDrift
	}
	if envClean && rep.Leaks.ClockChecked && absDrift <= 1500 {
		add(10, "clock_and_os_env", "NTP Drift, TZ & OAuth Env Hook", "pass", fmt.Sprintf("HTTP Date estimate %d ms. Generated environment includes TZ=%s and the BROWSER hook.", rep.Leaks.ClockDriftMs, vault.Timezone), time.Since(t0))
	} else {
		add(10, "clock_and_os_env", "NTP Drift, TZ & OAuth Env Hook", "warn", fmt.Sprintf("Generated environment matched=%v. HTTP Date estimate=%d ms (available=%v).", envClean, rep.Leaks.ClockDriftMs, rep.Leaks.ClockChecked), time.Since(t0))
	}

	// Vector 11: browser_worker_env (Headless Chromium ICU Timezone check)
	t0 = time.Now()
	bStatus, bDetail := probeHeadlessBrowserTZ(ctx, vault, selfBinary)
	add(11, "browser_worker_env", "Browser & Worker ICU Timezone", bStatus, bDetail, time.Since(t0))

	passed := 0
	for _, v := range vectors {
		if v.Status == "pass" {
			passed++
		}
	}

	completed := time.Now().UTC()
	return types.SelfCheckReport{
		Schema:      "vault-safety/1",
		VaultID:     vault.ID,
		VaultName:   vault.Name,
		CompletedAt: completed,
		DurationMs:  completed.Sub(started).Milliseconds(),
		PassedCount: passed,
		TotalCount:  len(vectors),
		AllPassed:   passed == len(vectors),
		ExitIP:      rep.PrimaryIP,
		ExitCountry: rep.PrimaryCountry,
		Vectors:     vectors,
	}
}

func probeSOCKS5UDPRejected(listenAddr string) bool {
	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 0x05 {
		return false
	}
	// Send UDP ASSOCIATE (CMD = 0x03)
	if _, err := conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return false
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return false
	}
	return rep[0] == 0x05 && rep[1] != 0x00
}

func probeSOCKS5IPv6Rejected(listenAddr string) bool {
	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 0x05 {
		return false
	}
	// Send CONNECT (CMD=0x01) to public IPv6 literal 2606:4700:4700::1111:443 (ATYP=0x04)
	ipv6 := net.ParseIP("2606:4700:4700::1111").To16()
	if len(ipv6) != 16 {
		return false
	}
	req := make([]byte, 0, 22)
	req = append(req, 0x05, 0x01, 0x00, 0x04)
	req = append(req, ipv6...)
	req = append(req, 0x01, 0xbb) // port 443
	if _, err := conn.Write(req); err != nil {
		return false
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return false
	}
	return rep[0] == 0x05 && rep[1] != 0x00
}

func probeHeadlessBrowserTZ(ctx context.Context, vault types.VaultConfig, selfBinary string) (status, detail string) {
	browsers := launcher.DetectBrowsers()
	if len(browsers) == 0 {
		return "warn", "No local Chromium/Brave/Chrome detected for headless DOM check; env TZ=" + vault.Timezone + " ready."
	}
	hCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Use temporary disposable user-data-dir so headless check doesn't collide with an open browser profile lock
	tmpVault := vault
	tmpVault.ProfileDir = vault.ProfileDir + "-headless-check"
	dataURL := "data:text/html,<script>document.title=Intl.DateTimeFormat().resolvedOptions().timeZone+'|'+navigator.webdriver</script>"
	args := append([]string{"--headless=new", "--dump-dom"}, launcher.BuildBrowserArgs(tmpVault, dataURL)...)

	cmd := exec.CommandContext(hCtx, browsers[0].Path, args...)
	cmd.Env = launcher.BuildVaultEnv([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}, tmpVault, selfBinary)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "warn", fmt.Sprintf("%s profile active or skipped headless dump; TZ=%s configured via ICU env.", browsers[0].Name, vault.Timezone)
	}
	dom := string(out)
	if vault.Timezone != "" && strings.Contains(dom, vault.Timezone) {
		return "pass", fmt.Sprintf("%s ICU reported exact TZ=%s inside rendered DOM.", browsers[0].Name, vault.Timezone)
	}
	return "warn", fmt.Sprintf("Headless DOM checked (%s); verify active window TZ=%s.", browsers[0].Name, vault.Timezone)
}

func dnsProbeSucceeded(services []types.ServiceProbeResult) bool {
	for _, svc := range services {
		if svc.ProbeType == "google_dns_txt" && svc.HTTPStatus == 200 && svc.Error == "" {
			return true
		}
	}
	return false
}

func dnsProbeDetail(services []types.ServiceProbeResult) string {
	if dnsProbeSucceeded(services) {
		return "Google returned a DNS-over-HTTPS response. System and browser DNS were not tested."
	}
	return "The Google DoH probe did not return a usable response. System and browser DNS were not tested."
}

func reputationResult(info types.IPIntel) (string, string) {
	coverage := fmt.Sprintf("%d of 5 flags available", len(info.KnownFlags))
	if info.Source != "" {
		coverage += " from " + info.Source
	}
	var flags []string
	for _, flag := range []struct {
		set   bool
		label string
	}{{info.IsTor, "Tor"}, {info.IsProxy, "proxy"}, {info.IsAbuser, "abuse"}, {info.IsHosting, "hosting"}, {info.IsVPN, "VPN"}} {
		if flag.set {
			flags = append(flags, flag.label)
		}
	}
	if len(flags) > 0 {
		coverage += ". Reported flags: " + strings.Join(flags, ", ")
		if info.IsTor || info.IsProxy || info.IsAbuser {
			return "fail", coverage + "."
		}
		return "warn", coverage + "."
	}
	if len(info.KnownFlags) < 5 {
		return "warn", coverage + ". Remaining flags are unknown."
	}
	return "pass", coverage + ". The source reported all five as false."
}
