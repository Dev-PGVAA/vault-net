package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vaultnet/internal/types"
)

// NeedsXrayBridge returns true when a node requires Xray-core for full wire compatibility:
//  1. XHTTP / SplitHTTP transports (Xray-exclusive).
//  2. VLESS REALITY / XTLS-Vision when xray is installed (ensures Xray 26 uTLS Safari/Chrome & ML-KEM parity).
//  3. Hysteria2 when xray is installed (supports Xray 26 finalmask Salamander & Chrome QUIC uTLS).
func NeedsXrayBridge(n types.ProxyNode) bool {
	tr := strings.ToLower(strings.TrimSpace(n.Transport))
	if tr == "xhttp" || tr == "splithttp" {
		return true
	}
	if ResolveXrayBinary() == "" {
		return false
	}
	if n.Protocol == types.ProtoVLESS && (strings.TrimSpace(n.PublicKey) != "" || strings.EqualFold(n.Security, "reality") || strings.TrimSpace(n.Flow) != "") {
		return true
	}
	if n.Protocol == types.ProtoHysteria2 {
		return true
	}
	return false
}

// ResolveXrayBinary locates xray on macOS Homebrew or PATH.
func ResolveXrayBinary() string {
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	for _, cand := range []string{"/opt/homebrew/bin/xray", "/usr/local/bin/xray"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// BuildXrayBridgeConfig generates an Xray-core JSON config exposing a local 127.0.0.1 SOCKS5 inbound
// that forwards over VLESS + XHTTP + REALITY/TLS bound strictly to the physical NIC.
func BuildXrayBridgeConfig(n types.ProxyNode, localPort int, physNIC string) ([]byte, error) {
	return BuildXrayBridgeConfigWithIPs(n, localPort, physNIC, nil)
}

// BuildXrayBridgeConfigWithIPs generates an Xray-core JSON config with optional pre-resolved server IPs
// pinned in Xray's in-memory DNS hosts table so Xray never deadlocks on system mDNSResponder while TUN is up.
func BuildXrayBridgeConfigWithIPs(n types.ProxyNode, localPort int, physNIC string, resolvedIPs []string) ([]byte, error) {
	if n.Server == "" || n.Port <= 0 {
		return nil, errors.New("xray bridge node missing server or port")
	}

	var outbound map[string]any
	streamSettings := map[string]any{}

	switch n.Protocol {
	case types.ProtoVLESS:
		if n.UUID == "" {
			return nil, errors.New("VLESS node missing uuid")
		}
		userObj := map[string]any{
			"id":         n.UUID,
			"encryption": "none",
		}
		if strings.TrimSpace(n.Flow) != "" {
			userObj["flow"] = strings.TrimSpace(n.Flow)
		}

		tr := strings.ToLower(strings.TrimSpace(n.Transport))
		switch tr {
		case "xhttp", "splithttp":
			xhttpSettings := map[string]any{
				"path": firstNonEmpty(n.TransportPath, "/"),
				"mode": firstNonEmpty(n.XHTTPMode, "auto"),
			}
			if strings.TrimSpace(n.TransportHost) != "" {
				xhttpSettings["host"] = strings.TrimSpace(n.TransportHost)
			}
			if strings.TrimSpace(n.XHTTPExtra) != "" {
				var extraObj map[string]any
				if err := json.Unmarshal([]byte(n.XHTTPExtra), &extraObj); err == nil && len(extraObj) > 0 {
					xhttpSettings["extra"] = extraObj
				}
			}
			streamSettings["network"] = "xhttp"
			streamSettings["xhttpSettings"] = xhttpSettings
		case "ws":
			ws := map[string]any{"path": firstNonEmpty(n.TransportPath, "/")}
			if strings.TrimSpace(n.TransportHost) != "" {
				ws["host"] = strings.TrimSpace(n.TransportHost)
			}
			streamSettings["network"] = "ws"
			streamSettings["wsSettings"] = ws
		case "grpc":
			streamSettings["network"] = "grpc"
			streamSettings["grpcSettings"] = map[string]any{"serviceName": n.TransportPath}
		case "httpupgrade":
			hu := map[string]any{"path": firstNonEmpty(n.TransportPath, "/")}
			if strings.TrimSpace(n.TransportHost) != "" {
				hu["host"] = strings.TrimSpace(n.TransportHost)
			}
			streamSettings["network"] = "httpupgrade"
			streamSettings["httpupgradeSettings"] = hu
		default:
			streamSettings["network"] = "tcp"
			streamSettings["tcpSettings"] = map[string]any{}
		}

		cleanPBK := strings.ReplaceAll(strings.TrimSpace(n.PublicKey), " ", "+")
		if cleanPBK != "" {
			rs := map[string]any{
				"serverName":  firstNonEmpty(n.SNI, n.Server),
				"fingerprint": firstNonEmpty(n.Fingerprint, "chrome"),
				"publicKey":   cleanPBK,
				"shortId":     strings.TrimSpace(n.ShortID),
			}
			if strings.TrimSpace(n.SpiderX) != "" {
				rs["spiderX"] = strings.TrimSpace(n.SpiderX)
			}
			if strings.TrimSpace(n.MLDSA65Verify) != "" {
				rs["mldsa65Verify"] = strings.ReplaceAll(strings.TrimSpace(n.MLDSA65Verify), " ", "+")
			}
			streamSettings["security"] = "reality"
			streamSettings["realitySettings"] = rs
		} else if n.SNI != "" || n.Security == "tls" {
			tlsObj := map[string]any{
				"serverName":    firstNonEmpty(n.SNI, n.Server),
				"fingerprint":   firstNonEmpty(n.Fingerprint, "chrome"),
				"allowInsecure": n.Insecure,
			}
			if strings.TrimSpace(n.ALPN) != "" {
				tlsObj["alpn"] = splitCSVNonEmpty(n.ALPN)
			}
			streamSettings["security"] = "tls"
			streamSettings["tlsSettings"] = tlsObj
		}

		outbound = map[string]any{
			"tag":      "xray-out",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []map[string]any{
					{
						"address": n.Server,
						"port":    n.Port,
						"users":   []map[string]any{userObj},
					},
				},
			},
			"streamSettings": streamSettings,
		}

	case types.ProtoHysteria2:
		if n.Password == "" {
			return nil, errors.New("Hysteria2 node missing password/auth")
		}
		alpnList := splitCSVNonEmpty(n.ALPN)
		if len(alpnList) == 0 {
			alpnList = []string{"h3"}
		}
		streamSettings["network"] = "hysteria"
		streamSettings["hysteriaSettings"] = map[string]any{
			"auth":    n.Password,
			"version": 2,
		}
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = map[string]any{
			"alpn":          alpnList,
			"fingerprint":   firstNonEmpty(n.Fingerprint, "chrome"),
			"serverName":    firstNonEmpty(n.SNI, n.Server),
			"allowInsecure": n.Insecure,
		}
		if strings.EqualFold(strings.TrimSpace(n.Obfs), "salamander") && strings.TrimSpace(n.ObfsPassword) != "" {
			streamSettings["finalmask"] = map[string]any{
				"quicParams": map[string]any{
					"congestion":      "bbr",
					"keepAlivePeriod": 20,
					"maxIdleTimeout":  60,
				},
				"udp": []map[string]any{
					{
						"type": "salamander",
						"settings": map[string]any{
							"password": n.ObfsPassword,
						},
					},
				},
			}
		}

		outbound = map[string]any{
			"tag":      "xray-out",
			"protocol": "hysteria",
			"settings": map[string]any{
				"address": n.Server,
				"port":    n.Port,
				"version": 2,
			},
			"streamSettings": streamSettings,
		}

	default:
		return nil, fmt.Errorf("xray bridge supports VLESS and Hysteria2 nodes (got %q)", n.Protocol)
	}

	hasPinnedDNS := false
	if _, err := netip.ParseAddr(n.Server); err != nil && len(resolvedIPs) > 0 {
		hasPinnedDNS = true
	}

	sockopt := map[string]any{}
	if physNIC != "" && !isForbiddenLocalHost(n.Server) {
		sockopt["interface"] = physNIC
	}
	if hasPinnedDNS {
		sockopt["domainStrategy"] = "UseIPv4"
	}

	if n.Protocol == types.ProtoVLESS && (n.PublicKey != "" || n.SNI != "" || n.Security == "reality" || n.Security == "tls") {
		// Native Xray 26 streamSettings.finalmask.tcp TLS ClientHello fragmentation prevents
		// Russian ISP/TSPU stateful SNI DPI freezes during protocol switches.
		sockopt["tcpNoDelay"] = true
		streamSettings["finalmask"] = map[string]any{
			"tcp": []map[string]any{
				{
					"type": "fragment",
					"settings": map[string]any{
						"packets": "tlshello",
						"length":  "10-25",
						"delay":   "3-8",
					},
				},
			},
		}
	}
	if len(sockopt) > 0 {
		streamSettings["sockopt"] = sockopt
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []map[string]any{
			{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     localPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
				},
			},
		},
		"outbounds": []map[string]any{outbound},
	}

	// Pin resolved non-FakeIP server address in Xray's built-in DNS hosts map if n.Server is a domain
	if hasPinnedDNS {
		var hostVal any = resolvedIPs[0]
		if len(resolvedIPs) > 1 {
			hostVal = resolvedIPs
		}
		cfg["dns"] = map[string]any{
			"hosts": map[string]any{
				n.Server: hostVal,
			},
		}
	}

	return json.MarshalIndent(cfg, "", "  ")
}

// PrepareTransitPoolForSingBox transparently launches local Xray SOCKS5 bridges for any XHTTP nodes
// and rewrites those entries into local 127.0.0.1 SOCKS5 hops so sing-box 1.14 can chain them seamlessly.
func PrepareTransitPoolForSingBox(
	ctx context.Context,
	dataDir string,
	scopeKey string,
	pool []types.ProxyNode,
	basePort int,
	physNIC string,
) ([]types.ProxyNode, error) {
	out := make([]types.ProxyNode, len(pool))
	copy(out, pool)

	if physNIC == "" {
		physNIC = DetectPhysicalNIC()
	}

	bridgeIdx := 0
	for i, n := range out {
		resolvedIPs := ResolveUpstreamServerIPs(ctx, n.Server)
		if !NeedsXrayBridge(n) {
			out[i].UpstreamServer = n.Server
			out[i].UpstreamIPs = resolvedIPs
			continue
		}
		port := basePort + bridgeIdx
		bridgeIdx++
		key := fmt.Sprintf("%s-%d", scopeKey, i)
		bridged, err := ensureXrayBridgeWithIPs(ctx, dataDir, key, n, port, physNIC, resolvedIPs)
		if err != nil {
			return nil, err
		}
		out[i] = bridged
	}
	return out, nil
}

// EnsureXrayBridge starts (or restarts) a local Xray SOCKS5 bridge for one XHTTP node.
func EnsureXrayBridge(
	ctx context.Context,
	dataDir string,
	key string,
	n types.ProxyNode,
	localPort int,
	physNIC string,
) (types.ProxyNode, error) {
	return ensureXrayBridgeWithIPs(ctx, dataDir, key, n, localPort, physNIC, ResolveUpstreamServerIPs(ctx, n.Server))
}

func ensureXrayBridgeWithIPs(
	ctx context.Context,
	dataDir string,
	key string,
	n types.ProxyNode,
	localPort int,
	physNIC string,
	resolvedIPs []string,
) (types.ProxyNode, error) {
	xrayBin := ResolveXrayBinary()
	if xrayBin == "" {
		return types.ProxyNode{}, errors.New("XHTTP node requires `xray` core — install via `brew install xray`")
	}

	cfgBytes, err := BuildXrayBridgeConfigWithIPs(n, localPort, physNIC, resolvedIPs)
	if err != nil {
		return types.ProxyNode{}, err
	}

	runDir := filepath.Join(dataDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return types.ProxyNode{}, err
	}

	StopXrayBridge(dataDir, key)

	cfgPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.json", key))
	pidPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.pid", key))
	logPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.log", key))

	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return types.ProxyNode{}, err
	}

	// Validate config via xray -test first
	testCmd := exec.CommandContext(ctx, xrayBin, "run", "-test", "-c", cfgPath)
	if out, err := testCmd.CombinedOutput(); err != nil {
		return types.ProxyNode{}, fmt.Errorf("xray config validation failed: %s", strings.TrimSpace(string(out)))
	}

	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return types.ProxyNode{}, err
	}
	devNull, _ := os.OpenFile(os.DevNull, os.O_RDONLY, 0)

	cmd := exec.Command(xrayBin, "run", "-c", cfgPath)
	cmd.Stdin = devNull
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		return types.ProxyNode{}, fmt.Errorf("start xray bridge: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	_ = lf.Close()
	if devNull != nil {
		_ = devNull.Close()
	}
	_ = os.WriteFile(pidPath, []byte(fmt.Sprintf("%d\n", pid)), 0o600)

	// Wait up to 3s for local SOCKS5 port to listen
	addr := fmt.Sprintf("127.0.0.1:%d", localPort)
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c, dErr := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		logTail, _ := os.ReadFile(logPath)
		StopXrayBridge(dataDir, key)
		return types.ProxyNode{}, fmt.Errorf("xray XHTTP bridge failed to listen on %s: %s", addr, strings.TrimSpace(string(logTail)))
	}

	rewritten := n
	rewritten.UpstreamServer = n.Server
	rewritten.UpstreamIPs = resolvedIPs
	rewritten.Protocol = types.ProtoSOCKS5
	rewritten.Server = "127.0.0.1"
	rewritten.Port = localPort
	rewritten.Username = ""
	rewritten.Password = ""
	rewritten.Transport = ""
	rewritten.PublicKey = ""
	rewritten.ShortID = ""
	rewritten.SNI = ""
	return rewritten, nil
}

// ResolveUpstreamServerIPs resolves a proxy server hostname into real public IPv4 addresses,
// bypassing 198.18.0.0/15 FakeIP pools so TUN route exclusions and Xray hosts never deadlock.
func ResolveUpstreamServerIPs(ctx context.Context, host string) []string {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.Is4() && !isFakeOrLocalIP(addr) {
			return []string{addr.String()}
		}
		return nil
	}

	fakePool := netip.MustParsePrefix("198.18.0.0/15")
	seen := make(map[string]bool)
	var out []string

	addValid := func(addrs []net.IPAddr) {
		for _, a := range addrs {
			if ip4 := a.IP.To4(); ip4 != nil {
				if parsed, ok := netip.AddrFromSlice(ip4); ok && !isFakeOrLocalIP(parsed) && !fakePool.Contains(parsed) {
					s := parsed.String()
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
		}
	}

	// 1. Direct bootstrap query bound to physical NIC (bypasses utun99/utun11 DNS hijack & FakeIP)
	var physIndex int
	if runtime.GOOS == "darwin" {
		if nic := DetectPhysicalNIC(); nic != "" {
			if iface, err := net.InterfaceByName(nic); err == nil {
				physIndex = iface.Index
			}
		}
	}
	for _, proto := range []string{"udp4", "tcp4"} {
		for _, ns := range []string{"77.88.8.8:53", "223.5.5.5:53", "8.8.8.8:53"} {
			rctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			res := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
					d := net.Dialer{Timeout: 1100 * time.Millisecond}
					if physIndex > 0 {
						d.Control = func(_, _ string, c syscall.RawConn) error {
							_ = c.Control(func(fd uintptr) {
								// IP_BOUND_IF (25 on macOS) pins DNS query directly to physical NIC
								_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, physIndex)
							})
							return nil
						}
					}
					return d.DialContext(dctx, proto, ns)
				},
			}
			addrs, err := res.LookupIPAddr(rctx, h)
			cancel()
			if err == nil {
				addValid(addrs)
				if len(out) > 0 {
					return out
				}
			}
		}
	}

	// 2. Fallback to system resolver filtered against FakeIP
	rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupIPAddr(rctx, h); err == nil {
		addValid(addrs)
	}
	return out
}

func isFakeOrLocalIP(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsLinkLocalUnicast()
}

// DiagnoseXrayBridgeLogs inspects recent Xray bridge logs for known handshake failures (e.g. rotated REALITY keys).
func DiagnoseXrayBridgeLogs(dataDir, prefix string) string {
	runDir := filepath.Join(dataDir, "run")
	matches, _ := filepath.Glob(filepath.Join(runDir, fmt.Sprintf("xray-%s-*.log", prefix)))
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		s := string(b)
		switch {
		case strings.Contains(s, "REALITY: received real certificate"):
			return "REALITY key or path rejected by server (keys may have rotated — update subscription or re-import from Happ)"
		case strings.Contains(s, "REALITY: invalid"):
			return "REALITY authentication failed (check system clock sync and node publicKey/shortId)"
		case strings.Contains(s, "i/o timeout"):
			return "Upstream VPN server timed out during handshake"
		case strings.Contains(s, "connection refused"):
			return "Upstream VPN server refused TCP connection"
		}
	}
	return ""
}

// StopXrayBridge terminates an xray bridge process identified by key and cleans up its ephemeral files.
func StopXrayBridge(dataDir, key string) {
	runDir := filepath.Join(dataDir, "run")
	pidPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.pid", key))
	cfgPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.json", key))
	logPath := filepath.Join(runDir, fmt.Sprintf("xray-%s.log", key))
	raw, err := os.ReadFile(pidPath)
	if err == nil {
		pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if pErr == nil && pid > 1 {
			out, cErr := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
			if cErr == nil && strings.Contains(strings.ToLower(string(out)), "xray") {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				for i := 0; i < 8; i++ {
					time.Sleep(40 * time.Millisecond)
					if syscall.Kill(pid, 0) != nil {
						break
					}
				}
				if syscall.Kill(pid, 0) == nil {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					time.Sleep(40 * time.Millisecond)
				}
			}
		}
	}
	_ = os.Remove(pidPath)
	_ = os.Remove(cfgPath)
	// Preserve recent system bridge logs for Settings -> System Logs diagnostics,
	// while removing ephemeral vault/ping/batch logs so runDir does not accumulate files.
	if !strings.HasPrefix(key, "system") {
		_ = os.Remove(logPath)
	}
}

// StopAllNonSystemXrayBridges stops any running vault, ping, or batch xray bridge processes
// and removes their ephemeral config/pid/log files.
func StopAllNonSystemXrayBridges(dataDir string) {
	CleanupOrphanXrayBridges(dataDir, true)
}

// CleanupOrphanXrayBridges terminates leftover xray bridge processes and prunes stale xray config/log files
// in <dataDir>/run. When keepSystem is true, active system-* bridges (used by a running System TUN) are preserved.
func CleanupOrphanXrayBridges(dataDir string, keepSystem bool) {
	runDir := filepath.Join(dataDir, "run")
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return
	}
	isSystemKey := func(key string) bool {
		return key == "system" || strings.HasPrefix(key, "system-")
	}
	activePIDKeys := make(map[string]bool)
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "xray-") || !strings.HasSuffix(name, ".pid") {
			continue
		}
		key := strings.TrimSuffix(strings.TrimPrefix(name, "xray-"), ".pid")
		if keepSystem && isSystemKey(key) {
			activePIDKeys[key] = true
			continue
		}
		StopXrayBridge(dataDir, key)
	}
	// Prune leftover .json/.log files whose bridge is no longer active.
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "xray-") {
			continue
		}
		var key string
		switch {
		case strings.HasSuffix(name, ".json"):
			key = strings.TrimSuffix(strings.TrimPrefix(name, "xray-"), ".json")
		case strings.HasSuffix(name, ".log"):
			key = strings.TrimSuffix(strings.TrimPrefix(name, "xray-"), ".log")
		default:
			continue
		}
		if activePIDKeys[key] {
			continue
		}
		if keepSystem && isSystemKey(key) && strings.HasSuffix(name, ".log") {
			continue
		}
		_ = os.Remove(filepath.Join(runDir, name))
	}
}

func splitCSVNonEmpty(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// StopXrayBridgesByPrefix cleans up all xray bridges belonging to an exact scope (e.g. "system-a", "system", or vault ID).
// Only pidfiles matching `xray-<prefix>-<digits>.pid` are removed so cleaning legacy "system" bridges
// never kills active "system-a-0" or "system-b-0" warm bridge slots.
func StopXrayBridgesByPrefix(dataDir, prefix string) {
	runDir := filepath.Join(dataDir, "run")
	matches, _ := filepath.Glob(filepath.Join(runDir, fmt.Sprintf("xray-%s-*.pid", prefix)))
	exactPrefix := "xray-" + prefix + "-"
	for _, m := range matches {
		base := filepath.Base(m)
		if !strings.HasPrefix(base, exactPrefix) || !strings.HasSuffix(base, ".pid") {
			continue
		}
		suffix := strings.TrimSuffix(strings.TrimPrefix(base, exactPrefix), ".pid")
		if !isAllDigits(suffix) {
			continue
		}
		key := strings.TrimSuffix(strings.TrimPrefix(base, "xray-"), ".pid")
		StopXrayBridge(dataDir, key)
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
