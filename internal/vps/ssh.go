package vps

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SNICandidate describes a live TLS 1.3 + HTTP/2 corporate domain discovered in the same /24 as the VPS.
type SNICandidate struct {
	IP         string `json:"ip"`
	Domain     string `json:"domain"`
	TLSVersion string `json:"tls_version"`
	ALPN       string `json:"alpn"`
	RTTMs      int64  `json:"rtt_ms"`
}

// SSHDeployRequest configures a 1-click SSH deployment onto a personal Ubuntu/Debian VPS.
type SSHDeployRequest struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	User                string `json:"user"`
	KeyPath             string `json:"key_path,omitempty"`
	ExpectedFingerprint string `json:"expected_fingerprint"` // Required SHA256:... host key pin (TOFU)
	RealitySNI          string `json:"reality_sni"`
	VLESSPort           int    `json:"vless_port"`
	Hy2Port             int    `json:"hy2_port"`
	NodeName            string `json:"node_name"`
}

// SSHDeployResult returns extracted import URIs and redacted logs.
type SSHDeployResult struct {
	ImportURIs []string `json:"import_uris"`
	LogTail    string   `json:"log_tail"`
}

// ProbeHostKey dials host:port via SSH handshake only to retrieve its SHA256 host-key fingerprint for user confirmation.
func ProbeHostKey(ctx context.Context, host string, port int) (string, error) {
	if strings.TrimSpace(host) == "" {
		return "", errors.New("host is required")
	}
	if port <= 0 {
		port = 22
	}
	var captured string
	cfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = ssh.FingerprintSHA256(key)
			return errors.New("fingerprint_captured")
		},
		Timeout: 6 * time.Second,
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := &net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("connect %s: %w", addr, err)
	}
	defer conn.Close()

	c, _, _, _ := ssh.NewClientConn(conn, addr, cfg)
	if c != nil {
		_ = c.Close()
	}
	if captured == "" {
		return "", errors.New("could not capture SSH host key fingerprint")
	}
	return captured, nil
}

// ScanSameASNSNI probes neighboring IPv4 addresses in the same /24 subnet as serverHost
// looking for clean TLS 1.3 + h2 domains suitable for VLESS-REALITY SNI masking.
func ScanSameASNSNI(ctx context.Context, serverHost string) ([]SNICandidate, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(serverHost))
	if err != nil {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", serverHost)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve IPv4 for %q: %w", serverHost, err)
		}
		var ok bool
		addr, ok = netip.AddrFromSlice(ips[0].To4())
		if !ok {
			return nil, errors.New("no IPv4 address available for Same-ASN scan")
		}
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return nil, errors.New("Same-ASN /24 scanner requires an IPv4 address")
	}

	b := addr.As4()
	hostOctet := int(b[3])
	// Probe a bounded ring of 16 neighbors around the VPS IP to stay fast and polite.
	offsets := []int{-8, -7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7, 8}

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		candidates []SNICandidate
		seenDomain = make(map[string]bool)
	)
	for _, off := range offsets {
		cand := hostOctet + off
		if cand <= 1 || cand >= 254 {
			continue
		}
		ip := netip.AddrFrom4([4]byte{b[0], b[1], b[2], byte(cand)}).String()
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			c, ok := probeTLS13Neighbor(ctx, targetIP)
			if !ok {
				return
			}
			mu.Lock()
			if !seenDomain[c.Domain] {
				seenDomain[c.Domain] = true
				candidates = append(candidates, c)
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return candidates, nil
}

func probeTLS13Neighbor(ctx context.Context, ip string) (SNICandidate, bool) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	t0 := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return SNICandidate{}, false
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true, // Inspection only: extracting server SAN on neighboring IP
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return SNICandidate{}, false
	}
	st := tlsConn.ConnectionState()
	if st.Version != tls.VersionTLS13 || len(st.PeerCertificates) == 0 {
		return SNICandidate{}, false
	}
	domain := pickBestSANDomain(st.PeerCertificates[0].DNSNames)
	if domain == "" {
		return SNICandidate{}, false
	}
	return SNICandidate{
		IP:         ip,
		Domain:     domain,
		TLSVersion: "TLS 1.3",
		ALPN:       st.NegotiatedProtocol,
		RTTMs:      time.Since(t0).Milliseconds(),
	}, true
}

func pickBestSANDomain(names []string) string {
	for _, n := range names {
		n = strings.TrimSpace(strings.ToLower(n))
		if n == "" || strings.HasPrefix(n, "*.") || !strings.Contains(n, ".") {
			continue
		}
		if strings.HasSuffix(n, ".local") || strings.HasSuffix(n, ".internal") {
			continue
		}
		return n
	}
	return ""
}

// DeployOverSSH executes the idempotent VaultNet VPS bootstrap script over SSH using pinned host-key verification.
func DeployOverSSH(ctx context.Context, req SSHDeployRequest, onLog func(string)) (SSHDeployResult, error) {
	if strings.TrimSpace(req.Host) == "" {
		return SSHDeployResult{}, errors.New("VPS host is required")
	}
	if strings.TrimSpace(req.ExpectedFingerprint) == "" {
		return SSHDeployResult{}, errors.New("expected SSH host-key fingerprint is required (probe host key first)")
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if req.User == "" {
		req.User = "root"
	}

	auths, cleanup, err := collectSSHAuthMethods(req.KeyPath)
	if err != nil {
		return SSHDeployResult{}, err
	}
	defer cleanup()

	expectedFP := strings.TrimSpace(req.ExpectedFingerprint)
	cfg := &ssh.ClientConfig{
		User: req.User,
		Auth: auths,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != expectedFP {
				return fmt.Errorf("SSH host-key mismatch (possible MITM): expected %s, got %s", expectedFP, got)
			}
			return nil
		},
		Timeout: 12 * time.Second,
	}

	addr := net.JoinHostPort(req.Host, fmt.Sprintf("%d", req.Port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return SSHDeployResult{}, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return SSHDeployResult{}, fmt.Errorf("ssh session: %w", err)
	}
	defer sess.Close()

	script := GenerateBootstrapScript(DeployOptions{
		ServerHost: req.Host,
		RealitySNI: req.RealitySNI,
		VLESSPort:  req.VLESSPort,
		Hy2Port:    req.Hy2Port,
		NodeName:   req.NodeName,
	})
	sess.Stdin = bytes.NewBufferString(script)

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return SSHDeployResult{}, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return SSHDeployResult{}, err
	}

	if err := sess.Start("bash -s"); err != nil {
		return SSHDeployResult{}, fmt.Errorf("start remote bootstrap: %w", err)
	}

	var (
		mu       sync.Mutex
		lines    []string
		uris     []string
		scanWG   sync.WaitGroup
	)
	readStream := func(sc *bufio.Scanner) {
		defer scanWG.Done()
		for sc.Scan() {
			line := sc.Text()
			trimmed := strings.TrimSpace(line)
			mu.Lock()
			if strings.HasPrefix(trimmed, "vless://") || strings.HasPrefix(trimmed, "hy2://") {
				uris = append(uris, trimmed)
			} else {
				lines = append(lines, line)
				if len(lines) > 120 {
					lines = lines[len(lines)-120:]
				}
			}
			mu.Unlock()
			if onLog != nil && !strings.HasPrefix(trimmed, "vless://") && !strings.HasPrefix(trimmed, "hy2://") {
				onLog(line)
			}
		}
	}
	scanWG.Add(2)
	go readStream(bufio.NewScanner(stdout))
	go readStream(bufio.NewScanner(stderr))

	waitErr := sess.Wait()
	scanWG.Wait()
	if waitErr != nil {
		return SSHDeployResult{LogTail: strings.Join(lines, "\n")}, fmt.Errorf("remote bootstrap failed: %w", waitErr)
	}
	return SSHDeployResult{
		ImportURIs: uris,
		LogTail:    strings.Join(lines, "\n"),
	}, nil
}

func collectSSHAuthMethods(keyPath string) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	var closers []func()
	cleanup := func() {
		for _, fn := range closers {
			fn()
		}
	}

	// 1. System OpenSSH agent (SSH_AUTH_SOCK)
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.Dial("unix", sock); err == nil {
			closers = append(closers, func() { _ = conn.Close() })
			ag := agent.NewClient(conn)
			methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
		}
	}

	// 2. Explicit or standard unencrypted key file
	candidates := []string{}
	if keyPath != "" {
		candidates = append(candidates, expandHome(keyPath))
	} else if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".ssh", "id_ed25519"),
			filepath.Join(home, ".ssh", "id_rsa"),
		)
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if signer, err := ssh.ParsePrivateKey(b); err == nil {
			methods = append(methods, ssh.PublicKeys(signer))
		}
	}

	if len(methods) == 0 {
		cleanup()
		return nil, func() {}, errors.New("no SSH agent (SSH_AUTH_SOCK) or readable private key (~/.ssh/id_ed25519) found")
	}
	return methods, cleanup, nil
}

// SSHConfigHost represents an entry parsed read-only from ~/.ssh/config.
type SSHConfigHost struct {
	Alias        string `json:"alias"`
	HostName     string `json:"hostname"`
	User         string `json:"user"`
	Port         int    `json:"port"`
	IdentityFile string `json:"identity_file,omitempty"`
}

// DiscoverSSHConfigHosts reads ~/.ssh/config to let the user pick existing VPS aliases in 1 click.
func DiscoverSSHConfigHosts() []SSHConfigHost {
	home, err := os.UserHomeDir()
	if err != nil {
		return []SSHConfigHost{}
	}
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		return []SSHConfigHost{}
	}
	var out []SSHConfigHost
	var cur *SSHConfigHost
	flush := func() {
		if cur != nil && cur.Alias != "" && !strings.ContainsAny(cur.Alias, "*?") {
			if cur.HostName == "" {
				cur.HostName = cur.Alias
			}
			if cur.User == "" {
				cur.User = "root"
			}
			if cur.Port <= 0 {
				cur.Port = 22
			}
			out = append(out, *cur)
		}
	}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		switch key {
		case "host":
			flush()
			cur = &SSHConfigHost{Alias: fields[1]}
		case "hostname":
			if cur != nil {
				cur.HostName = val
			}
		case "user":
			if cur != nil {
				cur.User = val
			}
		case "port":
			if cur != nil {
				_, _ = fmt.Sscanf(val, "%d", &cur.Port)
			}
		case "identityfile":
			if cur != nil {
				cur.IdentityFile = strings.Trim(val, `"`)
			}
		}
	}
	flush()
	return out
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
