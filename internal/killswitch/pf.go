package killswitch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vaultnet/internal/types"
)

const (
	DefaultAnchorName = "com.apple/vaultnet.ks"
	LegacyAnchorName  = "com.vaultnet.ks"
	GoogleIPRangesURL = "https://www.gstatic.com/ipranges/goog.json"
	MinValidPrefixes  = 100
)

var (
	validIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,24}$`)
	// Direct Anthropic & OpenAI origin prefixes supplemented onto Google's official gstatic table in targeted mode.
	staticAIPrefixes = []string{
		"160.79.104.0/21",
		"2607:6bc0::/48",
		"23.98.142.176/28",
		"13.65.138.96/28",
		"40.84.180.224/28",
		"20.168.152.0/24",
		"172.182.204.0/24",
		"172.182.214.0/24",
		"172.183.143.0/24",
	}
)

// NormalizeAnchorName upgrades empty or legacy detached anchor names into macOS's active com.apple/* namespace.
func NormalizeAnchorName(raw string) string {
	a := strings.TrimSpace(raw)
	if a == "" || a == LegacyAnchorName {
		return DefaultAnchorName
	}
	return a
}

// Preview contains generated pf rules and safe shell commands for macOS kernel kill switch.
type Preview struct {
	Mode           string   `json:"mode"`
	AnchorName     string   `json:"anchor_name"`
	TUNInterface   string   `json:"tun_interface"`
	TableFile      string   `json:"table_file"`
	AnchorFile     string   `json:"anchor_file"`
	PrefixCount    int      `json:"prefix_count"`
	AllowedVPNIPs  []string `json:"allowed_vpn_ips,omitempty"`
	AnchorContent  string   `json:"anchor_content"`
	EnableCommand  string   `json:"enable_command"`
	DisableCommand string   `json:"disable_command"`
	StatusCommand  string   `json:"status_command"`
	SafetyNotes    []string `json:"safety_notes"`
}

// BuildAnchorRules generates hardened macOS pf anchor rules (targeted mode when cfg.Mode is empty or "targeted",
// full internet lock when cfg.Mode is "strict").
func BuildAnchorRules(cfg types.KillSwitchConfig, tablePath string) (string, error) {
	return BuildAnchorRulesWithServers(cfg, tablePath, nil)
}

// BuildAnchorRulesWithServers generates hardened macOS pf rules under com.apple/vaultnet.ks,
// exempting configured upstream VPN server IPs so sing-box/xray can always establish the encrypted tunnel over en0.
func BuildAnchorRulesWithServers(cfg types.KillSwitchConfig, tablePath string, vpnServerIPs []string) (string, error) {
	tun := strings.TrimSpace(cfg.TUNInterface)
	if !validIfaceRe.MatchString(tun) {
		return "", fmt.Errorf("invalid TUN interface name %q", tun)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "strict" && strings.TrimSpace(tablePath) == "" {
		return "", errors.New("table path is required")
	}

	cleanServerCIDRs := sanitizeServerCIDRs(vpnServerIPs)
	anchor := firstNonEmptyAnchor(cfg.AnchorName)

	var b strings.Builder
	if mode == "strict" {
		fmt.Fprintf(&b, "# VaultNet Fail-Closed Full Internet Kill Switch (anchor %s)\n", anchor)
		fmt.Fprintf(&b, "# Generated: %s\n", time.Now().UTC().Format(time.RFC3339))
		b.WriteString("table <vaultnet_lan> const { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 255.255.255.255/32, ::1/128, fe80::/10, fc00::/7, ff00::/8 }\n")
		b.WriteString("table <vaultnet_dns> const { 77.88.8.8/32, 77.88.8.1/32, 223.5.5.5/32 }\n")
		if len(cleanServerCIDRs) > 0 {
			fmt.Fprintf(&b, "table <vaultnet_vpn> const { %s }\n", strings.Join(cleanServerCIDRs, ", "))
		}
		b.WriteString("pass quick on lo0 all\n")
		b.WriteString("pass out quick inet proto udp from any port 68 to any port 67\n")
		b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547\n")
		b.WriteString("pass quick inet6 proto icmp6 from fe80::/10 to fe80::/10\n")
		b.WriteString("pass quick inet6 proto icmp6 from fe80::/10 to ff02::/16\n")
		b.WriteString("pass out quick to <vaultnet_lan> no state\n")
		b.WriteString("pass out quick proto { tcp, udp } to <vaultnet_dns> port 53 keep state\n")
		if len(cleanServerCIDRs) > 0 {
			b.WriteString("pass out quick to <vaultnet_vpn> keep state\n")
		}
		fmt.Fprintf(&b, "pass out quick on %s all keep state\n", tun)
		b.WriteString("block return-rst out log quick inet proto tcp all\n")
		b.WriteString("block return-rst out log quick inet6 proto tcp all\n")
		b.WriteString("block drop out log quick all\n")
		return b.String(), nil
	}

	fmt.Fprintf(&b, "# VaultNet Fail-Closed Target Kill Switch (anchor %s)\n", anchor)
	fmt.Fprintf(&b, "# Generated: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "# Targets: %s\n", strings.Join(cfg.Targets, ", "))
	fmt.Fprintf(&b, "table <vaultnet_ks> persist file %q\n", tablePath)
	if len(cleanServerCIDRs) > 0 {
		fmt.Fprintf(&b, "table <vaultnet_vpn> const { %s }\n", strings.Join(cleanServerCIDRs, ", "))
		b.WriteString("pass out quick to <vaultnet_vpn> keep state\n")
	}
	fmt.Fprintf(&b, "pass out quick on %s to <vaultnet_ks> keep state\n", tun)
	b.WriteString("block return-rst out log quick proto tcp to <vaultnet_ks>\n")
	b.WriteString("block drop out log quick to <vaultnet_ks>\n")
	return b.String(), nil
}

func firstNonEmptyAnchor(a string) string {
	if strings.TrimSpace(a) == "" {
		return DefaultAnchorName
	}
	return strings.TrimSpace(a)
}

func sanitizeServerCIDRs(ips []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			c := p.Masked().String()
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() {
				continue
			}
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			c := fmt.Sprintf("%s/%d", addr.String(), bits)
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

// BuildPreview prepares the pf anchor file preview and non-destructive commands.
func BuildPreview(cfg types.KillSwitchConfig, dataDir string, prefixCount int) (Preview, error) {
	return BuildPreviewWithServers(cfg, dataDir, prefixCount, nil)
}

// BuildPreviewWithServers prepares the pf anchor preview with explicit upstream VPN server exemptions.
func BuildPreviewWithServers(cfg types.KillSwitchConfig, dataDir string, prefixCount int, vpnServerIPs []string) (Preview, error) {
	anchorName := NormalizeAnchorName(cfg.AnchorName)
	tun := strings.TrimSpace(cfg.TUNInterface)
	if tun == "" {
		tun = "utun99"
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "strict"
	}
	tableFile := filepath.Join(dataDir, "killswitch_cidrs.txt")
	anchorFile := filepath.Join(dataDir, "pf.anchor.vaultnet")

	cfgCopy := cfg
	cfgCopy.Mode = mode
	cfgCopy.AnchorName = anchorName
	cfgCopy.TUNInterface = tun

	rules, err := BuildAnchorRulesWithServers(cfgCopy, tableFile, vpnServerIPs)
	if err != nil {
		return Preview{}, err
	}

	notes := []string{
		"Mounted inside macOS active `com.apple/*` PF anchor hierarchy (`" + anchorName + "`) so rules execute immediately in the kernel.",
		"Allows encrypted tunnel handshakes to configured VPN server IPs over physical NIC while pinning internet traffic strictly to `" + tun + "`.",
	}
	if mode == "strict" {
		notes = append(notes, "Full Internet mode blocks all non-tunnel TCP, UDP, QUIC, and IPv6 leaks whenever System VPN is disconnected (LAN & localhost remain accessible).")
	} else {
		notes = append(notes, "AI & Google mode blocks direct leaks to Google, OpenAI, and Anthropic CIDRs while leaving local .ru sites accessible without VPN.")
	}

	return Preview{
		Mode:           mode,
		AnchorName:     anchorName,
		TUNInterface:   tun,
		TableFile:      tableFile,
		AnchorFile:     anchorFile,
		PrefixCount:    prefixCount,
		AllowedVPNIPs:  sanitizeServerCIDRs(vpnServerIPs),
		AnchorContent:  rules,
		EnableCommand:  fmt.Sprintf("sudo pfctl -a %s -f %q && sudo pfctl -e", anchorName, anchorFile),
		DisableCommand: fmt.Sprintf("sudo pfctl -a %s -F all", anchorName),
		StatusCommand:  fmt.Sprintf("sudo pfctl -a %s -sr", anchorName),
		SafetyNotes:    notes,
	}, nil
}

// FetchGoogleCIDRs downloads official Google IPv4/IPv6 prefixes from gstatic.com and validates count.
func FetchGoogleCIDRs(ctx context.Context) ([]string, error) {
	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, GoogleIPRangesURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch google cidrs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch google cidrs: HTTP %d", resp.StatusCode)
	}

	var doc struct {
		Prefixes []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode google cidrs: %w", err)
	}

	seen := make(map[string]bool)
	var out []string
	for _, p := range doc.Prefixes {
		for _, raw := range []string{p.IPv4Prefix, p.IPv6Prefix} {
			if raw == "" || seen[raw] {
				continue
			}
			if _, err := netip.ParsePrefix(raw); err == nil {
				seen[raw] = true
				out = append(out, raw)
			}
		}
	}
	for _, extra := range staticAIPrefixes {
		if !seen[extra] {
			if _, err := netip.ParsePrefix(extra); err == nil {
				seen[extra] = true
				out = append(out, extra)
			}
		}
	}
	sort.Strings(out)
	if len(out) < MinValidPrefixes {
		return nil, fmt.Errorf("refusing suspiciously small CIDR table (%d < %d)", len(out), MinValidPrefixes)
	}
	return out, nil
}

// FetchProtectedCIDRs downloads official Google prefixes and supplements direct Anthropic & OpenAI origin ranges.
func FetchProtectedCIDRs(ctx context.Context) ([]string, error) {
	return FetchGoogleCIDRs(ctx)
}

// LoadCachedCIDRs reads and validates an existing killswitch_cidrs.txt file from disk.
func LoadCachedCIDRs(tablePath string) ([]string, error) {
	b, err := os.ReadFile(tablePath)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if _, pErr := netip.ParsePrefix(t); pErr == nil && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, nil
}

// WriteCIDRTable atomically writes validated CIDRs and matching pf anchor preview files into dataDir.
func WriteCIDRTable(dataDir string, cfg types.KillSwitchConfig, cidrs []string) (Preview, error) {
	return WriteAnchorFiles(dataDir, cfg, cidrs, nil)
}

// WriteAnchorFiles writes the pf anchor file (and CIDR table when needed) into dataDir.
func WriteAnchorFiles(dataDir string, cfg types.KillSwitchConfig, cidrs []string, vpnServerIPs []string) (Preview, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "strict"
	}
	freshCIDRs := len(cidrs) > 0
	if len(cidrs) < MinValidPrefixes {
		if cached, cErr := LoadCachedCIDRs(filepath.Join(dataDir, "killswitch_cidrs.txt")); cErr == nil && len(cached) >= MinValidPrefixes {
			cidrs = cached
			freshCIDRs = false
		}
	}
	if mode != "strict" && len(cidrs) < MinValidPrefixes {
		return Preview{}, fmt.Errorf("CIDR table too small (%d < %d)", len(cidrs), MinValidPrefixes)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return Preview{}, err
	}
	count := len(cidrs)
	if count == 0 {
		count = cfg.ProtectedRanges
	}
	prev, err := BuildPreviewWithServers(cfg, dataDir, count, vpnServerIPs)
	if err != nil {
		return Preview{}, err
	}

	if freshCIDRs && len(cidrs) > 0 {
		var tb strings.Builder
		tb.WriteString("# VaultNet protected CIDR table\n")
		for _, c := range cidrs {
			tb.WriteString(c + "\n")
		}
		if err := os.WriteFile(prev.TableFile, []byte(tb.String()), 0o600); err != nil {
			return Preview{}, fmt.Errorf("write cidr table: %w", err)
		}
	}
	if err := os.WriteFile(prev.AnchorFile, []byte(prev.AnchorContent), 0o600); err != nil {
		return Preview{}, fmt.Errorf("write pf anchor: %w", err)
	}
	return prev, nil
}
