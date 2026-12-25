//go:build darwin

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const HelperVersion = "vaultnet-helper v4"

var (
	validAnchorRe = regexp.MustCompile(`^(com\.apple/[a-zA-Z0-9._-]{2,32}|[a-zA-Z0-9._-]{3,40})$`)
	validTunRe    = regexp.MustCompile(`^utun[0-9]{1,3}$`)
)

func isValidAnchor(a string) bool {
	return validAnchorRe.MatchString(a) && !strings.Contains(a, "..")
}

// vaultnet-helper is a minimal, strictly allowlisted privileged helper for macOS
// System TUN (utun99) and hardened pf Kill Switch (com.apple/vaultnet.ks).
// Never executes arbitrary commands or untrusted shell strings.
func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println(HelperVersion)
		return
	case "pf-enable":
		cmdPFEnable(os.Args[2:])
	case "pf-disable":
		cmdPFDisable(os.Args[2:])
	case "pf-status":
		cmdPFStatus(os.Args[2:])
	case "tun-run":
		cmdTunRun(os.Args[2:])
	case "tun-start":
		cmdTunStart(os.Args[2:])
	case "tun-supervise":
		cmdTunSupervise(os.Args[2:])
	case "tun-stop":
		cmdTunStop(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `vaultnet-helper — Minimal Privileged Helper (macOS pf & sing-box TUN)

Usage:
  sudo vaultnet-helper pf-enable  --anchor com.vaultnet.ks --anchor-file <path> --tun utun99 [--keep]
  sudo vaultnet-helper pf-disable --anchor com.vaultnet.ks
  sudo vaultnet-helper pf-status  --anchor com.vaultnet.ks
  sudo vaultnet-helper tun-run    --config <singbox-json-path>
  sudo vaultnet-helper tun-start  --config <path> --pid-file <path> --log-file <path> [--sing-box <path>]
  sudo vaultnet-helper tun-stop   --pid-file <path>`)
}

func resolveAllowedSingBox(requested string) (string, error) {
	allowed := []string{
		"/opt/homebrew/bin/sing-box",
		"/usr/local/bin/sing-box",
	}
	if requested != "" {
		clean := filepath.Clean(requested)
		for _, a := range allowed {
			if clean == a {
				if st, err := os.Stat(a); err == nil && !st.IsDir() {
					return a, nil
				}
			}
		}
	}
	for _, a := range allowed {
		if st, err := os.Stat(a); err == nil && !st.IsDir() {
			return a, nil
		}
	}
	return "", fmt.Errorf("sing-box binary not found in allowlisted paths (/opt/homebrew/bin/sing-box or /usr/local/bin/sing-box)")
}

func stopPIDIfSingBox(pidFile string) {
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		_ = os.Remove(pidFile)
		return
	}
	// Verify process is actually sing-box or vaultnet-helper supervisor before signalling.
	// Allow up to 3.5s for supervisor/sing-box to cleanly restore macOS system DNS before SIGKILL.
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	comm := strings.ToLower(strings.TrimSpace(string(out)))
	if err == nil && (strings.Contains(comm, "sing-box") || strings.Contains(comm, "vaultnet-helper")) {
		_ = syscall.Kill(pid, syscall.SIGTERM)
		for i := 0; i < 35; i++ {
			time.Sleep(100 * time.Millisecond)
			if syscall.Kill(pid, 0) != nil {
				break
			}
		}
		if syscall.Kill(pid, 0) == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	_ = os.Remove(pidFile)
}

type dnsBackup struct {
	Services map[string][]string `json:"services"` // service name -> original DNS servers (empty slice = DHCP/"empty")
	TUNIP    string              `json:"tun_dns_ip"`
}

type netServiceEntry struct {
	Name   string
	Device string
}

func parseTUNConfigParams(cfgPath string) (tunName, tunDNSIP string) {
	tunName = "utun99"
	tunDNSIP = "172.19.0.2"
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return tunName, tunDNSIP
	}
	var cfg struct {
		Inbounds []struct {
			Type          string   `json:"type"`
			InterfaceName string   `json:"interface_name"`
			Address       []string `json:"address"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return tunName, tunDNSIP
	}
	for _, inb := range cfg.Inbounds {
		if inb.Type != "tun" {
			continue
		}
		if validTunRe.MatchString(strings.TrimSpace(inb.InterfaceName)) {
			tunName = strings.TrimSpace(inb.InterfaceName)
		}
		for _, rawAddr := range inb.Address {
			pfx, pErr := netip.ParsePrefix(strings.TrimSpace(rawAddr))
			if pErr == nil && pfx.Addr().Is4() {
				next := pfx.Addr().Next()
				if next.Is4() && pfx.Contains(next) {
					tunDNSIP = next.String()
					break
				}
			}
		}
		break
	}
	return tunName, tunDNSIP
}

func parseNetworkServiceOrder(raw string) []netServiceEntry {
	var out []netServiceEntry
	lines := strings.Split(raw, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "(") {
			continue
		}
		// Skip disabled services marked as "(*)"
		if strings.HasPrefix(line, "(*)") {
			continue
		}
		idx := strings.Index(line, ") ")
		if idx < 0 {
			continue
		}
		svcName := strings.TrimSpace(line[idx+2:])
		if svcName == "" || i+1 >= len(lines) {
			continue
		}
		meta := strings.TrimSpace(lines[i+1])
		devKey := "Device: "
		dIdx := strings.Index(meta, devKey)
		if dIdx < 0 {
			continue
		}
		dev := meta[dIdx+len(devKey):]
		if end := strings.Index(dev, ")"); end >= 0 {
			dev = dev[:end]
		}
		dev = strings.TrimSpace(dev)
		if !strings.HasPrefix(dev, "en") {
			continue
		}
		out = append(out, netServiceEntry{Name: svcName, Device: dev})
	}
	return out
}

func parseGetDNSServersOutput(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "there aren't any dns servers") {
		return nil
	}
	var out []string
	for _, line := range strings.Split(trimmed, "\n") {
		s := strings.TrimSpace(line)
		if _, err := netip.ParseAddr(s); err == nil {
			out = append(out, s)
		}
	}
	return out
}

func activePhysicalServices() []string {
	out, err := exec.Command("/usr/sbin/networksetup", "-listnetworkserviceorder").Output()
	if err != nil {
		return nil
	}
	entries := parseNetworkServiceOrder(string(out))
	var active []string
	var fallbackWiFi string
	for _, e := range entries {
		if strings.EqualFold(e.Name, "Wi-Fi") {
			fallbackWiFi = e.Name
		}
		ifOut, iErr := exec.Command("/sbin/ifconfig", e.Device).Output()
		if iErr == nil && strings.Contains(string(ifOut), "status: active") {
			active = append(active, e.Name)
		}
	}
	if len(active) == 0 && fallbackWiFi != "" {
		active = append(active, fallbackWiFi)
	}
	return active
}

func flushMacOSDNSCache() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

func applySystemDNS(backupPath, tunDNSIP string) {
	if _, err := netip.ParseAddr(tunDNSIP); err != nil {
		return
	}
	services := activePhysicalServices()
	if len(services) == 0 {
		return
	}

	// Preserve true original DNS if a backup already exists from an earlier session.
	var bk dnsBackup
	if raw, err := os.ReadFile(backupPath); err == nil && json.Unmarshal(raw, &bk) == nil && len(bk.Services) > 0 {
		// Merge any newly active physical services not yet recorded.
	} else {
		bk = dnsBackup{Services: make(map[string][]string), TUNIP: tunDNSIP}
	}
	for _, svc := range services {
		if _, exists := bk.Services[svc]; !exists {
			curOut, _ := exec.Command("/usr/sbin/networksetup", "-getdnsservers", svc).Output()
			orig := parseGetDNSServersOutput(string(curOut))
			var cleanOrig []string
			for _, ip := range orig {
				if ip != tunDNSIP {
					cleanOrig = append(cleanOrig, ip)
				}
			}
			bk.Services[svc] = cleanOrig
		}
	}
	bk.TUNIP = tunDNSIP
	if payload, err := json.MarshalIndent(bk, "", "  "); err == nil {
		_ = os.WriteFile(backupPath, payload, 0o600)
	}

	for _, svc := range services {
		_ = exec.Command("/usr/sbin/networksetup", "-setdnsservers", svc, tunDNSIP).Run()
	}
	flushMacOSDNSCache()
}

func restoreSystemDNS(backupPath string) {
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return
	}
	var bk dnsBackup
	if err := json.Unmarshal(raw, &bk); err != nil {
		_ = os.Remove(backupPath)
		return
	}
	for svc, servers := range bk.Services {
		args := []string{"-setdnsservers", svc}
		if len(servers) == 0 {
			args = append(args, "empty")
		} else {
			args = append(args, servers...)
		}
		_ = exec.Command("/usr/sbin/networksetup", args...).Run()
	}
	_ = os.Remove(backupPath)
	flushMacOSDNSCache()
}

func cmdTunStart(args []string) {
	fs := flag.NewFlagSet("tun-start", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sing-box system TUN JSON path")
	pidFile := fs.String("pid-file", "", "PID file path")
	logFile := fs.String("log-file", "", "Log file path")
	sbArg := fs.String("sing-box", "", "Allowlisted sing-box binary path")
	_ = fs.Parse(args)

	if *cfgPath == "" || *pidFile == "" || *logFile == "" {
		die("--config, --pid-file, and --log-file are required")
	}
	bin, err := resolveAllowedSingBox(*sbArg)
	if err != nil {
		die(err.Error())
	}
	if out, err := exec.Command(bin, "check", "-c", *cfgPath).CombinedOutput(); err != nil {
		die("sing-box check failed: " + strings.TrimSpace(string(out)))
	}

	dnsBackupPath := filepath.Join(filepath.Dir(*pidFile), "system-dns-backup.json")
	stopPIDIfSingBox(*pidFile)
	restoreSystemDNS(dnsBackupPath)

	_ = os.MkdirAll(filepath.Dir(*logFile), 0o700)
	_ = os.MkdirAll(filepath.Dir(*pidFile), 0o700)

	selfExe, err := os.Executable()
	if err != nil || selfExe == "" {
		die("resolve helper executable: " + fmt.Sprint(err))
	}

	devNull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	cmd := exec.Command(
		selfExe,
		"tun-supervise",
		"--config", *cfgPath,
		"--log-file", *logFile,
		"--dns-backup", dnsBackupPath,
		"--sing-box", bin,
	)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		if devNull != nil {
			_ = devNull.Close()
		}
		die("start tun supervisor: " + err.Error())
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	if devNull != nil {
		_ = devNull.Close()
	}

	if err := os.WriteFile(*pidFile, []byte(fmt.Sprintf("%d\n", pid)), 0o644); err != nil {
		die("write pid file: " + err.Error())
	}
	writeJSON(map[string]any{"status": "started", "pid": pid})
}

func cmdTunSupervise(args []string) {
	fs := flag.NewFlagSet("tun-supervise", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sing-box system TUN JSON path")
	logFile := fs.String("log-file", "", "Log file path")
	dnsBackupPath := fs.String("dns-backup", "", "DNS backup JSON path")
	sbArg := fs.String("sing-box", "", "Allowlisted sing-box binary path")
	_ = fs.Parse(args)

	if *cfgPath == "" || *logFile == "" {
		os.Exit(2)
	}
	bin, err := resolveAllowedSingBox(*sbArg)
	if err != nil {
		os.Exit(1)
	}

	tunName, tunDNSIP := parseTUNConfigParams(*cfgPath)

	lf, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		os.Exit(1)
	}
	defer lf.Close()
	devNull, _ := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if devNull != nil {
		defer devNull.Close()
	}

	child := exec.Command(bin, "run", "-c", *cfgPath)
	child.Stdin = devNull
	child.Stdout = lf
	child.Stderr = lf

	if err := child.Start(); err != nil {
		_, _ = fmt.Fprintf(lf, "vaultnet-helper: start sing-box failed: %v\n", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- child.Wait()
	}()

	dnsApplied := false
	defer func() {
		if dnsApplied && *dnsBackupPath != "" {
			restoreSystemDNS(*dnsBackupPath)
		}
	}()

	// Wait until the TUN interface is actually UP before switching macOS system DNS to it,
	// so a startup error never leaves DNS pointing at an inactive interface.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if iface, iErr := net.InterfaceByName(tunName); iErr == nil && (iface.Flags&net.FlagUp) != 0 {
			if *dnsBackupPath != "" {
				applySystemDNS(*dnsBackupPath, tunDNSIP)
				dnsApplied = true
			}
			break
		}
		select {
		case <-doneCh:
			return
		case <-sigCh:
			_ = child.Process.Signal(syscall.SIGTERM)
			select {
			case <-doneCh:
			case <-time.After(3 * time.Second):
				_ = child.Process.Kill()
				<-doneCh
			}
			return
		case <-time.After(100 * time.Millisecond):
		}
	}

	select {
	case <-doneCh:
		return
	case <-sigCh:
		_ = child.Process.Signal(syscall.SIGTERM)
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			_ = child.Process.Kill()
			<-doneCh
		}
	}
}

func cmdTunStop(args []string) {
	fs := flag.NewFlagSet("tun-stop", flag.ExitOnError)
	pidFile := fs.String("pid-file", "", "PID file path")
	_ = fs.Parse(args)
	if *pidFile == "" {
		die("--pid-file is required")
	}
	stopPIDIfSingBox(*pidFile)
	restoreSystemDNS(filepath.Join(filepath.Dir(*pidFile), "system-dns-backup.json"))
	writeJSON(map[string]any{"status": "stopped"})
}

func cmdPFEnable(args []string) {
	fs := flag.NewFlagSet("pf-enable", flag.ExitOnError)
	anchor := fs.String("anchor", "com.apple/vaultnet.ks", "pf anchor name")
	anchorFile := fs.String("anchor-file", "", "path to validated pf anchor file")
	tun := fs.String("tun", "utun99", "pinned TUN interface")
	keep := fs.Bool("keep", true, "fail-closed mode: keep anchor armed even when VPN tunnel is currently disconnected")
	_ = fs.Parse(args)

	if !isValidAnchor(*anchor) || !validTunRe.MatchString(*tun) {
		die("invalid anchor or TUN interface name")
	}
	if *anchorFile == "" {
		die("--anchor-file is required")
	}
	if _, err := os.Stat(*anchorFile); err != nil {
		die("anchor file unreadable: " + err.Error())
	}

	if out, err := exec.Command("/sbin/pfctl", "-nf", *anchorFile).CombinedOutput(); err != nil {
		die("pfctl syntax check failed: " + strings.TrimSpace(string(out)))
	}

	// Ensure macOS root ruleset has Apple's `anchor "com.apple/*"` entry loaded so sub-anchors are evaluated
	if strings.HasPrefix(*anchor, "com.apple/") {
		rootRules, _ := exec.Command("/sbin/pfctl", "-sr").CombinedOutput()
		if !strings.Contains(string(rootRules), "com.apple") {
			if _, stErr := os.Stat("/etc/pf.conf"); stErr == nil {
				_ = exec.Command("/sbin/pfctl", "-f", "/etc/pf.conf").Run()
			}
		}
		// Flush any legacy detached top-level anchor
		_ = exec.Command("/sbin/pfctl", "-a", "com.vaultnet.ks", "-F", "all").Run()
	}

	if out, err := exec.Command("/sbin/pfctl", "-a", *anchor, "-f", *anchorFile).CombinedOutput(); err != nil {
		die("pfctl load anchor failed: " + strings.TrimSpace(string(out)))
	}
	_ = exec.Command("/sbin/pfctl", "-e").Run()

	tunUp := false
	if iface, err := net.InterfaceByName(*tun); err == nil && (iface.Flags&net.FlagUp) != 0 {
		tunUp = true
	}

	var googleOK, neutralOK bool
	if tunUp && !*keep {
		time.Sleep(400 * time.Millisecond)
		googleOK = quickProbe("https://www.google.com/generate_204")
		neutralOK = quickProbe("https://ya.ru") || quickProbe("https://1.1.1.1/cdn-cgi/trace")
		if !googleOK && !neutralOK {
			_ = exec.Command("/sbin/pfctl", "-a", *anchor, "-F", "all").Run()
			die("selftest failed while TUN was active — automatically rolled back anchor")
		}
	}

	writeJSON(map[string]any{
		"status":     "enabled",
		"anchor":     *anchor,
		"tun":        *tun,
		"tun_up":     tunUp,
		"google_ok":  googleOK,
		"neutral_ok": neutralOK,
	})
}

func cmdPFDisable(args []string) {
	fs := flag.NewFlagSet("pf-disable", flag.ExitOnError)
	anchor := fs.String("anchor", "com.apple/vaultnet.ks", "pf anchor name")
	_ = fs.Parse(args)
	if !isValidAnchor(*anchor) {
		die("invalid anchor name")
	}
	if out, err := exec.Command("/sbin/pfctl", "-a", *anchor, "-F", "all").CombinedOutput(); err != nil {
		die("pfctl flush failed: " + strings.TrimSpace(string(out)))
	}
	if *anchor != "com.vaultnet.ks" {
		_ = exec.Command("/sbin/pfctl", "-a", "com.vaultnet.ks", "-F", "all").Run()
	}
	writeJSON(map[string]any{"status": "disabled", "anchor": *anchor})
}

func cmdPFStatus(args []string) {
	fs := flag.NewFlagSet("pf-status", flag.ExitOnError)
	anchor := fs.String("anchor", "com.apple/vaultnet.ks", "pf anchor name")
	_ = fs.Parse(args)
	if !isValidAnchor(*anchor) {
		die("invalid anchor name")
	}
	// Capture stdout only (.Output) so pfctl's stderr ALTQ notices & "Table does not exist" never inflate counts.
	rulesOut, _ := exec.Command("/sbin/pfctl", "-a", *anchor, "-sr").Output()
	tableOut, _ := exec.Command("/sbin/pfctl", "-a", *anchor, "-t", "vaultnet_ks", "-T", "show").Output()
	infoOut, _ := exec.Command("/sbin/pfctl", "-si").CombinedOutput()

	rules := filterPFLines(string(rulesOut))
	cidrs := filterPFLines(string(tableOut))
	pfActive := strings.Contains(string(infoOut), "Status: Enabled")
	writeJSON(map[string]any{
		"version":    HelperVersion,
		"anchor":     *anchor,
		"pf_active":  pfActive,
		"enabled":    len(rules) > 0 && pfActive,
		"rule_count": len(rules),
		"cidr_count": len(cidrs),
	})
}

func cmdTunRun(args []string) {
	fs := flag.NewFlagSet("tun-run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sing-box system TUN JSON path")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		die("--config is required")
	}
	bin, err := resolveAllowedSingBox("")
	if err != nil {
		die(err.Error())
	}
	if out, err := exec.Command(bin, "check", "-c", *cfgPath).CombinedOutput(); err != nil {
		die("sing-box check failed: " + strings.TrimSpace(string(out)))
	}
	cmd := exec.Command(bin, "run", "-c", *cfgPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		die("sing-box exited: " + err.Error())
	}
}

func quickProbe(rawURL string) bool {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

func filterPFLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" ||
			strings.HasPrefix(t, "#") ||
			strings.HasPrefix(t, "No ALTQ") ||
			strings.HasPrefix(t, "ALTQ related") ||
			strings.HasPrefix(t, "pfctl:") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "vaultnet-helper error:", msg)
	os.Exit(1)
}
