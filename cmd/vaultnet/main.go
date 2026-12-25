package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"vaultnet/internal/api"
	"vaultnet/internal/channeltest"
	"vaultnet/internal/launcher"
	"vaultnet/internal/mcp"
	"vaultnet/internal/proxy"
	"vaultnet/internal/scanner"
	"vaultnet/internal/store"
	"vaultnet/internal/types"
	"vaultnet/internal/vps"
	"vaultnet/webui"
)

func ensureMacOSCLIPath() {
	if runtime.GOOS != "darwin" {
		return
	}
	cur := os.Getenv("PATH")
	extra := []string{}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extra = append(extra,
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".orbstack", "bin"),
			filepath.Join(home, ".bun", "bin"),
			filepath.Join(home, ".cargo", "bin"),
			filepath.Join(home, ".npm-global", "bin"),
		)
	}
	extra = append(extra, "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin")
	parts := append(strings.Split(cur, ":"), extra...)
	seen := make(map[string]bool)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	_ = os.Setenv("PATH", strings.Join(out, ":"))
}

func main() {
	ensureMacOSCLIPath()
	if len(os.Args) < 2 {
		runServe(nil)
		return
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	case "import":
		runImport(os.Args[2:])
	case "open":
		runOpen(os.Args[2:])
	case "login":
		runAccountLogin(os.Args[2:])
	case "claude":
		runClaude(os.Args[2:])
	case "run":
		runInVault(os.Args[2:])
	case "agy-acp":
		runLegacyCage(os.Args[2:])
	case "cage-run":
		runCage(os.Args[2:])
	case "mcp":
		runMCP(os.Args[2:])
	case "vps-script":
		runVPSScript(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`VaultNet — VPN Aggregator, Safeboxes & Channel Test Suite

Usage:
  vaultnet serve [--addr 127.0.0.1:24800] [--open]     Start local daemon & Signal Graphite Web UI
  vaultnet scan [--proxy socks5://...] [--hide-ip] [--json]
                                                       Run 21-service AI Leak & Multi-IP audit
  vaultnet bench [--proxy socks5://...] [--samples 24] [--speed] [--json]
                                                       Run Channel Quality Benchmark (DNS/TCP/TLS/Jitter/Loss/PQ-TLS)
  vaultnet import <uri-or-file>                        Import nodes (VLESS/HY2/Trojan/VMess/SS/TUIC/Clash/Surge)
  vaultnet login <account>                             Open isolated Safebox browser for account OAuth sign-in
  vaultnet claude [--account <name>] [claude args...]  Launch Claude Code inside isolated Safebox + CLAUDE_CONFIG_DIR
  vaultnet run --vault <id> -- <command...>            Execute any CLI agent inside an armed Safebox
  vaultnet cage-run --cage <id> -- [--login] [args...]  Run a configured cage program
  vaultnet mcp [--daemon http://127.0.0.1:24800]       Run host-side MCP stdio server (zero secrets, no delete)
  vaultnet open --vault=<id> <url>                     OAuth interceptor: open URL inside Safebox Chromium
  vaultnet vps-script [--host <ip>] [--sni <host>]     Print 1-click Ubuntu/Debian VPS bootstrap script`)
}

func runMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	daemonURL := fs.String("daemon", "http://127.0.0.1:24800", "running VaultNet daemon URL")
	_ = fs.Parse(args)

	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "VaultNet MCP store error: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv := mcp.NewServer(st, *daemonURL)
	if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "VaultNet MCP error: %v\n", err)
		os.Exit(1)
	}
}

func openURLInBrowser(urlStr string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", urlStr).Start()
	case "linux":
		_ = exec.Command("xdg-open", urlStr).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", urlStr).Start()
	}
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:24800", "localhost listen address")
	openBrowser := fs.Bool("open", false, "open UI in default browser on startup")
	_ = fs.Parse(args)

	if !strings.HasPrefix(*addr, "127.0.0.1:") && !strings.HasPrefix(*addr, "localhost:") {
		fmt.Fprintf(os.Stderr, "Refusing non-loopback bind %q: VaultNet daemon must stay local-only.\n", *addr)
		os.Exit(1)
	}

	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening state store: %v\n", err)
		os.Exit(1)
	}
	uiFS, err := webui.FS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading embedded UI: %v\n", err)
		os.Exit(1)
	}

	srv, err := api.New(st, uiFS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing server: %v\n", err)
		os.Exit(1)
	}
	srv.EnableSessionAuth()
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	urlStr := "http://" + *addr
	fmt.Printf("VaultNet daemon listening on %s\n", urlStr)
	if *openBrowser {
		openURLInBrowser(urlStr)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\nShutting down VaultNet...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		os.Exit(1)
	}
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	proxyURL := fs.String("proxy", "", "optional socks5:// or http:// proxy URL")
	hideIP := fs.Bool("hide-ip", false, "mask IP addresses in report output")
	asJSON := fs.Bool("json", false, "output raw JSON report")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	opts := scanner.Options{
		Target:   "host",
		ProxyURL: *proxyURL,
		Timeout:  7 * time.Second,
	}
	if *proxyURL != "" {
		opts.Target = "proxy"
		opts.TargetLabel = "Custom Proxy (" + *proxyURL + ")"
	}
	if !*asJSON {
		opts.OnProgress = func(ev scanner.ProgressEvent) {
			fmt.Fprintf(os.Stderr, "\r[%d/%d] %-48s", ev.Done, ev.Total, ev.Message)
		}
	}

	rep, err := scanner.Run(ctx, opts)
	if !*asJSON {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan failed: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Println(scanner.FormatMarkdown(rep, *hideIP))
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	proxyURL := fs.String("proxy", "", "optional socks5:// or http:// proxy URL")
	samples := fs.Int("samples", 20, "number of RTT/jitter samples (8..64)")
	speed := fs.Bool("speed", false, "include on-demand 10MB download / 3MB upload speed test")
	asJSON := fs.Bool("json", false, "output raw JSON report")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	opts := channeltest.Options{
		Target:       "host",
		ProxyURL:     *proxyURL,
		SampleCount:  *samples,
		IncludeSpeed: *speed,
	}
	if !*asJSON {
		opts.OnProgress = func(ev channeltest.ProgressEvent) {
			fmt.Fprintf(os.Stderr, "\r[%s %d/%d] %-50s", ev.Stage, ev.Done, ev.Total, ev.Message)
		}
	}

	rep, err := channeltest.Run(ctx, opts)
	if !*asJSON {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Channel benchmark failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Printf("VaultNet Channel Test — %s\n", strings.ToUpper(rep.Verdict))
	fmt.Printf("  Summary : %s\n", rep.SummarySimple)
	fmt.Printf("  Stages  : DNS %dms | TCP %dms | TLS %dms (%s) | TTFB %dms\n",
		rep.Stages.DNSMs, rep.Stages.TCPMs, rep.Stages.TLSMs, rep.Stages.TLSVersion, rep.Stages.TTFBMs)
	fmt.Printf("  Burst   : Min %dms | Avg %.1fms | Median %dms | P95 %dms | Max %dms | Jitter ±%.1fms | Loss %.1f%%\n",
		rep.MinRTTMs, rep.AvgRTTMs, rep.MedianRTTMs, rep.P95RTTMs, rep.MaxRTTMs, rep.JitterMs, rep.LossPct)
	fmt.Printf("  PQ-TLS  : %v (Recommend TLS Split: %v) | SSE Stream: %v (%dms)\n",
		rep.PQTLSOK, rep.RecommendSplit, rep.SSEStreamOK, rep.SSEStreamMs)
	if rep.SpeedTested {
		fmt.Printf("  Speed   : Down %.1f Mbps | Up %.1f Mbps\n", rep.DownloadMbps, rep.UploadMbps)
	}
}

func runImport(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: vaultnet import <uri-or-file>")
		os.Exit(2)
	}
	raw := args[0]
	if b, err := os.ReadFile(raw); err == nil {
		raw = string(b)
	}
	nodes, audit, err := proxy.ParseInputWithAudit(raw, "CLI Import")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Import error: %v\n", err)
		os.Exit(1)
	}
	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Store error: %v\n", err)
		os.Exit(1)
	}
	if err := st.Update(func(s *types.AppState) error {
		s.Nodes = append(s.Nodes, nodes...)
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Save error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Imported %d node(s) (stripped %d DIRECT/local rules, skipped %d placeholders).\n",
		audit.ImportedCount, audit.StrippedDirects, audit.PlaceholdersSkipped)
	for _, n := range nodes {
		fmt.Printf("  - [%s] %s (%s:%d)\n", n.Protocol, n.Name, n.Server, n.Port)
	}
}

func runOpen(args []string) {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	vaultID := fs.String("vault", "", "target Safebox ID")
	_ = fs.Parse(args)
	if *vaultID == "" || fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: vaultnet open --vault=<id> <url>")
		os.Exit(2)
	}
	targetURL := fs.Arg(0)

	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Store error: %v\n", err)
		os.Exit(1)
	}
	snap := st.Snapshot()
	for _, v := range snap.Vaults {
		if v.ID == *vaultID {
			selfBin, _ := os.Executable()
			if _, err := launcher.LaunchBrowser(v, "", targetURL, selfBin); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to open URL inside Safebox: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "Safebox %q not found.\n", *vaultID)
	os.Exit(1)
}

func runAccountLogin(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: vaultnet login <account-name>")
		os.Exit(2)
	}
	name := args[0]
	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Store error: %v\n", err)
		os.Exit(1)
	}
	snap := st.Snapshot()
	for _, a := range snap.Accounts {
		if strings.EqualFold(a.Name, name) {
			for _, v := range snap.Vaults {
				if v.ID == a.VaultID {
					v.ClaudeConfigDir = a.ConfigDir
					selfBin, _ := os.Executable()
					pid, err := launcher.LaunchBrowser(v, "", a.LoginURL, selfBin)
					if err != nil {
						fmt.Fprintf(os.Stderr, "Launch error: %v\n", err)
						os.Exit(1)
					}
					fmt.Printf("Opened %s inside Safebox %q (PID %d). Make sure the Safebox is armed in VaultNet.\n", a.LoginURL, v.Name, pid)
					return
				}
			}
		}
	}
	fmt.Fprintf(os.Stderr, "Account %q not found. Create it in VaultNet -> Safeboxes (Cages).\n", name)
	os.Exit(1)
}

func runClaude(args []string) {
	accountName := ""
	var passthrough []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--account" && i+1 < len(args) {
			accountName = args[i+1]
			i++
			continue
		}
		passthrough = append(passthrough, args[i])
	}

	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Store error: %v\n", err)
		os.Exit(1)
	}
	snap := st.Snapshot()
	var vault *types.VaultConfig
	var configDir string

	if accountName != "" {
		for _, a := range snap.Accounts {
			if strings.EqualFold(a.Name, accountName) {
				configDir = a.ConfigDir
				for i := range snap.Vaults {
					if snap.Vaults[i].ID == a.VaultID {
						vault = &snap.Vaults[i]
						break
					}
				}
				break
			}
		}
	} else if len(snap.Vaults) > 0 {
		vault = &snap.Vaults[0]
		configDir = vault.ClaudeConfigDir
	}

	if vault == nil {
		fmt.Fprintln(os.Stderr, "No matching Safebox/Account found. Create one in VaultNet first.")
		os.Exit(1)
	}
	selfBin, _ := os.Executable()
	cmdArgs := append([]string{"claude"}, passthrough...)
	if err := launcher.RunCommandInVault(*vault, configDir, selfBin, cmdArgs); err != nil {
		os.Exit(1)
	}
}

func runInVault(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	vaultID := fs.String("vault", "", "target Safebox ID")
	_ = fs.Parse(args)
	if *vaultID == "" || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "Usage: vaultnet run --vault <id> -- <command...>")
		os.Exit(2)
	}
	st, err := store.Open("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Store error: %v\n", err)
		os.Exit(1)
	}
	snap := st.Snapshot()
	for _, v := range snap.Vaults {
		if v.ID == *vaultID {
			selfBin, _ := os.Executable()
			if err := launcher.RunCommandInVault(v, v.ClaudeConfigDir, selfBin, fs.Args()); err != nil {
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "Safebox %q not found.\n", *vaultID)
	os.Exit(1)
}

func runVPSScript(args []string) {
	fs := flag.NewFlagSet("vps-script", flag.ExitOnError)
	host := fs.String("host", "", "VPS IP or domain")
	sni := fs.String("sni", "www.cloudflare.com", "REALITY SNI domain")
	vlessPort := fs.Int("vless-port", 443, "VLESS-REALITY TCP port")
	hy2Port := fs.Int("hy2-port", 8443, "Hysteria2 UDP port")
	name := fs.String("name", "VaultNet-VPS", "Node name")
	_ = fs.Parse(args)

	fmt.Print(vps.GenerateBootstrapScript(vps.DeployOptions{
		ServerHost: *host,
		RealitySNI: *sni,
		VLESSPort:  *vlessPort,
		Hy2Port:    *hy2Port,
		NodeName:   *name,
	}))
}
