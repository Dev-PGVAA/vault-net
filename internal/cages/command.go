package cages

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vaultnet/internal/launcher"
	"vaultnet/internal/types"
)

func Program(cage types.AGYCageConfig) string {
	return nonEmpty(cage.Program, "agy")
}

func ValidateCommand(cage types.AGYCageConfig) error {
	if strings.HasPrefix(Program(cage), "-") || strings.ContainsAny(Program(cage), "=\x00\r\n") {
		return fmt.Errorf("invalid cage program")
	}
	if strings.Contains(Program(cage), "/") && !filepath.IsAbs(Program(cage)) {
		return fmt.Errorf("cage program path must be absolute")
	}
	for _, args := range [][]string{cage.Args, cage.LoginArgs} {
		for _, arg := range args {
			if strings.ContainsRune(arg, 0) {
				return fmt.Errorf("cage arguments cannot contain NUL")
			}
		}
	}
	if strings.HasPrefix(cage.Image, "-") || strings.ContainsAny(cage.Image, " \t\r\n\x00") {
		return fmt.Errorf("invalid Docker image reference")
	}
	return nil
}

func (m *Manager) HomeDir(cage types.AGYCageConfig) string {
	return nonEmpty(cage.HomeDir, filepath.Join(m.dataDir, "cages", cage.ID, "home"))
}

// NewHomeDir gives a recreated cage a fresh profile even if its old files were retained.
func (m *Manager) NewHomeDir(id string) string {
	return filepath.Join(m.dataDir, "cages", id, RandomMachineID(), "home")
}

func (m *Manager) prepareHome(cage types.AGYCageConfig) error {
	home := m.HomeDir(cage)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return fmt.Errorf("create cage home: %w", err)
	}
	info, err := os.Lstat(home)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("cage home %q must be a directory", home)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(home, 0o700); err != nil {
			return fmt.Errorf("secure cage home: %w", err)
		}
	}
	return nil
}

// CheckGate uses the EgressGate SOCKS greeting, which is only answered while open.
func CheckGate(ctx context.Context, vault types.VaultConfig) error {
	if vault.ListenPort < 1 || vault.ListenPort > 65535 {
		return fmt.Errorf("linked Safebox %q has an invalid gate port", vault.ID)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(vault.ListenPort))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("linked Safebox %q gate is unavailable: %w", vault.ID, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fmt.Errorf("linked Safebox %q gate is unavailable: %w", vault.ID, err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 0} {
		return fmt.Errorf("linked Safebox %q gate is not open", vault.ID)
	}
	return nil
}

func isExplicitAGYInvocation(extra []string) bool {
	if len(extra) == 0 {
		return false
	}
	first := extra[0]
	switch first {
	case "--version", "-v", "-h", "--help", "help",
		"acp", "usage", "login", "logout", "models",
		"agent", "agents", "agentview", "changelog",
		"conversations", "install", "mcp", "mic-serve",
		"plugin", "plugins", "remote-control", "server", "update":
		return true
	}
	// T3 Code invokes usage probe as: agy --log-file <tmp>/usage.log usage --json
	for _, a := range extra {
		if a == "usage" || a == "acp" || a == "login" || a == "--version" {
			return true
		}
	}
	return false
}

func commandArgs(cage types.AGYCageConfig, home string, login bool, extra []string) []string {
	base := cage.Args
	if base == nil && cage.Program == "" {
		base = []string{"acp"}
	}
	if login {
		switch {
		case len(cage.LoginArgs) > 0:
			base = cage.LoginArgs
		case cage.LoginArgs == nil && Program(cage) == "agy":
			base = []string{"acp", "--login"}
		}
	}
	var args []string
	if !login && Program(cage) == "agy" && isExplicitAGYInvocation(extra) {
		args = append([]string(nil), extra...)
	} else {
		args = append(append([]string(nil), base...), extra...)
	}
	if Program(cage) != "agy" || len(args) == 0 {
		return args
	}

	isContainer := cage.RuntimeMode == types.CageModeContainer
	if isContainer && home == "" {
		home = "/home/agent"
	}

	// Sanitize host-only paths (such as macOS /var/folders/... or ~/.t3/...) when executing inside a container.
	if isContainer {
		sanitized := make([]string, 0, len(args))
		for i := 0; i < len(args); i++ {
			flag, val, hasValue := strings.Cut(args[i], "=")
			switch flag {
			case "--log-file", "--cli_log_file":
				if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					val = args[i+1]
					i++
				}
				if strings.HasPrefix(val, "/home/agent/") || strings.HasPrefix(val, "/tmp/") {
					sanitized = append(sanitized, flag, val)
				} else {
					sanitized = append(sanitized, flag, "/tmp/agy-cli.log")
				}
			case "--gemini-dir", "--gemini_dir":
				if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
				}
			case "--app-data-dir", "--app_data_dir":
				if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
				}
			default:
				sanitized = append(sanitized, args[i])
			}
		}
		args = sanitized
	}

	if args[0] != "acp" {
		return args
	}
	result := []string{"acp"}
	if home != "" {
		geminiDir := filepath.Join(home, ".gemini")
		if isContainer {
			geminiDir = path.Join(home, ".gemini")
		}
		result = append(result, "--gemini-dir", geminiDir, "--app-data-dir", "antigravity-cli")
	}
	if cage.DisableTelemetry {
		hasFlag := false
		for _, arg := range args[1:] {
			hasFlag = hasFlag || arg == "--disable-telemetry" || arg == "--disable_telemetry"
		}
		if !hasFlag {
			result = append(result, "--disable-telemetry")
		}
	}
	if home == "" {
		return append(result, args[1:]...)
	}
	for i := 1; i < len(args); i++ {
		flag, _, hasValue := strings.Cut(args[i], "=")
		switch flag {
		case "--app-data-dir", "--app_data_dir", "--gemini-dir", "--gemini_dir":
			if !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
		default:
			result = append(result, args[i])
		}
	}
	return result
}

func profileEnv(home string) []string {
	return []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_DATA_HOME=" + filepath.Join(home, ".local", "share"),
		"XDG_STATE_HOME=" + filepath.Join(home, ".local", "state"),
		"XDG_CACHE_HOME=" + filepath.Join(home, ".cache"),
		"CLAUDE_CONFIG_DIR=" + filepath.Join(home, ".claude"),
		"CODEX_HOME=" + filepath.Join(home, ".codex"),
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
		"AGY_ACP_FORCE_FILE_STORAGE=1",
		"AGY_CLI_DISABLE_AUTO_UPDATE=1",
	}
}

func cageEnv(home string, vault types.VaultConfig, path, term string) []string {
	vault.ClaudeConfigDir = ""
	return launcher.BuildVaultEnv(append(profileEnv(home), "PATH="+path, "TERM="+term), vault, "")
}

// LoginArgv previews the executable and arguments without starting the cage.
func (m *Manager) LoginArgv(cage types.AGYCageConfig, vault types.VaultConfig) ([]string, error) {
	if err := ValidateCommand(cage); err != nil {
		return nil, err
	}
	if cage.RuntimeMode == types.CageModeNative {
		return m.nativeArgv(cage, vault, true, nil)
	}
	return append([]string{Program(cage)}, commandArgs(cage, "", true, nil)...), nil
}

func (m *Manager) nativeArgv(cage types.AGYCageConfig, vault types.VaultConfig, login bool, extra []string) ([]string, error) {
	path, err := exec.LookPath(Program(cage))
	if err != nil {
		return nil, err
	}
	home := m.HomeDir(cage)
	args := commandArgs(cage, home, login, extra)
	if knownBrowserProgram(Program(cage)) {
		args = isolatedBrowserArgs(home, vault, args)
	}
	return append([]string{path}, args...), nil
}

func (m *Manager) Command(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig, login, tty bool, extra []string) (*exec.Cmd, error) {
	containerID, err := m.StartCage(ctx, cage, vault)
	if err != nil {
		return nil, err
	}
	if cage.RuntimeMode == types.CageModeNative {
		home := m.HomeDir(cage)
		argv, err := m.nativeArgv(cage, vault, login, extra)
		if err != nil {
			return nil, err
		}
		args := argv[1:]
		if Program(cage) == "agy" && len(args) > 0 && args[0] == "acp" {
			for _, dir := range []string{"antigravity-cli", ".gemini"} {
				if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
					return nil, fmt.Errorf("create AGY profile: %w", err)
				}
			}
		}
		if err := CheckGate(ctx, vault); err != nil {
			return nil, err
		}
		cmd := exec.Command(argv[0], args...)
		cmd.Env = cageEnv(home, vault, os.Getenv("PATH"), os.Getenv("TERM"))
		return cmd, nil
	}

	args := []string{"exec", "-i", "-u", "agent"}
	if tty {
		args = append(args, "-t")
	}
	workdir := ""
	if cwd, err := os.Getwd(); err == nil {
		resolvedCwd, rErr := filepath.EvalSymlinks(cwd)
		if rErr != nil {
			resolvedCwd = cwd
		}
		bestLen := -1
		for _, proj := range EffectiveProjects(cage) {
			hp := strings.TrimSpace(proj.HostPath)
			if hp == "" || !filepath.IsAbs(hp) {
				continue
			}
			gp := nonEmpty(proj.GuestPath, hp)
			matchHost := ""
			if pathWithin(hp, cwd) {
				matchHost = hp
			} else if resolvedHP, eErr := filepath.EvalSymlinks(hp); eErr == nil && pathWithin(resolvedHP, resolvedCwd) {
				matchHost = resolvedHP
				cwd = resolvedCwd
			}
			if matchHost != "" && len(matchHost) > bestLen {
				if rel, relErr := filepath.Rel(matchHost, cwd); relErr == nil {
					workdir = filepath.Join(gp, rel)
					bestLen = len(matchHost)
				}
			}
		}
	}
	if workdir == "" {
		if projs := EffectiveProjects(cage); len(projs) > 0 {
			workdir = nonEmpty(projs[0].GuestPath, projs[0].HostPath)
		}
	}
	if workdir != "" {
		args = append(args, "-w", workdir)
	}
	args = append(args, containerID, "/usr/bin/env", "-i")
	args = append(args, rewriteEnvLoopback(cageEnv("/home/agent", vault, containerPath, os.Getenv("TERM")))...)
	args = append(args, Program(cage))
	args = append(args, commandArgs(cage, "", login, extra)...)
	if err := CheckGate(ctx, vault); err != nil {
		return nil, err
	}
	return exec.Command("docker", args...), nil
}

func rewriteEnvLoopback(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, value, _ := strings.Cut(kv, "=")
		if strings.HasSuffix(strings.ToLower(key), "_proxy") && !strings.EqualFold(key, "no_proxy") {
			value = strings.Replace(value, "127.0.0.1:", "host.docker.internal:", 1)
		}
		out = append(out, key+"="+value)
	}
	return out
}

func knownBrowserProgram(program string) bool {
	for _, browser := range launcher.DetectBrowsers() {
		if program == browser.Path {
			return true
		}
	}
	for _, app := range launcher.DetectDesktopApps() {
		if program == app.Path && app.ID != "chatgpt" {
			return true
		}
	}
	return false
}

func isolatedBrowserArgs(home string, vault types.VaultConfig, args []string) []string {
	vault.ProfileDir = filepath.Join(home, "browser-profile")
	hardened := launcher.BuildBrowserArgs(vault, "")
	managed := map[string]bool{}
	for _, arg := range hardened {
		key, _, hasValue := strings.Cut(arg, "=")
		managed[key] = hasValue
	}
	for _, key := range []string{"--proxy-pac-url", "--proxy-auto-detect", "--no-proxy-server",
		"--proxy-bypass-list", "--profile-directory", "--enable-quic", "--host-rules", "--remote-debugging-port",
		"--remote-debugging-pipe"} {
		switch key {
		case "--proxy-auto-detect", "--no-proxy-server", "--enable-quic", "--remote-debugging-pipe":
			managed[key] = false
		default:
			managed[key] = true
		}
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		key, _, hasValue := strings.Cut(arg, "=")
		takeValue, filter := managed[key]
		if filter {
			if takeValue && !hasValue && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
			continue
		}
		hardened = append(hardened, arg)
	}
	return hardened
}
