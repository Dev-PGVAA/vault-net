package cages

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vaultnet/internal/types"
)

type harnessSpec struct {
	ID          string
	Name        string
	Binary      string
	Description string
	InstallHint string
	InstallCmd  string // Strict allowlisted shell command executed inside container as unprivileged agent
}

// ensureNode22Snippet guarantees Node.js >= 20 and npm exist in /home/agent/.local/bin
// even if the user has an older base container image without Node prebaked.
const ensureNode22Snippet = `
export PATH="/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
need_node=1
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
  nv=$(node -v 2>/dev/null | sed 's/^v//' | cut -d. -f1)
  if [ -n "$nv" ] && [ "$nv" -ge 20 ] 2>/dev/null; then need_node=0; fi
fi
if [ "$need_node" = "1" ]; then
  arch=$(uname -m)
  case "$arch" in
    aarch64|arm64) narch=arm64 ;;
    x86_64|amd64) narch=x64 ;;
    *) echo "Unsupported CPU architecture for Node.js: $arch" >&2; exit 1 ;;
  esac
  mkdir -p /home/agent/.local /tmp/vn-node
  curl -fsSL "https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-${narch}.tar.gz" | tar -xz --strip-components=1 -C /home/agent/.local
  rm -rf /tmp/vn-node
fi
`

var harnessCatalog = []harnessSpec{
	{
		ID:          "agy",
		Name:        "Antigravity",
		Binary:      "agy",
		Description: "Google Antigravity agent CLI",
		InstallHint: "curl -fsSL https://antigravity.google/cli/install.sh | bash",
		InstallCmd:  "mkdir -p /home/agent/.local/bin && curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /home/agent/.local/bin && /home/agent/.local/bin/agy --version",
	},
	{
		ID:          "claude",
		Name:        "Claude Code",
		Binary:      "claude",
		Description: "Anthropic terminal coding agent",
		InstallHint: "curl -fsSL https://claude.ai/install.sh | bash",
		InstallCmd:  "mkdir -p /home/agent/.local/bin && (curl -fsSL https://claude.ai/install.sh | bash) && command -v claude >/dev/null",
	},
	{
		ID:          "codex",
		Name:        "Codex CLI",
		Binary:      "codex",
		Description: "OpenAI terminal coding agent",
		InstallHint: "npm install -g @openai/codex",
		InstallCmd:  ensureNode22Snippet + "\nnpm install -g --prefix /home/agent/.local @openai/codex && command -v codex >/dev/null",
	},
	{
		ID:          "opencode",
		Name:        "OpenCode",
		Binary:      "opencode",
		Description: "Open-source multi-provider coding CLI",
		InstallHint: "npm install -g opencode-ai",
		InstallCmd:  ensureNode22Snippet + "\nnpm install -g --prefix /home/agent/.local opencode-ai && command -v opencode >/dev/null",
	},
	{
		ID:          "cursor-agent",
		Name:        "Cursor Agent",
		Binary:      "cursor-agent",
		Description: "Cursor headless CLI agent",
		InstallHint: "curl -fsSL https://cursor.com/install | bash",
		InstallCmd:  "mkdir -p /home/agent/.local/bin && curl -fsSL https://cursor.com/install | bash && command -v cursor-agent >/dev/null",
	},
	{
		ID:          "gh-copilot",
		Name:        "GitHub CLI",
		Binary:      "gh",
		Description: "GitHub CLI & Copilot terminal workflow",
		InstallHint: "gh auth login",
		InstallCmd:  "echo 'Install gh via package manager or drop static binary into /home/agent/.local/bin' >&2; exit 1",
	},
}

// HarnessCatalog returns the known CLI agent harness definitions (without probing live binaries).
func HarnessCatalog() []types.HarnessStatus {
	out := make([]types.HarnessStatus, 0, len(harnessCatalog))
	for _, h := range harnessCatalog {
		out = append(out, types.HarnessStatus{
			ID:          h.ID,
			Name:        h.Name,
			Binary:      h.Binary,
			Description: h.Description,
			InstallHint: h.InstallHint,
		})
	}
	return out
}

// IsBlankShellProgram reports whether a cage program represents an empty interactive shell sandbox.
func IsBlankShellProgram(program string) bool {
	base := filepath.Base(strings.TrimSpace(program))
	switch base {
	case "bash", "sh", "zsh", "fish":
		return true
	default:
		return false
	}
}

// HarnessIDForProgram maps a cage's program name/path to an auto-installable harness ID, or "".
func HarnessIDForProgram(program string) string {
	prog := strings.TrimSpace(program)
	if prog == "" || IsBlankShellProgram(prog) {
		return ""
	}
	base := filepath.Base(prog)
	for _, h := range harnessCatalog {
		if h.ID == "gh-copilot" {
			continue
		}
		if base == h.Binary || base == h.ID {
			return h.ID
		}
	}
	return ""
}

// RequiredContainerHarnesses returns the deduplicated list of auto-installable harness IDs
// requested for a container cage (both explicit preinstall selections and its primary template binary).
func RequiredContainerHarnesses(cage types.AGYCageConfig) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(strings.ToLower(id))
		if id == "" || id == "gh-copilot" || seen[id] {
			return
		}
		for _, h := range harnessCatalog {
			if h.ID == id {
				seen[id] = true
				out = append(out, id)
				return
			}
		}
	}
	for _, h := range cage.PreinstallHarnesses {
		add(h)
	}
	// If the cage has a primary template program (or legacy empty program -> agy), ensure it's installed too.
	if !IsBlankShellProgram(cage.Program) {
		if hid := HarnessIDForProgram(Program(cage)); hid != "" {
			add(hid)
		}
	}
	return out
}

// InspectHarnesses detects which AI CLI harnesses are installed and their versions inside a cage.
func (m *Manager) InspectHarnesses(ctx context.Context, cage types.AGYCageConfig, status types.AGYCageStatus) []types.HarnessStatus {
	out := HarnessCatalog()
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if cage.RuntimeMode == types.CageModeContainer {
		if !status.Running {
			return out
		}
		var sb strings.Builder
		sb.WriteString("export PATH=/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; ")
		for _, h := range harnessCatalog {
			fmt.Fprintf(&sb, "p=$(command -v %s 2>/dev/null || true); if [ -n \"$p\" ]; then v=$($p --version 2>/dev/null | head -n 1 | tr '\\r\\n' '  '); printf '%s|1|%%s|%%s\\n' \"$p\" \"$v\"; else printf '%s|0||\\n'; fi; ", h.Binary, h.ID, h.ID)
		}
		raw, err := exec.CommandContext(cctx, "docker", "exec", "-u", "agent", "--", containerName(cage), "sh", "-c", sb.String()).CombinedOutput()
		if err != nil {
			return out
		}
		byID := make(map[string][3]string)
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "|", 4)
			if len(parts) == 4 {
				byID[parts[0]] = [3]string{parts[1], parts[2], parts[3]}
			}
		}
		for i := range out {
			if rec, ok := byID[out[i].ID]; ok && rec[0] == "1" {
				out[i].Installed = true
				out[i].Path = rec[1]
				out[i].Version = cleanVersionLine(rec[2])
			}
		}
		return out
	}

	// Native mode: inspect host PATH
	for i := range out {
		p, err := exec.LookPath(out[i].Binary)
		if err != nil {
			continue
		}
		out[i].Installed = true
		out[i].Path = p
		vCtx, vCancel := context.WithTimeout(cctx, 1200*time.Millisecond)
		vOut, vErr := exec.CommandContext(vCtx, p, "--version").CombinedOutput()
		vCancel()
		if vErr == nil {
			out[i].Version = cleanVersionLine(string(vOut))
		}
	}
	return out
}

// EnsureContainerHarnesses installs any missing required template/preinstall harnesses inside
// a running container cage, routing all downloads strictly through its Safebox EgressGate.
func (m *Manager) EnsureContainerHarnesses(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) ([]string, error) {
	if cage.RuntimeMode != types.CageModeContainer {
		return nil, nil
	}
	required := RequiredContainerHarnesses(cage)
	if len(required) == 0 {
		return nil, nil
	}
	info, err := inspectContainer(ctx, cage)
	if err != nil || info == nil || !info.State.Running {
		return nil, errors.New("start the cage container before installing tools")
	}

	var installedNow []string
	for _, id := range required {
		var spec *harnessSpec
		for i := range harnessCatalog {
			if harnessCatalog[i].ID == id {
				spec = &harnessCatalog[i]
				break
			}
		}
		if spec == nil {
			continue
		}
		checkCmd := `path=$(command -v -- "$1" 2>/dev/null) && test -f "$path" && test -x "$path"`
		if _, checkErr := dockerOutput(ctx, "exec", "-u", "agent", info.ID, "/usr/bin/env", "-i",
			"HOME=/home/agent", "PATH="+containerPath,
			"/bin/sh", "-c", checkCmd, "vaultnet-harness-check", spec.Binary); checkErr == nil {
			continue
		}
		if _, instErr := m.InstallHarness(ctx, cage, vault, id); instErr != nil {
			return installedNow, instErr
		}
		installedNow = append(installedNow, id)
	}
	return installedNow, nil
}

// InstallHarness installs an allowlisted AI CLI harness inside a running container cage,
// routing all downloads strictly through the cage's linked Safebox EgressGate.
func (m *Manager) InstallHarness(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig, harnessID string) (string, error) {
	if cage.RuntimeMode != types.CageModeContainer {
		return "", errors.New("automatic harness installation requires Container runtime mode (install directly via Homebrew/npm in Native mode)")
	}
	var spec *harnessSpec
	for i := range harnessCatalog {
		if harnessCatalog[i].ID == harnessID {
			spec = &harnessCatalog[i]
			break
		}
	}
	if spec == nil {
		return "", fmt.Errorf("unknown harness %q", harnessID)
	}
	if err := CheckGate(ctx, vault); err != nil {
		return "", err
	}
	info, err := inspectContainer(ctx, cage)
	if err != nil || info == nil || !info.State.Running {
		return "", errors.New("start the cage container before installing harnesses")
	}

	gateHTTP := fmt.Sprintf("http://host.docker.internal:%d", vault.ListenPort)
	gateSocks := fmt.Sprintf("socks5h://host.docker.internal:%d", vault.ListenPort)
	installCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	args := []string{
		"exec",
		"-u", "agent",
		"-e", "HOME=/home/agent",
		"-e", "PATH=" + containerPath,
		"-e", "HTTP_PROXY=" + gateHTTP,
		"-e", "HTTPS_PROXY=" + gateHTTP,
		"-e", "ALL_PROXY=" + gateSocks,
		"-e", "http_proxy=" + gateHTTP,
		"-e", "https_proxy=" + gateHTTP,
		"-e", "all_proxy=" + gateSocks,
		"-e", "npm_config_prefix=/home/agent/.local",
		"-e", "NO_PROXY=",
		"--",
		containerName(cage),
		"bash", "-lc", spec.InstallCmd,
	}
	out, err := exec.CommandContext(installCtx, "docker", args...).CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if len(trimmed) > 4000 {
		trimmed = trimmed[len(trimmed)-4000:]
	}
	if err != nil {
		return trimmed, fmt.Errorf("install %s failed: %w", spec.Name, err)
	}
	return trimmed, nil
}

func cleanVersionLine(raw string) string {
	line := strings.TrimSpace(strings.Split(raw, "\n")[0])
	if len(line) > 48 {
		line = line[:48] + "…"
	}
	return line
}
