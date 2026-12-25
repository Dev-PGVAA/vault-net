package cages

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vaultnet/internal/types"
)

const (
	DefaultImageName = "vaultnet/agy-cage:latest"
)

var safeSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// SanitizeSlug normalizes a user-supplied cage ID into a safe container/file slug.
func SanitizeSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	hasNonASCII := strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" || hasNonASCII {
		if out == "" {
			out = "cage"
		}
		if len(out) > 19 {
			out = out[:19]
		}
		hash := sha256.Sum256([]byte(s))
		return fmt.Sprintf("%s-%x", out, hash[:6])
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// RandomMachineID generates a deterministic-format 32-hex Linux /etc/machine-id.
func RandomMachineID() string {
	return randomHex(16)
}

func randomHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// DefaultWrapperPath returns ~/.local/bin/vaultnet-<id> (or vaultnet-agy-<id> if not already prefixed).
func DefaultWrapperPath(cageID string) string {
	slug := SanitizeSlug(cageID)
	binName := "vaultnet-" + slug
	if !strings.HasPrefix(slug, "agy-") {
		binName = "vaultnet-agy-" + slug
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join("/tmp", binName)
	}
	return filepath.Join(home, ".local", "bin", binName)
}

// DefaultWorkspaceRoot picks an existing projects or documents directory.
func DefaultWorkspaceRoot() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	candidates := []string{
		filepath.Join(home, "Documents", "0. Projects"),
		filepath.Join(home, "Projects"),
		filepath.Join(home, "Documents"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// Manager orchestrates isolated AGY containers (OrbStack/Docker) and T3 Code provider wrappers.
type Manager struct {
	dataDir string
}

// NewManager creates a Cage Manager rooted at VaultNet's data directory.
func NewManager(dataDir string) *Manager {
	return &Manager{dataDir: dataDir}
}

// InspectEngine checks Docker / OrbStack availability and whether the AGY cage image is built.
func (m *Manager) InspectEngine(ctx context.Context) types.ContainerEngineInfo {
	info := types.ContainerEngineInfo{
		ImageName: DefaultImageName,
	}

	cctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	// Check OrbStack if present
	if orbBin, err := exec.LookPath("orbctl"); err == nil {
		out, err := exec.CommandContext(cctx, orbBin, "status").CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "running") {
			info.OrbStackRunning = true
		}
	}

	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		info.Error = "Docker / OrbStack CLI not found in PATH (native process isolation remains available)"
		return info
	}

	out, err := exec.CommandContext(cctx, dockerBin, "info", "--format", "{{.ServerVersion}}|{{.OSType}}/{{.Architecture}}").CombinedOutput()
	if err != nil {
		info.Error = strings.TrimSpace(string(out))
		if info.Error == "" {
			info.Error = err.Error()
		}
		return info
	}
	info.DockerAvailable = true
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(parts) > 0 {
		info.Version = parts[0]
	}
	if len(parts) > 1 {
		info.Arch = parts[1]
	}

	imgErr := exec.CommandContext(cctx, dockerBin, "image", "inspect", DefaultImageName).Run()
	info.ImageBuilt = imgErr == nil
	return info
}

// WriteBuildContext writes the hardened Debian arm64 Dockerfile and fail-closed iptables entrypoint.
func (m *Manager) WriteBuildContext() (string, error) {
	return m.WriteBuildContextForBase("debian:bookworm-slim")
}

// WriteBuildContextForBase writes the Cage Dockerfile targeting a specific Debian base image or pull-through mirror.
func (m *Manager) WriteBuildContextForBase(baseImage string) (string, error) {
	if strings.TrimSpace(baseImage) == "" {
		baseImage = "debian:bookworm-slim"
	}
	ctxDir := filepath.Join(m.dataDir, "cage-image")
	if err := os.MkdirAll(ctxDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir cage-image: %w", err)
	}

	dockerfile := fmt.Sprintf(`FROM %s

ENV DEBIAN_FRONTEND=noninteractive`, baseImage) + `
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    openssh-client \
    iptables \
    iproute2 \
    jq \
    ripgrep \
    python3 \
    gosu \
    netcat-openbsd \
    tzdata \
    locales \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js 22 LTS (required by modern Codex / Gemini / OpenCode CLIs)
RUN arch="$(uname -m)" && \
    case "$arch" in aarch64|arm64) narch="arm64" ;; x86_64|amd64) narch="x64" ;; *) exit 1 ;; esac && \
    curl -fsSL "https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-${narch}.tar.gz" | tar -xz --strip-components=1 -C /usr/local

# Create unprivileged agent user (cannot touch iptables after entrypoint drops root)
RUN useradd -m -s /bin/bash -u 1000 agent && \
    mkdir -p /home/agent/.local/bin /home/agent/.config && \
    chown -R agent:agent /home/agent

ENV PATH="/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

COPY entrypoint.sh /usr/local/bin/vaultnet-cage-entrypoint.sh
RUN chmod 0755 /usr/local/bin/vaultnet-cage-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/vaultnet-cage-entrypoint.sh"]
CMD ["sleep", "infinity"]
`

	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "entrypoint.sh"), []byte(containerEntrypoint), 0o755); err != nil {
		return "", err
	}
	return ctxDir, nil
}

// BuildImage builds the hardened vaultnet/agy-cage:latest container image via Docker/OrbStack,
// automatically falling back to Google's mirror.gcr.io pull-through cache if Docker Hub resets (EOF) or rate-limits.
func (m *Manager) BuildImage(ctx context.Context) (string, error) {
	return m.BuildImageWithGate(ctx, 0)
}

// BuildImageWithGate builds vaultnet/agy-cage:latest, optionally routing package downloads via an active Safebox EgressGate.
func (m *Manager) BuildImageWithGate(ctx context.Context, activeGatePort int) (string, error) {
	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		return "", errors.New("Docker / OrbStack CLI not found — start OrbStack or use Native isolation mode")
	}

	baseImages := []string{
		"mirror.gcr.io/library/debian:bookworm-slim",
		"debian:bookworm-slim",
	}

	var lastOut string
	var lastErr error
	for _, baseImg := range baseImages {
		ctxDir, wErr := m.WriteBuildContextForBase(baseImg)
		if wErr != nil {
			return "", wErr
		}
		args := []string{
			"build",
			"-t", DefaultImageName,
		}
		if activeGatePort > 0 {
			gateHTTP := fmt.Sprintf("http://host.docker.internal:%d", activeGatePort)
			args = append(args,
				"--add-host", "host.docker.internal:host-gateway",
				"--build-arg", "HTTP_PROXY="+gateHTTP,
				"--build-arg", "HTTPS_PROXY="+gateHTTP,
			)
		}
		args = append(args, ctxDir)

		out, bErr := exec.CommandContext(ctx, dockerBin, args...).CombinedOutput()
		lastOut = string(out)
		if bErr == nil {
			return lastOut, nil
		}
		lastErr = bErr
	}

	return lastOut, fmt.Errorf("%s", summarizeDockerBuildError(lastOut, lastErr))
}

func summarizeDockerBuildError(out string, err error) string {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "eof") && (strings.Contains(low, "registry-1.docker.io") || strings.Contains(low, "mirror.gcr.io")):
		return "Container registry connection was reset (EOF). Verify your VPN connection is healthy or switch the Cage to Native mode."
	case strings.Contains(low, "cannot connect to the docker daemon"):
		return "OrbStack / Docker daemon is not running. Start OrbStack or switch the Cage to Native mode."
	case strings.Contains(low, "toomanyrequests"):
		return "Docker Hub rate limit reached while pulling base image."
	case strings.Contains(low, "temporary failure resolving") || strings.Contains(low, "i/o timeout"):
		return "Container build timed out reaching package repositories. Check VPN connectivity."
	}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "ERROR:") {
			if len(t) > 180 {
				t = t[:180] + "…"
			}
			return "Cage image build failed — " + strings.TrimPrefix(t, "ERROR: ")
		}
	}
	if err != nil {
		return "Cage image build failed: " + err.Error()
	}
	return "Cage image build failed"
}

// BuildT3ProviderInstructions returns a clean JSON/setup snippet for adding the Cage as a separate T3 Code provider.
func BuildT3ProviderInstructions(cage types.AGYCageConfig) string {
	var buf bytes.Buffer
	wp := nonEmpty(cage.WrapperPath, DefaultWrapperPath(cage.ID))
	if Program(cage) != "agy" {
		return shellQuote(wp) + " --login"
	}
	binPath := wp
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		binPath = filepath.Join(home, ".config", "vaultnet", "cages", SanitizeSlug(cage.ID), "bin", "agy")
	}
	fmt.Fprintf(&buf, "# T3 Code Provider: %s\n", cage.ProviderName)
	fmt.Fprintf(&buf, "# 1. Use Connect App -> Add to T3 Code (or set Custom Binary Path manually):\n%s\n\n", binPath)
	fmt.Fprintf(&buf, "# First-time OAuth sign-in inside this isolated Cage:\n")
	fmt.Fprintf(&buf, "%s --login\n", shellQuote(wp))
	return buf.String()
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
