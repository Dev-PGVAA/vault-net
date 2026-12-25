package cages

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vaultnet/internal/types"
)

const containerEntrypoint = `#!/bin/bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

rm -f /run/vaultnet-ready /run/vaultnet-fw-locked
test "$(id -u agent)" -ne 0
command -v gosu >/dev/null
if [[ "$VAULTNET_FIREWALL_LOCK" == "1" ]]; then
  HOST_GW_IP="$(getent ahostsv4 host.docker.internal | awk 'NR==1{print $1}')"
  test -n "$HOST_GW_IP"
  iptables -P OUTPUT DROP
  ip6tables -P OUTPUT DROP
  iptables -F OUTPUT
  ip6tables -F OUTPUT
  iptables -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -d "$HOST_GW_IP" -p tcp --dport "$VAULTNET_GATE_PORT" -j ACCEPT
  touch /run/vaultnet-fw-locked
fi
printf '%s\n' "$VAULTNET_MACHINE_ID" > /etc/machine-id
ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime
chown agent:agent /home/agent
gosu agent test -w /home/agent
touch /run/vaultnet-ready
exec gosu agent "$@"
`

const containerPath = "/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

type dockerContainer struct {
	ID     string `json:"Id"`
	Config struct {
		Labels map[string]string
	}
	State struct {
		Status    string
		Running   bool
		StartedAt time.Time
	}
}

func containerName(cage types.AGYCageConfig) string {
	return nonEmpty(cage.ContainerName, "vaultnet-cage-"+SanitizeSlug(cage.ID))
}

func dockerOutput(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return out, fmt.Errorf("docker %s: %w: %s", args[0], err, msg)
		}
		return out, fmt.Errorf("docker %s: %w", args[0], err)
	}
	return out, nil
}

func inspectContainer(ctx context.Context, cage types.AGYCageConfig) (*dockerContainer, error) {
	out, err := dockerOutput(ctx, "container", "inspect", "--format", "{{json .}}", "--", containerName(cage))
	if err != nil {
		if strings.Contains(string(out), "No such container:") || strings.Contains(string(out), "No such object:") {
			return nil, nil
		}
		return nil, err
	}
	var info dockerContainer
	if err := json.Unmarshal(out, &info); err != nil {
		return nil, fmt.Errorf("decode cage container status: %w", err)
	}
	if info.ID == "" || info.Config.Labels["vaultnet.cage.id"] != cage.ID {
		return nil, fmt.Errorf("container %q is not owned by cage %q", containerName(cage), cage.ID)
	}
	return &info, nil
}

func (m *Manager) StartCage(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) (string, error) {
	return m.startCageInternal(ctx, cage, vault, true)
}

// StartCageForShell ensures the container and firewall/gate are up without requiring the
// primary program binary to exist yet (so users can open a shell and install tools interactively).
func (m *Manager) StartCageForShell(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) (string, error) {
	return m.startCageInternal(ctx, cage, vault, false)
}

// ValidateProjectMount verifies that a host->guest bind mount is an existing absolute directory
// that does not expose host home, VaultNet's own data directory, or container system paths.
func (m *Manager) ValidateProjectMount(proj types.CageProject) (string, string, error) {
	wsPath := strings.TrimSpace(proj.HostPath)
	if wsPath == "" {
		return "", "", fmt.Errorf("cage project %q path is empty", proj.Name)
	}
	if !filepath.IsAbs(wsPath) {
		return "", "", fmt.Errorf("cage project %q must be an absolute directory", proj.Name)
	}
	workspace, err := filepath.EvalSymlinks(wsPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve cage project %q: %w", proj.Name, err)
	}
	info, err := os.Stat(workspace)
	if err != nil || !info.IsDir() || !filepath.IsAbs(workspace) {
		return "", "", fmt.Errorf("cage project %q must be an absolute directory", proj.Name)
	}
	hostHome, _ := os.UserHomeDir()
	if hostHome != "" {
		if resolvedHome, hErr := filepath.EvalSymlinks(hostHome); hErr == nil {
			hostHome = resolvedHome
		}
	}
	dataDir, err := filepath.EvalSymlinks(m.dataDir)
	if err != nil {
		dataDir = m.dataDir
	}
	if pathWithin(workspace, dataDir) || pathWithin(dataDir, workspace) || (hostHome != "" && pathWithin(workspace, hostHome)) {
		return "", "", fmt.Errorf("cage project %q must not expose VaultNet data or the host home", proj.Name)
	}
	guestPath := strings.TrimSpace(proj.GuestPath)
	if guestPath == "" {
		guestPath = wsPath
	}
	if !filepath.IsAbs(guestPath) {
		return "", "", fmt.Errorf("cage project %q guest path must be absolute", proj.Name)
	}
	for _, reserved := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc", "/sys", "/run", "/root", "/home/agent"} {
		if pathWithin(reserved, guestPath) || pathWithin(guestPath, reserved) {
			return "", "", fmt.Errorf("cage project %q overlaps container system path %q", proj.Name, reserved)
		}
	}
	if strings.ContainsAny(workspace, ",\"\r\n") || strings.ContainsAny(guestPath, ",\"\r\n") {
		return "", "", fmt.Errorf("unsupported characters in cage project path %q", workspace)
	}
	return workspace, guestPath, nil
}

func (m *Manager) startCageInternal(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig, requireProgram bool) (string, error) {
	if requireProgram {
		if err := ValidateCommand(cage); err != nil {
			return "", err
		}
	}
	if cage.VaultID != vault.ID || cage.VaultID == "" {
		return "", fmt.Errorf("cage needs a linked Safebox")
	}
	if err := CheckGate(ctx, vault); err != nil {
		return "", err
	}
	if cage.RuntimeMode == types.CageModeNative {
		if requireProgram {
			if _, err := exec.LookPath(Program(cage)); err != nil {
				return "", fmt.Errorf("cage program %q is unavailable on the host: %w", Program(cage), err)
			}
		}
		if err := m.prepareHome(cage); err != nil {
			return "", err
		}
		return "native-ready", nil
	}
	if cage.RuntimeMode != types.CageModeContainer {
		return "", fmt.Errorf("invalid cage runtime mode %q", cage.RuntimeMode)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return "", fmt.Errorf("Docker CLI unavailable: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := m.prepareHome(cage); err != nil {
		return "", err
	}

	image := nonEmpty(cage.Image, DefaultImageName)
	imageID, err := dockerOutput(ctx, "image", "inspect", "--format", "{{.Id}}", "--", image)
	if err != nil {
		return "", fmt.Errorf("local cage image %q is unavailable: %w", image, err)
	}

	scriptDir := filepath.Join(m.dataDir, "cage-runtime")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		return "", err
	}
	scriptPath := filepath.Join(scriptDir, fmt.Sprintf("entrypoint-%x.sh", sha256.Sum256([]byte(containerEntrypoint))))
	if err := atomicWrite(scriptPath, []byte(containerEntrypoint), 0o600, false); err != nil {
		return "", err
	}
	machineID := cage.MachineID
	if machineID == "" {
		machineID = fmt.Sprintf("%x", sha256.Sum256([]byte(m.HomeDir(cage))))[:32]
	}
	args := []string{
		"--name", containerName(cage),
		"--hostname", nonEmpty(cage.Hostname, "cage-"+SanitizeSlug(cage.ID)),
		"--pull=never", "--add-host", "host.docker.internal:host-gateway",
		"--security-opt=no-new-privileges",
		"--label", "vaultnet.cage.id=" + cage.ID,
		"--label", "vaultnet.vault.id=" + vault.ID,
		"--user", "0:0", "--entrypoint", "/usr/bin/env",
		"--mount", "type=bind,src=" + scriptPath + ",dst=/run/vaultnet-entrypoint.sh,readonly",
		"--mount", "type=bind,src=" + m.HomeDir(cage) + ",dst=/home/agent",
	}
	lockFlag := 0
	if cage.FirewallLock {
		lockFlag = 1
		args = append(args, "--cap-add=NET_ADMIN")
	}
	mountedPaths := make(map[string]bool)
	mountedGuestPaths := make(map[string]bool)
	for _, proj := range EffectiveProjects(cage) {
		wsPath := strings.TrimSpace(proj.HostPath)
		if wsPath == "" || mountedPaths[wsPath] {
			continue
		}
		workspace, guestPath, err := m.ValidateProjectMount(proj)
		if err != nil {
			return "", err
		}
		if mountedGuestPaths[guestPath] {
			continue
		}
		args = append(args, "--mount", "type=bind,src="+workspace+",dst="+guestPath)
		mountedPaths[wsPath] = true
		mountedGuestPaths[guestPath] = true
	}
	for _, path := range []string{scriptPath, m.HomeDir(cage), cage.WorkspaceRoot} {
		if strings.ContainsAny(path, ",\"\r\n") {
			return "", fmt.Errorf("unsupported characters in cage mount path %q", path)
		}
	}
	resolvedImage := strings.TrimSpace(string(imageID))
	if !strings.HasPrefix(resolvedImage, "sha256:") || len(resolvedImage) != 71 {
		return "", fmt.Errorf("invalid Docker image ID for %q", image)
	}
	fingerprintInputs := append(append([]string{}, args...), resolvedImage, machineID, vault.Timezone, fmt.Sprint(vault.ListenPort))
	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(fingerprintInputs, "\x00"))))
	info, err := inspectContainer(ctx, cage)
	if err != nil {
		return "", err
	}
	if info != nil && info.Config.Labels["vaultnet.cage.config"] != fingerprint {
		if _, err := dockerOutput(ctx, "rm", "-f", info.ID); err != nil {
			return "", err
		}
		info = nil
	}
	var id string
	if info == nil {
		run := append([]string{"run", "-d"}, args...)
		run = append(run, "--label", "vaultnet.cage.config="+fingerprint, resolvedImage, "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
			fmt.Sprintf("VAULTNET_GATE_PORT=%d", vault.ListenPort), "VAULTNET_MACHINE_ID="+machineID,
			"TZ="+nonEmpty(vault.Timezone, "UTC"), fmt.Sprintf("VAULTNET_FIREWALL_LOCK=%d", lockFlag),
			"/bin/bash", "/run/vaultnet-entrypoint.sh", "/bin/sleep", "infinity")
		out, err := dockerOutput(ctx, run...)
		if err != nil {
			// A wrapper in another process may have created the same container.
			concurrent, inspectErr := inspectContainer(ctx, cage)
			if inspectErr != nil || concurrent == nil || concurrent.Config.Labels["vaultnet.cage.config"] != fingerprint {
				return "", err
			}
			id = concurrent.ID
		} else {
			id = strings.TrimSpace(string(out))
		}
	} else {
		id = info.ID
		if !info.State.Running {
			if _, err := dockerOutput(ctx, "start", id); err != nil {
				return "", err
			}
		}
	}
	if err := waitContainer(ctx, id, cage.FirewallLock); err != nil {
		return "", err
	}
	const verifyGate = `printf '\005\001\000' | /usr/bin/nc -w 2 host.docker.internal "$1" | /usr/bin/od -An -tu1 -N2`
	out, err := dockerOutput(ctx, "exec", "-u", "agent", id, "/usr/bin/env", "-i", "PATH="+containerPath,
		"/bin/sh", "-c", verifyGate, "vaultnet-gate-check", fmt.Sprint(vault.ListenPort))
	if err != nil || strings.Join(strings.Fields(string(out)), " ") != "5 0" {
		return "", fmt.Errorf("linked Safebox %q gate is not reachable and open from the cage: %s", vault.ID, strings.TrimSpace(string(out)))
	}
	if requireProgram {
		const findProgram = `path=$(command -v -- "$1") && test -f "$path" && test -x "$path"`
		if _, err := dockerOutput(ctx, "exec", "-u", "agent", id, "/usr/bin/env", "-i", "PATH="+containerPath,
			"/bin/sh", "-c", findProgram, "vaultnet-program-check", Program(cage)); err != nil {
			return "", fmt.Errorf("program %q is unavailable in cage image %q: install its Linux executable in %q, or choose Native for a host executable: %w",
				Program(cage), image, filepath.Join(m.HomeDir(cage), ".local", "bin"), err)
		}
	}
	return id, nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func waitContainer(ctx context.Context, id string, lock bool) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		_, err := dockerOutput(ctx, "exec", "-u", "0:0", id, "/usr/bin/test", "-f", "/run/vaultnet-ready")
		if err == nil {
			if lock {
				locked, err := checkFirewall(ctx, id)
				if err != nil {
					return err
				}
				if !locked {
					return fmt.Errorf("cage firewall did not lock")
				}
			}
			return nil
		}
		out, inspectErr := dockerOutput(ctx, "inspect", "--format", "{{.State.Status}}", id)
		if inspectErr == nil && strings.TrimSpace(string(out)) == "exited" {
			logs, logErr := dockerOutput(ctx, "logs", "--tail", "8", id)
			if logErr != nil {
				return fmt.Errorf("cage container exited during setup: %w", logErr)
			}
			return fmt.Errorf("cage container exited during setup (image must support the VaultNet entrypoint): %s", strings.TrimSpace(string(logs)))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cage container did not become ready: %w", err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (m *Manager) StopCage(ctx context.Context, cage types.AGYCageConfig) error {
	if cage.RuntimeMode != types.CageModeContainer {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, err := inspectContainer(ctx, cage)
	if err != nil || info == nil {
		return err
	}
	_, err = dockerOutput(ctx, "rm", "-f", info.ID)
	return err
}

func checkFirewall(ctx context.Context, id string) (bool, error) {
	if _, err := dockerOutput(ctx, "exec", "-u", "0:0", id, "/usr/bin/test", "-f", "/run/vaultnet-fw-locked"); err != nil {
		return false, err
	}
	for i, tool := range []string{"/usr/sbin/iptables", "/usr/sbin/ip6tables"} {
		out, err := dockerOutput(ctx, "exec", "-u", "0:0", id, tool, "-S", "OUTPUT")
		if err != nil {
			return false, err
		}
		rules := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(rules) != 3-i || rules[0] != "-P OUTPUT DROP" || rules[1] != "-A OUTPUT -o lo -j ACCEPT" ||
			(i == 0 && (!strings.Contains(rules[2], "/32 -p tcp -m tcp --dport ") || !strings.HasSuffix(rules[2], " -j ACCEPT"))) {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) InspectCage(ctx context.Context, cage types.AGYCageConfig, vaultRT types.VaultRuntime, tz, vaultnetBin string) types.AGYCageStatus {
	st := types.AGYCageStatus{
		CageID: cage.ID, RuntimeMode: cage.RuntimeMode, WrapperPath: nonEmpty(cage.WrapperPath, DefaultWrapperPath(cage.ID)),
		GateState: vaultRT.State, ExitIP: vaultRT.ExitIP, ExitCountry: vaultRT.ExitCountry, Timezone: tz,
	}
	st.WrapperInstalled = m.wrapperCurrent(cage, vaultnetBin)

	if cage.RuntimeMode == types.CageModeNative {
		st.ContainerState = "native-ready"
		if _, err := exec.LookPath(Program(cage)); err != nil {
			st.ContainerState = "missing"
			st.LastError = err.Error()
		}
		return st
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	info, err := inspectContainer(ctx, cage)
	if err != nil || info == nil {
		st.ContainerState = "missing"
		if err != nil {
			st.LastError = err.Error()
		}
		return st
	}
	st.ContainerID = info.ID
	if len(st.ContainerID) > 12 {
		st.ContainerID = st.ContainerID[:12]
	}
	st.ContainerState, st.Running = info.State.Status, info.State.Running
	if st.Running && !info.State.StartedAt.IsZero() {
		st.UptimeSecs = int64(time.Since(info.State.StartedAt).Seconds())
	}
	if st.Running && cage.FirewallLock {
		st.FirewallLocked, err = checkFirewall(ctx, info.ID)
		if err != nil {
			st.LastError = err.Error()
		}
	}
	return st
}

func (m *Manager) VerifyCageExit(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) (ip string, fwLocked bool, directBlocked bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := CheckGate(ctx, vault); err != nil {
		return "", false, false, err
	}
	curl := []string{"curl", "-q", "-fsS", "--max-time", "8", "--noproxy", "", "--proxy"}
	var out []byte
	switch cage.RuntimeMode {
	case types.CageModeNative:
		out, err = exec.CommandContext(ctx, curl[0], append(curl[1:], fmt.Sprintf("socks5h://127.0.0.1:%d", vault.ListenPort), "https://api.ipify.org")...).CombinedOutput()
	case types.CageModeContainer:
		info, inspectErr := inspectContainer(ctx, cage)
		if inspectErr != nil {
			return "", false, false, inspectErr
		}
		if info == nil || !info.State.Running || info.Config.Labels["vaultnet.vault.id"] != vault.ID {
			return "", false, false, fmt.Errorf("cage container is not running on the linked Safebox")
		}
		inside := []string{"exec", "-u", "agent", info.ID}
		out, err = dockerOutput(ctx, append(append(inside, curl...), fmt.Sprintf("socks5h://host.docker.internal:%d", vault.ListenPort), "https://api.ipify.org")...)
		if err == nil && cage.FirewallLock {
			fwLocked, err = checkFirewall(ctx, info.ID)
			if err == nil && fwLocked {
				_, directErr := dockerOutput(ctx, append(inside, "curl", "-q", "-sS", "--max-time", "3", "--noproxy", "*", "https://1.1.1.1/cdn-cgi/trace")...)
				var exitErr *exec.ExitError
				switch {
				case directErr == nil:
				case ctx.Err() != nil:
					err = ctx.Err()
				case errors.As(directErr, &exitErr) && (exitErr.ExitCode() == 7 || exitErr.ExitCode() == 28):
					directBlocked = true
				default:
					err = directErr
				}
			}
		}
	default:
		err = fmt.Errorf("invalid cage runtime mode %q", cage.RuntimeMode)
	}
	if err != nil {
		return "", fwLocked, directBlocked, fmt.Errorf("cage exit check failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	ip = strings.TrimSpace(string(out))
	if net.ParseIP(ip) == nil {
		return "", fwLocked, directBlocked, fmt.Errorf("cage exit check returned an invalid IP")
	}
	return ip, fwLocked, directBlocked, nil
}
