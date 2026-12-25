package cages

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/user"
	"strings"
	"time"

	"vaultnet/internal/types"
)

const guestProbeScript = `
kv() { printf '%s\t%s\n' "$1" "$2"; }
kv hostname "$(hostname 2>/dev/null || true)"
kv user "$(id -un 2>/dev/null || true)"
kv home "$HOME"
kv kernel "$(uname -r 2>/dev/null || true)"
kv arch "$(uname -m 2>/dev/null || true)"
kv os "$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -s)"
kv timezone "$(readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||' || echo "$TZ")"
kv lang "${LANG:-}"
kv machine_id "$(cat /etc/machine-id 2>/dev/null || true)"
kv ipv4 "$(ip -4 -o addr 2>/dev/null | awk '$2!="lo"{print $4}' | tr '\n' ' ')"
kv ipv6_count "$(ip -6 -o addr 2>/dev/null | grep -cv ' ::1/' || echo 0)"
kv resolver "$(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
kv fw_locked "$(test -f /run/vaultnet-fw-locked && echo yes || echo no)"
echo '--- dump'
env
cat /etc/hosts /etc/resolv.conf 2>/dev/null || true
`

// RunIsolationProbe inspects guest facts inside a cage and compares them strictly on the host
// against host markers (hostname, username, local NIC IPs) so host values never enter the guest.
func (m *Manager) RunIsolationProbe(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig) (types.ProbeReport, error) {
	report := types.ProbeReport{
		CageID:    cage.ID,
		Facts:     make(map[string]string),
		CheckedAt: time.Now().UTC(),
	}

	markers := collectHostMarkers()
	report.MarkersChecked = len(markers)

	if cage.RuntimeMode == types.CageModeNative {
		env := cageEnv(m.HomeDir(cage), vault, os.Getenv("PATH"), "xterm-256color")
		report.Facts["mode"] = "native"
		report.Facts["home"] = m.HomeDir(cage)
		report.Facts["timezone"] = nonEmpty(vault.Timezone, "UTC")
		report.Facts["locale"] = nonEmpty(vault.Locale, "en_US.UTF-8")
		report.Facts["proxy_port"] = fmt.Sprintf("127.0.0.1:%d", vault.ListenPort)
		report.Facts["env_vars"] = fmt.Sprintf("%d sanitized vars", len(env))
		report.Findings = append(report.Findings, types.ProbeFinding{
			Kind:   "native_shared_os",
			Detail: "Native mode shares the macOS kernel and host network stack; switch to Docker container mode for full filesystem and iptables isolation.",
		})
		report.OK = false
		return report, nil
	}

	cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, err := inspectContainer(cCtx, cage)
	if err != nil {
		return report, err
	}
	if info == nil || !info.State.Running {
		return report, fmt.Errorf("cage container is not running")
	}

	env := rewriteEnvLoopback(cageEnv("/home/agent", vault, containerPath, "xterm-256color"))
	args := []string{"exec", "-u", "agent", info.ID, "/usr/bin/env", "-i"}
	args = append(args, env...)
	args = append(args, "/bin/sh", "-c", guestProbeScript)
	out, err := dockerOutput(cCtx, args...)
	if err != nil {
		return report, fmt.Errorf("run isolation probe: %w", err)
	}

	raw := string(out)
	factsPart, _ := raw, ""
	if idx := strings.Index(raw, "--- dump"); idx >= 0 {
		factsPart = raw[:idx]
	}
	for _, line := range strings.Split(factsPart, "\n") {
		k, v, ok := strings.Cut(line, "\t")
		if ok && strings.TrimSpace(k) != "" {
			report.Facts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	// Host-side comparison only: check if any host marker leaked into guest facts/dump
	lowerRaw := strings.ToLower(raw)
	for _, mk := range markers {
		if len(mk.value) < 3 {
			continue
		}
		// Ignore workspace path match when user intentionally mounted a path containing username
		if mk.kind == "host_user" && cage.WorkspaceRoot != "" && strings.Contains(strings.ToLower(cage.WorkspaceRoot), strings.ToLower(mk.value)) {
			continue
		}
		if strings.Contains(lowerRaw, strings.ToLower(mk.value)) {
			report.Findings = append(report.Findings, types.ProbeFinding{
				Kind:   mk.kind,
				Detail: fmt.Sprintf("Host %s value appeared inside guest inspection output.", mk.label),
			})
		}
	}

	if cage.FirewallLock && report.Facts["fw_locked"] != "yes" {
		report.Findings = append(report.Findings, types.ProbeFinding{
			Kind:   "firewall_unlocked",
			Detail: "Container firewall lock marker (/run/vaultnet-fw-locked) was not present.",
		})
	}
	if report.Facts["user"] == "root" {
		report.Findings = append(report.Findings, types.ProbeFinding{
			Kind:   "running_as_root",
			Detail: "Guest probe executed as root instead of unprivileged agent user.",
		})
	}
	if ipv6 := report.Facts["ipv6_count"]; ipv6 != "" && ipv6 != "0" {
		report.Findings = append(report.Findings, types.ProbeFinding{
			Kind:   "ipv6_present",
			Detail: fmt.Sprintf("Guest reports %s non-loopback IPv6 interface address(es).", ipv6),
		})
	}

	report.OK = len(report.Findings) == 0
	return report, nil
}

type hostMarker struct {
	kind  string
	label string
	value string
}

func collectHostMarkers() []hostMarker {
	var out []hostMarker
	if h, err := os.Hostname(); err == nil && h != "" {
		out = append(out, hostMarker{"host_name", "hostname", h})
		if short, _, ok := strings.Cut(h, "."); ok && short != "" && short != h {
			out = append(out, hostMarker{"host_name", "short hostname", short})
		}
	}
	if u, err := user.Current(); err == nil && u.Username != "" && u.Username != "agent" && u.Username != "root" {
		out = append(out, hostMarker{"host_user", "username", u.Username})
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					out = append(out, hostMarker{"host_ip", "local IP " + iface.Name, v4.String()})
				}
			}
		}
	}
	return out
}
