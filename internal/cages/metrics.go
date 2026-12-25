package cages

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vaultnet/internal/types"
)

// PortForwardManager binds strict 127.0.0.1 host listeners forwarding into running Docker cages.
type PortForwardManager struct {
	mu       sync.Mutex
	forwards map[string]map[int]*activePortForward // cageID -> guestPort -> forward
}

type activePortForward struct {
	cageID        string
	containerName string
	guestPort     int
	hostPort      int
	ln            net.Listener
	cancel        context.CancelFunc
}

func NewPortForwardManager() *PortForwardManager {
	return &PortForwardManager{
		forwards: make(map[string]map[int]*activePortForward),
	}
}

// Open binds 127.0.0.1:<guestPort> (or an ephemeral loopback port if busy) and forwards to container localhost:<guestPort>.
func (pm *PortForwardManager) Open(cage types.AGYCageConfig, guestPort int) (int, error) {
	if cage.RuntimeMode != types.CageModeContainer {
		return 0, errors.New("port forwarding is only available for container cages")
	}
	if guestPort <= 0 || guestPort > 65535 {
		return 0, errors.New("invalid guest port")
	}
	pm.mu.Lock()
	if existing, ok := pm.forwards[cage.ID][guestPort]; ok {
		pm.mu.Unlock()
		return existing.hostPort, nil
	}
	pm.mu.Unlock()

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", guestPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, fmt.Errorf("bind 127.0.0.1 forward: %w", err)
		}
	}
	hostPort := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	fwd := &activePortForward{
		cageID:        cage.ID,
		containerName: containerName(cage),
		guestPort:     guestPort,
		hostPort:      hostPort,
		ln:            ln,
		cancel:        cancel,
	}

	pm.mu.Lock()
	if pm.forwards[cage.ID] == nil {
		pm.forwards[cage.ID] = make(map[int]*activePortForward)
	}
	pm.forwards[cage.ID][guestPort] = fwd
	pm.mu.Unlock()

	go fwd.serve(ctx)
	return hostPort, nil
}

// Close terminates one active port forward.
func (pm *PortForwardManager) Close(cageID string, guestPort int) {
	pm.mu.Lock()
	var fwd *activePortForward
	if m := pm.forwards[cageID]; m != nil {
		fwd = m[guestPort]
		delete(m, guestPort)
	}
	pm.mu.Unlock()
	if fwd != nil {
		fwd.cancel()
		_ = fwd.ln.Close()
	}
}

// CloseAllForCage tears down all forwards for a stopped cage.
func (pm *PortForwardManager) CloseAllForCage(cageID string) {
	if pm == nil {
		return
	}
	pm.mu.Lock()
	m := pm.forwards[cageID]
	delete(pm.forwards, cageID)
	pm.mu.Unlock()
	for _, fwd := range m {
		fwd.cancel()
		_ = fwd.ln.Close()
	}
}

// CloseAll tears down all active forwards across all cages.
func (pm *PortForwardManager) CloseAll() {
	pm.mu.Lock()
	all := pm.forwards
	pm.forwards = make(map[string]map[int]*activePortForward)
	pm.mu.Unlock()
	for _, m := range all {
		for _, fwd := range m {
			fwd.cancel()
			_ = fwd.ln.Close()
		}
	}
}

// ActiveHostPorts returns a snapshot map of guestPort -> hostPort for one cage.
func (pm *PortForwardManager) ActiveHostPorts(cageID string) map[int]int {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	out := make(map[int]int)
	for gp, fwd := range pm.forwards[cageID] {
		out[gp] = fwd.hostPort
	}
	return out
}

func (f *activePortForward) serve(ctx context.Context) {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.relay(ctx, conn)
	}
}

func (f *activePortForward) relay(ctx context.Context, client net.Conn) {
	defer client.Close()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "-u", "agent", f.containerName,
		"/usr/bin/nc", "127.0.0.1", strconv.Itoa(f.guestPort))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stdin, client)
		_ = stdin.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, stdout)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = cmd.Wait()
}

// CollectMetrics gathers live CPU/RAM/Disk/Ports telemetry for a cage.
func (m *Manager) CollectMetrics(ctx context.Context, cage types.AGYCageConfig, status types.AGYCageStatus, forwards map[int]int) types.CageMetrics {
	metrics := types.CageMetrics{
		CageID:        cage.ID,
		Running:       status.Running || cage.RuntimeMode == types.CageModeNative,
		CPUCores:      runtime.NumCPU(),
		DiskUsedBytes: dirDiskBytes(m.HomeDir(cage)),
		UptimeSecs:    status.UptimeSecs,
		MeasuredAt:    time.Now().UTC(),
	}

	pinnedSet := make(map[int]bool, len(cage.PinnedPorts))
	for _, p := range cage.PinnedPorts {
		pinnedSet[p] = true
	}

	if cage.RuntimeMode != types.CageModeContainer || !status.Running {
		metrics.Running = false
		return metrics
	}

	cCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	// 1. Live container CPU / RAM / PIDs via docker stats --no-stream
	if out, err := dockerOutput(cCtx, "stats", "--no-stream", "--format", "{{json .}}", "--", containerName(cage)); err == nil {
		var row struct {
			CPUPerc  string `json:"CPUPerc"`
			MemUsage string `json:"MemUsage"`
			PIDs     string `json:"PIDs"`
		}
		if json.Unmarshal(out, &row) == nil {
			metrics.CPUPercent = parsePercent(row.CPUPerc)
			metrics.MemUsedBytes, metrics.MemLimitBytes = parseMemUsagePair(row.MemUsage)
			metrics.PIDs, _ = strconv.Atoi(strings.TrimSpace(row.PIDs))
		}
	}

	// 2. Detect listening TCP ports inside container via /proc/net/tcp & /proc/net/tcp6
	detected := detectContainerPorts(cCtx, containerName(cage))
	byPort := make(map[int]types.CagePort)
	for _, gp := range detected {
		byPort[gp] = types.CagePort{
			GuestPort: gp,
			HostPort:  forwards[gp],
			Listening: true,
			Pinned:    pinnedSet[gp],
		}
	}
	for gp, hp := range forwards {
		if _, ok := byPort[gp]; !ok {
			byPort[gp] = types.CagePort{
				GuestPort: gp,
				HostPort:  hp,
				Listening: false,
				Pinned:    pinnedSet[gp],
			}
		}
	}
	for _, cp := range byPort {
		metrics.Ports = append(metrics.Ports, cp)
	}
	sort.Slice(metrics.Ports, func(i, j int) bool {
		return metrics.Ports[i].GuestPort < metrics.Ports[j].GuestPort
	})
	return metrics
}

func detectContainerPorts(ctx context.Context, cname string) []int {
	const script = `cat /proc/net/tcp /proc/net/tcp6 2>/dev/null`
	out, err := dockerOutput(ctx, "exec", "-u", "agent", cname, "/bin/sh", "-c", script)
	if err != nil {
		return nil
	}
	seen := make(map[int]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		_, hexPort, ok := strings.Cut(fields[1], ":")
		if !ok || len(hexPort) != 4 {
			continue
		}
		b, err := hex.DecodeString(hexPort)
		if err != nil || len(b) != 2 {
			continue
		}
		port := int(b[0])<<8 | int(b[1])
		if port > 0 && port < 65536 {
			seen[port] = struct{}{}
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

type diskSizeEntry struct {
	bytes     int64
	expiresAt time.Time
}

var (
	diskSizeMu    sync.Mutex
	diskSizeCache = make(map[string]diskSizeEntry)
)

func dirDiskBytes(root string) int64 {
	if root == "" {
		return 0
	}
	now := time.Now()
	diskSizeMu.Lock()
	if ent, ok := diskSizeCache[root]; ok && now.Before(ent.expiresAt) {
		diskSizeMu.Unlock()
		return ent.bytes
	}
	diskSizeMu.Unlock()

	var total int64
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, statErr := d.Info(); statErr == nil {
			total += info.Size()
		}
		return nil
	})

	diskSizeMu.Lock()
	diskSizeCache[root] = diskSizeEntry{bytes: total, expiresAt: now.Add(30 * time.Second)}
	diskSizeMu.Unlock()
	return total
}

func parsePercent(raw string) float64 {
	clean := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	v, _ := strconv.ParseFloat(clean, 64)
	return v
}

func parseMemUsagePair(raw string) (int64, int64) {
	left, right, ok := strings.Cut(raw, "/")
	if !ok {
		return parseHumanBytes(raw), 0
	}
	return parseHumanBytes(left), parseHumanBytes(right)
}

func parseHumanBytes(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	units := []struct {
		suffix string
		mult   float64
	}{
		{"TiB", 1024 * 1024 * 1024 * 1024},
		{"GiB", 1024 * 1024 * 1024},
		{"MiB", 1024 * 1024},
		{"KiB", 1024},
		{"TB", 1e12},
		{"GB", 1e9},
		{"MB", 1e6},
		{"kB", 1e3},
		{"KB", 1e3},
		{"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			num := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			v, err := strconv.ParseFloat(num, 64)
			if err == nil {
				return int64(v * u.mult)
			}
		}
	}
	v, _ := strconv.ParseFloat(s, 64)
	return int64(v)
}
