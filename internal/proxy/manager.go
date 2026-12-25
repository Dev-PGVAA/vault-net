package proxy

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// SidecarInstance manages one running sing-box child process.
type SidecarInstance struct {
	ID         string
	ConfigPath string
	PID        int
	StartedAt  time.Time
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	logBuf     *ringBuffer
}

// Manager supervises isolated sing-box sidecar processes (one per active Safebox).
type Manager struct {
	mu        sync.Mutex
	runDir    string
	instances map[string]*SidecarInstance
}

// NewManager creates a sidecar supervisor writing ephemeral configs into runDir.
func NewManager(runDir string) (*Manager, error) {
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("create sing-box run dir: %w", err)
	}
	return &Manager{
		runDir:    runDir,
		instances: make(map[string]*SidecarInstance),
	}, nil
}

// Start launches a sing-box sidecar with the given validated JSON config.
func (m *Manager) Start(ctx context.Context, id string, cfgJSON []byte) (*SidecarInstance, error) {
	bin, err := exec.LookPath("sing-box")
	if err != nil {
		return nil, fmt.Errorf("sing-box не найден в PATH (установите `brew install sing-box`): %w", err)
	}
	if err := ValidateWithSingBox(ctx, cfgJSON); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.instances[id]; ok {
		prev.stop()
		delete(m.instances, id)
	}

	cfgPath := filepath.Join(m.runDir, fmt.Sprintf("singbox-%s.json", id))
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		return nil, fmt.Errorf("write sidecar config: %w", err)
	}

	procCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, bin, "run", "-c", cfgPath)
	logs := newRingBuffer(8192)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start sing-box sidecar: %w", err)
	}

	inst := &SidecarInstance{
		ID:         id,
		ConfigPath: cfgPath,
		PID:        cmd.Process.Pid,
		StartedAt:  time.Now().UTC(),
		cmd:        cmd,
		cancel:     cancel,
		logBuf:     logs,
	}
	m.instances[id] = inst

	go func() {
		_ = cmd.Wait()
		m.mu.Lock()
		if cur, ok := m.instances[id]; ok && cur == inst {
			delete(m.instances, id)
		}
		m.mu.Unlock()
	}()

	return inst, nil
}

// Stop terminates a running sidecar by id.
func (m *Manager) Stop(id string) {
	m.mu.Lock()
	inst, ok := m.instances[id]
	if ok {
		delete(m.instances, id)
	}
	m.mu.Unlock()
	if ok {
		inst.stop()
	}
}

// StopAll cleanly stops every running sing-box sidecar.
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*SidecarInstance, 0, len(m.instances))
	for id, inst := range m.instances {
		all = append(all, inst)
		delete(m.instances, id)
	}
	m.mu.Unlock()
	for _, inst := range all {
		inst.stop()
	}
}

// Status returns PID and recent logs if running.
func (m *Manager) Status(id string) (running bool, pid int, logs string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return false, 0, ""
	}
	return true, inst.PID, inst.logBuf.String()
}

func (i *SidecarInstance) stop() {
	if i.cancel != nil {
		i.cancel()
	}
	if i.cmd != nil && i.cmd.Process != nil {
		_ = i.cmd.Process.Signal(os.Interrupt)
		time.Sleep(150 * time.Millisecond)
		_ = i.cmd.Process.Kill()
	}
	_ = os.Remove(i.ConfigPath)
}

type ringBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newRingBuffer(max int) *ringBuffer {
	return &ringBuffer{max: max}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.Write(p)
	if r.buf.Len() > r.max {
		excess := r.buf.Len() - r.max
		r.buf.Next(excess)
	}
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}
