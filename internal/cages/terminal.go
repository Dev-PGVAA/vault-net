package cages

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/creack/pty"

	"vaultnet/internal/launcher"
	"vaultnet/internal/types"
)

const (
	maxTerminalSessions    = 24
	terminalHistoryMaxByte = 64 * 1024
	terminalMaxInputBytes  = 16 * 1024
)

var httpsURLPattern = regexp.MustCompile(`https://[^\s<>"'` + "`" + `\x00-\x1f\x7f]+`)

// TerminalEvent is pushed over SSE to attached web/WKWebView terminals.
type TerminalEvent struct {
	Type     string `json:"type"` // output | link | exit
	Data     string `json:"data,omitempty"`
	URL      string `json:"url,omitempty"`
	Host     string `json:"host,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// TerminalSession manages one live PTY attached to a Cage shell or login command.
type TerminalSession struct {
	ID     string
	CageID string
	Mode   string // shell | login
	Cwd    string

	mu        sync.Mutex
	ptmx      *os.File
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	history   []byte
	lastLink  string
	lastHost  string
	done      bool
	exitCode  int
	exitErr   string
	subs      map[chan TerminalEvent]struct{}
	createdAt time.Time
}

// TerminalManager owns all live interactive PTY sessions for VaultNet cages.
type TerminalManager struct {
	mu       sync.Mutex
	sessions map[string]*TerminalSession
}

func NewTerminalManager() *TerminalManager {
	return &TerminalManager{
		sessions: make(map[string]*TerminalSession),
	}
}

// Start creates and starts a PTY session for a cage (mode: "shell" or "login").
func (tm *TerminalManager) Start(
	mgr *Manager,
	cage types.AGYCageConfig,
	vault types.VaultConfig,
	mode, cwd string,
	cols, rows uint16,
) (*TerminalSession, error) {
	if mode != "login" {
		mode = "shell"
	}
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 28
	}

	ctx, cancel := context.WithCancel(context.Background())
	var cmd *exec.Cmd
	var err error
	if mode == "login" {
		cmd, err = mgr.Command(ctx, cage, vault, true, true, nil)
		if err != nil {
			cancel()
			return nil, err
		}
	} else {
		cmd, err = mgr.ShellCommand(ctx, cage, vault, cwd)
		if err != nil {
			cancel()
			return nil, err
		}
	}

	if cage.RuntimeMode == types.CageModeNative {
		cmd.Env = replaceOrAppendEnv(cmd.Env, "TERM", "xterm-256color")
		if cwd != "" {
			if st, statErr := os.Stat(cwd); statErr == nil && st.IsDir() {
				cmd.Dir = cwd
			}
		}
	}

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("start pty: %w", err)
	}

	var b [16]byte
	_, _ = rand.Read(b[:])
	sid := hex.EncodeToString(b[:])

	sess := &TerminalSession{
		ID:        sid,
		CageID:    cage.ID,
		Mode:      mode,
		Cwd:       cwd,
		ptmx:      ptmx,
		cmd:       cmd,
		cancel:    cancel,
		subs:      make(map[chan TerminalEvent]struct{}),
		createdAt: time.Now().UTC(),
	}

	tm.mu.Lock()
	// Prune finished sessions if approaching cap
	if len(tm.sessions) >= maxTerminalSessions {
		for k, s := range tm.sessions {
			s.mu.Lock()
			finished := s.done
			s.mu.Unlock()
			if finished {
				delete(tm.sessions, k)
			}
		}
	}
	if len(tm.sessions) >= maxTerminalSessions {
		tm.mu.Unlock()
		_ = ptmx.Close()
		cancel()
		go func() { _ = cmd.Wait() }()
		return nil, errors.New("too many open terminal sessions; close an existing tab first")
	}
	tm.sessions[sid] = sess
	tm.mu.Unlock()

	go sess.pump(func() {
		time.AfterFunc(2*time.Minute, func() {
			tm.mu.Lock()
			if cur, ok := tm.sessions[sid]; ok && cur == sess {
				delete(tm.sessions, sid)
			}
			tm.mu.Unlock()
		})
	})

	return sess, nil
}

func (tm *TerminalManager) Get(cageID, sessionID string) (*TerminalSession, bool) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	s, ok := tm.sessions[sessionID]
	if !ok || (cageID != "" && s.CageID != cageID) {
		return nil, false
	}
	return s, true
}

func (tm *TerminalManager) CloseSession(cageID, sessionID string) {
	tm.mu.Lock()
	s, ok := tm.sessions[sessionID]
	if ok && (cageID == "" || s.CageID == cageID) {
		delete(tm.sessions, sessionID)
	} else {
		s = nil
	}
	tm.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (tm *TerminalManager) CloseAllForCage(cageID string) {
	tm.mu.Lock()
	var victims []*TerminalSession
	for k, s := range tm.sessions {
		if s.CageID == cageID {
			victims = append(victims, s)
			delete(tm.sessions, k)
		}
	}
	tm.mu.Unlock()
	for _, s := range victims {
		s.Close()
	}
}

func (tm *TerminalManager) CloseAll() {
	tm.mu.Lock()
	victims := make([]*TerminalSession, 0, len(tm.sessions))
	for k, s := range tm.sessions {
		victims = append(victims, s)
		delete(tm.sessions, k)
	}
	tm.mu.Unlock()
	for _, s := range victims {
		s.Close()
	}
}

func (s *TerminalSession) pump(onExit func()) {
	defer onExit()
	buf := make([]byte, 4096)
	var pendingUTF8 []byte
	var lineTail string
	for {
		n, err := s.ptmx.Read(buf)
		if n > 0 {
			raw := make([]byte, len(pendingUTF8)+n)
			copy(raw, pendingUTF8)
			copy(raw[len(pendingUTF8):], buf[:n])
			emit, rem := splitCompleteUTF8(raw)
			pendingUTF8 = rem
			if len(emit) > 0 {
				s.appendAndEmit(emit, &lineTail)
			}
		}
		if err != nil {
			if len(pendingUTF8) > 0 {
				s.appendAndEmit(pendingUTF8, &lineTail)
				pendingUTF8 = nil
			}
			break
		}
	}
	waitErr := s.cmd.Wait()
	code := 0
	errMsg := ""
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else if !errors.Is(waitErr, context.Canceled) {
			code = 1
			errMsg = waitErr.Error()
		}
	}
	s.mu.Lock()
	s.done = true
	s.exitCode = code
	s.exitErr = errMsg
	if s.ptmx != nil {
		_ = s.ptmx.Close()
	}
	ev := TerminalEvent{Type: "exit", ExitCode: code, Error: errMsg}
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	s.mu.Unlock()
}

func (s *TerminalSession) appendAndEmit(chunk []byte, lineTail *string) {
	text := string(chunk)
	combined := *lineTail + stripBasicANSI(text)
	if len(combined) > 4096 {
		combined = combined[len(combined)-4096:]
	}
	*lineTail = combined

	var detectedURL, detectedHost string
	for _, m := range httpsURLPattern.FindAllString(combined, -1) {
		clean := strings.TrimRight(m, ".,;!?)]}")
		if u, err := ValidateHTTPSURL(clean); err == nil {
			detectedURL = u.String()
			detectedHost = u.Host
		}
	}

	s.mu.Lock()
	s.history = append(s.history, chunk...)
	if len(s.history) > terminalHistoryMaxByte {
		s.history = append([]byte(nil), s.history[len(s.history)-terminalHistoryMaxByte:]...)
	}
	outEv := TerminalEvent{Type: "output", Data: text}
	var linkEv *TerminalEvent
	if detectedURL != "" && detectedURL != s.lastLink {
		s.lastLink = detectedURL
		s.lastHost = detectedHost
		linkEv = &TerminalEvent{Type: "link", URL: detectedURL, Host: detectedHost}
	}
	for ch := range s.subs {
		select {
		case ch <- outEv:
		default:
		}
		if linkEv != nil {
			select {
			case ch <- *linkEv:
			default:
			}
		}
	}
	s.mu.Unlock()
}

// Subscribe returns initial snapshot events plus a live channel and unsubscribe callback.
func (s *TerminalSession) Subscribe() ([]TerminalEvent, chan TerminalEvent, func()) {
	ch := make(chan TerminalEvent, 64)
	s.mu.Lock()
	var init []TerminalEvent
	if len(s.history) > 0 {
		init = append(init, TerminalEvent{Type: "output", Data: string(s.history)})
	}
	if s.lastLink != "" {
		init = append(init, TerminalEvent{Type: "link", URL: s.lastLink, Host: s.lastHost})
	}
	if s.done {
		init = append(init, TerminalEvent{Type: "exit", ExitCode: s.exitCode, Error: s.exitErr})
	} else {
		s.subs[ch] = struct{}{}
	}
	s.mu.Unlock()
	unsub := func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
	return init, ch, unsub
}

func (s *TerminalSession) WriteInput(data string) error {
	if len(data) > terminalMaxInputBytes {
		return errors.New("input chunk too large")
	}
	s.mu.Lock()
	if s.done || s.ptmx == nil {
		s.mu.Unlock()
		return errors.New("terminal session has already ended")
	}
	f := s.ptmx
	s.mu.Unlock()
	_, err := io.WriteString(f, data)
	return err
}

func (s *TerminalSession) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	s.mu.Lock()
	if s.done || s.ptmx == nil {
		s.mu.Unlock()
		return nil
	}
	f := s.ptmx
	s.mu.Unlock()
	return pty.Setsize(f, &pty.Winsize{Cols: cols, Rows: rows})
}

func (s *TerminalSession) Close() {
	s.mu.Lock()
	cancel := s.cancel
	f := s.ptmx
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if f != nil {
		_ = f.Close()
	}
}

// ShellCommand builds an interactive shell command inside the Cage (Docker bash or sanitized Native shell).
func (m *Manager) ShellCommand(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig, cwd string) (*exec.Cmd, error) {
	if cage.VaultID != vault.ID || cage.VaultID == "" {
		return nil, errors.New("cage needs a linked Safebox")
	}
	if err := CheckGate(ctx, vault); err != nil {
		return nil, err
	}
	if cage.RuntimeMode == types.CageModeNative {
		if err := m.prepareHome(cage); err != nil {
			return nil, err
		}
		shell := os.Getenv("SHELL")
		if shell == "" {
			if runtime.GOOS == "darwin" {
				shell = "/bin/zsh"
			} else {
				shell = "/bin/bash"
			}
		}
		cmd := exec.CommandContext(ctx, shell, "-i")
		cmd.Env = cageEnv(m.HomeDir(cage), vault, os.Getenv("PATH"), "xterm-256color")
		return cmd, nil
	}

	// Container mode: ensure container is running (without requiring the primary binary to be pre-installed,
	// so users can also install CLI harnesses right from the embedded terminal!)
	info, err := inspectContainer(ctx, cage)
	if err != nil {
		return nil, err
	}
	var containerID string
	if info != nil && info.State.Running {
		containerID = info.ID
	} else {
		containerID, err = m.StartCageForShell(ctx, cage, vault)
		if err != nil {
			return nil, err
		}
	}

	env := rewriteEnvLoopback(cageEnv("/home/agent", vault, containerPath, "xterm-256color"))
	args := []string{"exec", "-i", "-t", "-u", "agent"}
	targetDir := cwd
	if targetDir == "" {
		targetDir = cage.WorkspaceRoot
	}
	if targetDir != "" && cage.WorkspaceRoot != "" && pathWithin(cage.WorkspaceRoot, targetDir) {
		args = append(args, "-w", targetDir)
	} else {
		args = append(args, "-w", "/home/agent")
	}
	args = append(args, containerID, "/usr/bin/env", "-i")
	args = append(args, env...)
	args = append(args, "/bin/bash", "-l")
	return exec.CommandContext(ctx, "docker", args...), nil
}

// ValidateHTTPSURL strictly permits only clean https:// URLs without credentials or control bytes.
func ValidateHTTPSURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 8192 || strings.ContainsRune(raw, '\\') ||
		strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return nil, errors.New("enter a valid HTTPS URL")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("enter a valid HTTPS URL")
	}
	return u, nil
}

// OpenURLInCageBrowser opens a verified HTTPS OAuth/login link strictly inside the cage's
// isolated Chromium profile routed through its linked armed Safebox.
func (m *Manager) OpenURLInCageBrowser(ctx context.Context, cage types.AGYCageConfig, vault types.VaultConfig, rawURL string) error {
	target, err := ValidateHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	if err := CheckGate(ctx, vault); err != nil {
		return errors.New("linked Safebox gate is closed")
	}
	browsers := launcher.DetectBrowsers()
	if len(browsers) == 0 {
		return errors.New("install a Chromium browser (Chrome, Brave, Arc, Edge) to open cage login links")
	}
	isolatedVault := vault
	isolatedVault.ProfileDir = filepath.Join(m.HomeDir(cage), "browser-profile")
	if err := os.MkdirAll(isolatedVault.ProfileDir, 0o700); err != nil {
		return err
	}
	args := append(launcher.BuildBrowserArgs(isolatedVault, ""), "--proxy-bypass-list=<-loopback>", "--", target.String())
	cmd := exec.Command(browsers[0].Path, args...)
	cmd.Env = launcher.BuildVaultEnv(os.Environ(), isolatedVault, "")
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch isolated browser: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)

// splitCompleteUTF8 separates any incomplete trailing multi-byte UTF-8 sequence (1..3 bytes)
// so Cyrillic or box-drawing runes split across PTY read boundaries are not garbled.
func splitCompleteUTF8(b []byte) (complete, remainder []byte) {
	if len(b) == 0 || utf8.Valid(b) {
		return b, nil
	}
	check := min(len(b), utf8.UTFMax-1)
	for i := 1; i <= check; i++ {
		tail := b[len(b)-i:]
		if utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				rem := make([]byte, len(tail))
				copy(rem, tail)
				return b[:len(b)-i], rem
			}
			break
		}
	}
	return b, nil
}

func stripBasicANSI(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

func replaceOrAppendEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			out = append(out, prefix+val)
			replaced = true
		} else {
			out = append(out, e)
		}
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}
