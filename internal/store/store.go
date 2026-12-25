package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"vaultnet/internal/types"
)

const currentVersion = 2

// DefaultProxyDomains covers Google/Antigravity, Anthropic/Claude, OpenAI/Codex, Cursor, and key AI tools.
var DefaultProxyDomains = []string{
	// Antigravity & Google AI
	"antigravity.google",
	"antigravity.google.com",
	"antigravity-unleash.goog",
	"jetski-webchannel.googleapis.com",
	"aicode.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"generativelanguage.googleapis.com",
	"google.dev",
	"ai.google.dev",
	"deepmind.google",
	"labs.google",
	"gemini.google",
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"googleusercontent.com",
	"goog",
	"google.ai",
	"withgoogle.com",
	"gvt1.com",
	"gvt2.com",
	"youtube.com",
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"gmail.com",
	"recaptcha.net",
	// Anthropic / Claude
	"claude.ai",
	"anthropic.com",
	"claude.com",
	// OpenAI / ChatGPT / Codex
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	// Cursor / Windsurf / AI Dev
	"cursor.sh",
	"cursor.com",
	"windsurf.com",
	"codeium.com",
	"perplexity.ai",
	"grok.com",
	"x.ai",
	"mistral.ai",
	"openrouter.ai",
	"githubcopilot.com",
	"copilot.microsoft.com",
	"notion.so",
}

// DefaultDirectDomains keeps local Russian services, banks, and marketplaces fast and direct.
var DefaultDirectDomains = []string{
	"ru",
	"su",
	"рф",
	"yandex.ru",
	"ya.ru",
	"vk.com",
	"vk.ru",
	"avito.ru",
	"sberbank.ru",
	"tbank.ru",
	"tinkoff.ru",
	"alfabank.ru",
	"vtb.ru",
	"ozon.ru",
	"wildberries.ru",
	"gosuslugi.ru",
	"mail.ru",
}

// Store persists VaultNet state atomically with 0600 permissions.
type Store struct {
	mu         sync.RWMutex
	path       string
	data       types.AppState
	cachedJSON []byte
}

// DefaultDataDir returns ~/.config/vaultnet (or VAULTNET_HOME if set).
func DefaultDataDir() (string, error) {
	if custom := os.Getenv("VAULTNET_HOME"); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "vaultnet"), nil
}

// Open loads or initializes the state file inside dir.
func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		dir, err = DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	path := filepath.Join(dir, "state.json")
	s := &Store{
		path: path,
		data: defaultState(),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if saveErr := s.saveLocked(); saveErr != nil {
				return nil, saveErr
			}
			return s, nil
		}
		return nil, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	if s.data.Version == 0 {
		s.data.Version = 1
	}
	if s.data.Routing.Mode == "" {
		s.data.Routing = defaultState().Routing
	}
	if len(s.data.Routing.DNS.BootstrapServers) == 0 {
		s.data.Routing.DNS = defaultState().Routing.DNS
		if s.data.Routing.RemoteDoH != "" {
			s.data.Routing.DNS.RemoteDoH = s.data.Routing.RemoteDoH
		}
	}
	if s.data.Routing.DNS.StaticHosts == nil {
		s.data.Routing.DNS.StaticHosts = map[string]string{}
	}
	if s.data.Routing.RulePacks == nil {
		s.data.Routing.RulePacks = defaultState().Routing.RulePacks
	}
	if s.data.Version < currentVersion {
		// One-time v2 upgrade: eliminate macOS split-mode DNS leaks, enable FakeIP so prefer_ipv6
		// actually dials clean IPv6 exits through TUN, and block WebRTC STUN/QUIC leaks by default.
		s.data.Routing.DNS.TunnelDirectQueries = true
		s.data.Routing.DNS.FakeIP = true
		if s.data.Routing.DNS.Strategy == "" {
			s.data.Routing.DNS.Strategy = "prefer_ipv6"
		}
		s.data.Routing.RulePacks["block_quic_stun"] = true
		s.data.Version = currentVersion
		_ = s.saveLocked()
	}
	if s.data.KillSwitch.AnchorName == "" {
		s.data.KillSwitch = defaultState().KillSwitch
	} else if s.data.KillSwitch.AnchorName == "com.vaultnet.ks" {
		// Migrate legacy detached anchor to com.apple/vaultnet.ks so macOS /etc/pf.conf ("com.apple/*") actively evaluates it.
		s.data.KillSwitch.AnchorName = "com.apple/vaultnet.ks"
		s.data.KillSwitch.Enabled = false
		if s.data.KillSwitch.Mode == "" {
			s.data.KillSwitch.Mode = "strict"
		}
		_ = s.saveLocked()
	}
	if s.data.KillSwitch.Mode == "" {
		s.data.KillSwitch.Mode = "strict"
	}
	if s.data.Preferences == nil {
		p := DefaultPreferences()
		s.data.Preferences = &p
	} else {
		NormalizePreferences(s.data.Preferences)
	}
	// Keep single-node TransitNodeIDs synced with ActiveNodeID on startup
	if s.data.Routing.ActiveNodeID != "" && len(s.data.Routing.TransitNodeIDs) <= 1 {
		s.data.Routing.TransitNodeIDs = []string{s.data.Routing.ActiveNodeID}
	}
	if b, mErr := json.Marshal(s.data); mErr == nil {
		s.cachedJSON = b
	}
	return s, nil
}

// DefaultPreferences returns sensible out-of-the-box application preferences.
func DefaultPreferences() types.AppPreferences {
	return types.AppPreferences{
		LaunchAtLogin:      false,
		AutoConnectOnStart: false,
		DisconnectOnQuit:   false,
		AutoArmKillSwitch:  false,
		SyncAppTimezone:    true,
		AutoHealKeys:       true,
		AutoSyncSubs:       true,
		DefaultSubHours:    6,
		ScanTimeoutSec:     7,
		DefaultBenchProbes: 24,
		DefaultBenchSpeed:  true,
		DefaultAnchorPol:   "static",
		DefaultTLSSplit:    true,
		PollIntervalSec:    3,
		DefaultStartTab:    "deck",
	}
}

// NormalizePreferences clamps numeric bounds and fills empty enum fields.
func NormalizePreferences(p *types.AppPreferences) {
	if p == nil {
		return
	}
	if p.DefaultSubHours <= 0 {
		p.DefaultSubHours = 6
	}
	if p.ScanTimeoutSec < 3 || p.ScanTimeoutSec > 30 {
		p.ScanTimeoutSec = 7
	}
	if p.DefaultBenchProbes < 8 || p.DefaultBenchProbes > 64 {
		p.DefaultBenchProbes = 24
	}
	if p.DefaultAnchorPol == "" {
		p.DefaultAnchorPol = "static"
	}
	if p.PollIntervalSec < 1 || p.PollIntervalSec > 30 {
		p.PollIntervalSec = 3
	}
	if p.DefaultStartTab == "" {
		p.DefaultStartTab = "deck"
	}
}

func defaultState() types.AppState {
	prefs := DefaultPreferences()
	return types.AppState{
		Version:     currentVersion,
		Preferences: &prefs,
		Nodes:       []types.ProxyNode{},
		Vaults: []types.VaultConfig{},
		Cages:  []types.AGYCageConfig{},
		Routing: types.RoutingConfig{
			Mode:         types.RoutingSmartSplit,
			TUNInterface: "utun99",
			RemoteDoH:    "1.1.1.1",
			BackupDoHs:   []string{"9.9.9.9"},
			DNS: types.DNSConfig{
				BootstrapServers:    []string{"1.1.1.1", "9.9.9.9", "223.5.5.5"},
				RemoteDoH:           "1.1.1.1",
				BackupDoHs:          []string{"9.9.9.9"},
				Strategy:            "prefer_ipv6",
				TunnelDirectQueries: true,
				FakeIP:              true,
				BlockDoT853:         true,
				BlockedDomains:      []string{},
				StaticHosts:         map[string]string{},
			},
			RulePacks: map[string]bool{
				"ai_caged_apps":      true,
				"google_antigravity": true,
				"anthropic_claude":   true,
				"openai_codex":       true,
				"cursor_dev":         true,
				"ru_direct":          true,
				"block_quic_stun":    true,
			},
			CustomRules:   []types.CustomRouteRule{},
			ProxyDomains:  append([]string(nil), DefaultProxyDomains...),
			DirectDomains: append([]string(nil), DefaultDirectDomains...),
		},
		KillSwitch: types.KillSwitchConfig{
			Enabled:      false,
			Mode:         "strict",
			AnchorName:   "com.apple/vaultnet.ks",
			TUNInterface: "utun99",
			Targets:      []string{"google", "anthropic", "openai"},
			AutoRollback: false,
		},
		LastScans: []types.ScanReport{},
	}
}

// Snapshot returns a deep copy of the current application state.
func (s *Store) Snapshot() types.AppState {
	s.mu.RLock()
	b := s.cachedJSON
	if len(b) == 0 {
		b, _ = json.Marshal(s.data)
	}
	s.mu.RUnlock()
	var cp types.AppState
	_ = json.Unmarshal(b, &cp)
	return cp
}

// Update atomically mutates and persists the state.
func (s *Store) Update(fn func(*types.AppState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.cachedJSON
	if len(b) == 0 {
		var mErr error
		b, mErr = json.Marshal(s.data)
		if mErr != nil {
			return mErr
		}
	}
	var next types.AppState
	if err := json.Unmarshal(b, &next); err != nil {
		return err
	}
	if err := fn(&next); err != nil {
		return err
	}
	previous := s.data
	previousCache := s.cachedJSON
	s.data = next
	if err := s.saveLocked(); err != nil {
		s.data = previous
		s.cachedJSON = previousCache
		return err
	}
	return nil
}

// DataDir returns the directory containing state.json.
func (s *Store) DataDir() string {
	return filepath.Dir(s.path)
}

func (s *Store) saveLocked() error {
	payload, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return fmt.Errorf("write tmp state: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("commit state: %w", err)
	}
	s.cachedJSON = payload
	return nil
}
