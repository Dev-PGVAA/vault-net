package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"vaultnet/internal/types"
)

const (
	vaultFileMagic   = "VNETV1"
	keychainService  = "com.vaultnet.masterkey"
	vaultFileName    = "vault.enc"
	fallbackKeyName  = ".vault.key"
)

type persistedVault struct {
	Version int                `json:"version"`
	Entries []types.VaultEntry `json:"entries"`
}

// Store manages host-side encrypted per-profile credentials and TOTP 2FA secrets.
// Credentials stay encrypted on the host (`vault.enc` with XChaCha20-Poly1305) and are
// never mounted inside containers or echoed raw in /api/state or MCP responses.
type Store struct {
	mu          sync.RWMutex
	dataDir     string
	vaultPath   string
	key         []byte
	useKeychain bool
	entries     []types.VaultEntry
}

// Open initializes or loads the encrypted Vault store rooted at dataDir.
func Open(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("vault dataDir is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir vault dataDir: %w", err)
	}
	s := &Store{
		dataDir:     dataDir,
		vaultPath:   filepath.Join(dataDir, vaultFileName),
		useKeychain: shouldUseMacOSKeychain(dataDir),
	}
	key, err := s.loadOrCreateMasterKey()
	if err != nil {
		return nil, err
	}
	s.key = key
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func shouldUseMacOSKeychain(dataDir string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if os.Getenv("VAULTNET_DISABLE_KEYCHAIN") == "1" {
		return false
	}
	cleanDir := filepath.Clean(dataDir)
	tmpDir := filepath.Clean(os.TempDir())
	if strings.HasPrefix(cleanDir, tmpDir) || strings.HasPrefix(cleanDir, "/tmp/") || strings.HasPrefix(cleanDir, "/private/var/folders/") {
		return false
	}
	return true
}

func (s *Store) keychainAccount() string {
	sum := sha256.Sum256([]byte(filepath.Clean(s.dataDir)))
	return "vaultnet-" + hex.EncodeToString(sum[:8])
}

func (s *Store) loadOrCreateMasterKey() ([]byte, error) {
	keyFile := filepath.Join(s.dataDir, fallbackKeyName)

	// 1. Try macOS Keychain first for real user data directories.
	if s.useKeychain {
		if k, ok := readKeychainKey(s.keychainAccount()); ok {
			return k, nil
		}
	}

	// 2. Check existing local 0600 keyfile (migration or non-keychain mode).
	if raw, err := os.ReadFile(keyFile); err == nil {
		dec, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(dec) == chacha20poly1305.KeySize {
			if s.useKeychain {
				_ = writeKeychainKey(s.keychainAccount(), dec)
			}
			return dec, nil
		}
	}

	// 3. Generate a fresh 256-bit master key.
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate vault master key: %w", err)
	}
	if s.useKeychain {
		if err := writeKeychainKey(s.keychainAccount(), key); err == nil {
			return key, nil
		}
	}
	if err := atomicWriteFile(keyFile, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("persist vault keyfile: %w", err)
	}
	return key, nil
}

func readKeychainKey(account string) ([]byte, bool) {
	out, err := exec.Command("security", "find-generic-password", "-s", keychainService, "-a", account, "-w").Output()
	if err != nil {
		return nil, false
	}
	dec, err := hex.DecodeString(strings.TrimSpace(string(out)))
	if err != nil || len(dec) != chacha20poly1305.KeySize {
		return nil, false
	}
	return dec, true
}

func writeKeychainKey(account string, key []byte) error {
	encoded := hex.EncodeToString(key)
	cmd := exec.Command("security", "add-generic-password", "-U", "-s", keychainService, "-a", account, "-w", encoded)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("keychain store: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Store) loadLocked() error {
	raw, err := os.ReadFile(s.vaultPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.entries = nil
			return nil
		}
		return fmt.Errorf("read vault.enc: %w", err)
	}
	minLen := len(vaultFileMagic) + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	if len(raw) < minLen || string(raw[:len(vaultFileMagic)]) != vaultFileMagic {
		return errors.New("corrupt vault.enc header")
	}
	nonce := raw[len(vaultFileMagic) : len(vaultFileMagic)+chacha20poly1305.NonceSizeX]
	ciphertext := raw[len(vaultFileMagic)+chacha20poly1305.NonceSizeX:]

	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(vaultFileMagic))
	if err != nil {
		return fmt.Errorf("decrypt vault.enc: %w", err)
	}
	var pv persistedVault
	if err := json.Unmarshal(plain, &pv); err != nil {
		return fmt.Errorf("decode vault.enc payload: %w", err)
	}
	s.entries = pv.Entries
	return nil
}

func (s *Store) saveLocked() error {
	plain, err := json.Marshal(persistedVault{
		Version: 1,
		Entries: s.entries,
	})
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := aead.Seal(nil, nonce, plain, []byte(vaultFileMagic))
	blob := make([]byte, 0, len(vaultFileMagic)+len(nonce)+len(ct))
	blob = append(blob, []byte(vaultFileMagic)...)
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	return atomicWriteFile(s.vaultPath, blob, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vault-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func toSummary(e types.VaultEntry, now time.Time) types.VaultEntrySummary {
	sum := types.VaultEntrySummary{
		ID:          e.ID,
		CageID:      e.CageID,
		Label:       e.Label,
		URL:         e.URL,
		Username:    e.Username,
		HasPassword: e.Password != "",
		HasTOTP:     e.TOTPSecret != "",
		Notes:       e.Notes,
		CreatedAt:   e.CreatedAt,
		UpdatedAt:   e.UpdatedAt,
	}
	if e.TOTPSecret != "" {
		if code, rem, err := GenerateTOTP(e.TOTPSecret, now); err == nil {
			sum.TOTPCode = code
			sum.TOTPRemainingSecs = rem
		}
	}
	return sum
}

// ListSummaries returns all entries for a cage with live TOTP codes and zero raw secrets.
func (s *Store) ListSummaries(cageID string, now time.Time) []types.VaultEntrySummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make([]types.VaultEntrySummary, 0)
	for _, e := range s.entries {
		if e.CageID == cageID {
			out = append(out, toSummary(e, now))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label)
	})
	return out
}

// CountsByCage returns safe item and 2FA counts per cage for /api/state.
func (s *Store) CountsByCage() map[string]types.VaultCageSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string]types.VaultCageSummary)
	for _, e := range s.entries {
		cur := out[e.CageID]
		cur.ItemCount++
		if e.TOTPSecret != "" {
			cur.TOTPCount++
		}
		out[e.CageID] = cur
	}
	return out
}

// Upsert creates or updates a Vault entry for a cage.
// Accepts raw Base32 TOTP secrets or otpauth://totp/... URIs.
func (s *Store) Upsert(entry types.VaultEntry) (types.VaultEntrySummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry.CageID = strings.TrimSpace(entry.CageID)
	entry.Label = strings.TrimSpace(entry.Label)
	entry.URL = strings.TrimSpace(entry.URL)
	entry.Username = strings.TrimSpace(entry.Username)
	entry.Notes = strings.TrimSpace(entry.Notes)
	if entry.CageID == "" {
		return types.VaultEntrySummary{}, errors.New("cage_id is required")
	}

	if strings.TrimSpace(entry.TOTPSecret) != "" {
		sec, labelHint, userHint, err := ParseOTPAuthInput(entry.TOTPSecret)
		if err != nil {
			return types.VaultEntrySummary{}, err
		}
		entry.TOTPSecret = sec
		if entry.Label == "" && labelHint != "" {
			entry.Label = labelHint
		}
		if entry.Username == "" && userHint != "" {
			entry.Username = userHint
		}
	}
	if entry.Label == "" {
		return types.VaultEntrySummary{}, errors.New("entry label is required")
	}

	now := time.Now().UTC()
	if entry.ID != "" {
		for i := range s.entries {
			if s.entries[i].ID == entry.ID && s.entries[i].CageID == entry.CageID {
				prev := s.entries[i]
				// Keep existing secret fields if omitted during metadata edit.
				if entry.Password == "" {
					entry.Password = prev.Password
				}
				if entry.TOTPSecret == "" {
					entry.TOTPSecret = prev.TOTPSecret
				}
				entry.CreatedAt = prev.CreatedAt
				entry.UpdatedAt = now
				s.entries[i] = entry
				if err := s.saveLocked(); err != nil {
					s.entries[i] = prev
					return types.VaultEntrySummary{}, err
				}
				return toSummary(entry, now), nil
			}
		}
	}

	var idBytes [6]byte
	_, _ = rand.Read(idBytes[:])
	entry.ID = "vlt-" + hex.EncodeToString(idBytes[:])
	entry.CreatedAt = now
	entry.UpdatedAt = now
	s.entries = append(s.entries, entry)
	if err := s.saveLocked(); err != nil {
		s.entries = s.entries[:len(s.entries)-1]
		return types.VaultEntrySummary{}, err
	}
	return toSummary(entry, now), nil
}

// Delete removes one entry belonging to cageID.
func (s *Store) Delete(cageID, entryID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, e := range s.entries {
		if e.CageID == cageID && e.ID == entryID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("vault entry not found")
	}
	prev := append([]types.VaultEntry(nil), s.entries...)
	s.entries = append(s.entries[:idx], s.entries[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		s.entries = prev
		return err
	}
	return nil
}

// DeleteAllForCage removes all entries associated with a deleted cage.
func (s *Store) DeleteAllForCage(cageID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	filtered := make([]types.VaultEntry, 0, len(s.entries))
	removed := false
	for _, e := range s.entries {
		if e.CageID == cageID {
			removed = true
			continue
		}
		filtered = append(filtered, e)
	}
	if !removed {
		return nil
	}
	prev := s.entries
	s.entries = filtered
	if err := s.saveLocked(); err != nil {
		s.entries = prev
		return err
	}
	return nil
}

// RevealSecret returns a single secret field on explicit user request (for 1-click clipboard copy).
func (s *Store) RevealSecret(cageID, entryID, field string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, e := range s.entries {
		if e.CageID == cageID && e.ID == entryID {
			switch field {
			case "password":
				return e.Password, nil
			case "totp_secret":
				return e.TOTPSecret, nil
			case "totp_code":
				if e.TOTPSecret == "" {
					return "", errors.New("entry has no TOTP secret")
				}
				code, _, err := GenerateTOTP(e.TOTPSecret, time.Now().UTC())
				return code, err
			case "username":
				return e.Username, nil
			case "notes":
				return e.Notes, nil
			default:
				return "", fmt.Errorf("unsupported reveal field %q", field)
			}
		}
	}
	return "", errors.New("vault entry not found")
}
