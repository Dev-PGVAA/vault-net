package cages

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"vaultnet/internal/types"
)

const (
	bundleMagic   = "VNETB1"
	bundleVersion = byte(1)

	// Header layout: 6B magic + 1B version + 4B time + 4B memoryKiB + 1B threads + 32B salt + 24B nonce = 72 bytes.
	bundleSaltLen   = 32
	bundleNonceLen  = chacha20poly1305.NonceSizeX // 24
	bundleHeaderLen = 6 + 1 + 4 + 4 + 1 + bundleSaltLen + bundleNonceLen

	defaultArgonTime    uint32 = 3
	defaultArgonMemKiB  uint32 = 64 * 1024 // 64 MiB
	defaultArgonThreads uint8  = 4

	minArgonTime    uint32 = 1
	maxArgonTime    uint32 = 10
	minArgonMemKiB  uint32 = 8 * 1024   // 8 MiB
	maxArgonMemKiB  uint32 = 256 * 1024 // 256 MiB
	minArgonThreads uint8  = 1
	maxArgonThreads uint8  = 8
)

// BundleVaultHint holds non-secret Safebox metadata so imported profiles preserve exit expectations.
type BundleVaultHint struct {
	CountryCode string                 `json:"country_code,omitempty"`
	Timezone    string                 `json:"timezone,omitempty"`
	Locale      string                 `json:"locale,omitempty"`
	Anchor      types.ExitAnchorPolicy `json:"anchor_policy,omitempty"`
	TLSSplit    bool                   `json:"tls_split,omitempty"`
}

// CageBundlePayload is the sanitized profile blueprint serialized inside an encrypted .vaultnet bundle.
// Never includes Vault secrets, proxy passwords/keys, or host-specific home/wrapper paths.
type CageBundlePayload struct {
	Schema     string              `json:"schema"` // vaultnet-bundle/1
	ExportedAt time.Time           `json:"exported_at"`
	Cage       types.AGYCageConfig `json:"cage"`
	VaultHint  *BundleVaultHint    `json:"vault_hint,omitempty"`
}

// CloneCageConfig creates an isolated clone of src with a fresh ID, MachineID, Hostname,
// ContainerName, HomeDir, and WrapperPath. Vault secrets and browser credentials are never copied.
func (m *Manager) CloneCageConfig(src types.AGYCageConfig, newName, newVaultID string, existingIDs map[string]bool) types.AGYCageConfig {
	name := strings.TrimSpace(newName)
	if name == "" {
		name = strings.TrimSpace(src.Name) + " Copy"
	}
	baseSlug := SanitizeSlug(name)
	id := baseSlug
	for i := 2; existingIDs[id]; i++ {
		cand := fmt.Sprintf("%s-%d", baseSlug, i)
		if len(cand) > 32 {
			cand = fmt.Sprintf("%s-%d", baseSlug[:28], i)
		}
		id = cand
	}

	vaultID := strings.TrimSpace(newVaultID)
	if vaultID == "" {
		vaultID = src.VaultID
	}

	var projects []types.CageProject
	if len(src.Projects) > 0 {
		projects = make([]types.CageProject, len(src.Projects))
		for i, p := range src.Projects {
			cp := p
			if len(p.Ignore) > 0 {
				cp.Ignore = append([]string(nil), p.Ignore...)
			}
			projects[i] = cp
		}
	}
	var modules *types.CageModules
	if src.Modules != nil {
		cp := *src.Modules
		modules = &cp
	}

	return types.AGYCageConfig{
		ID:               id,
		Name:             name,
		FolderID:         src.FolderID,
		Pinned:           false,
		ProviderName:     name,
		VaultID:          vaultID,
		RuntimeMode:         src.RuntimeMode,
		Program:             src.Program,
		PreinstallHarnesses: append([]string(nil), src.PreinstallHarnesses...),
		Args:                append([]string(nil), src.Args...),
		LoginArgs:        append([]string(nil), src.LoginArgs...),
		Image:            nonEmpty(src.Image, DefaultImageName),
		ContainerName:    "vaultnet-cage-" + id,
		WorkspaceRoot:    src.WorkspaceRoot,
		Projects:         projects,
		Modules:          modules,
		PinnedPorts:      append([]int(nil), src.PinnedPorts...),
		BlockedHosts:     append([]string(nil), src.BlockedHosts...),
		IdleStopMinutes:  src.IdleStopMinutes,
		HomeDir:          m.NewHomeDir(id),
		MachineID:        RandomMachineID(),
		Hostname:         "cage-" + id,
		WrapperPath:      DefaultWrapperPath(id),
		DisableTelemetry: src.DisableTelemetry,
		FirewallLock:     src.FirewallLock,
		BadgeColor:       src.BadgeColor,
		Notes:            src.Notes,
		CreatedAt:        time.Now().UTC(),
	}
}

// ExportEncryptedBundle encrypts a sanitized Cage profile blueprint using Argon2id + XChaCha20-Poly1305.
// The binary header is bound as AEAD Associated Data (AAD) to prevent parameter tampering.
func ExportEncryptedBundle(cage types.AGYCageConfig, vault *types.VaultConfig, passphrase string) ([]byte, error) {
	return exportEncryptedBundleWithParams(cage, vault, passphrase, defaultArgonTime, defaultArgonMemKiB, defaultArgonThreads)
}

func exportEncryptedBundleWithParams(
	cage types.AGYCageConfig,
	vault *types.VaultConfig,
	passphrase string,
	argonTime, argonMemKiB uint32,
	argonThreads uint8,
) ([]byte, error) {
	if len(passphrase) < 6 {
		return nil, errors.New("passphrase must be at least 6 characters")
	}

	// Sanitize host-local paths & machine identity so imports get clean fresh identities.
	sanitized := cage
	sanitized.HomeDir = ""
	sanitized.WrapperPath = ""
	sanitized.MachineID = ""
	sanitized.ContainerName = ""
	sanitized.VaultID = ""

	payload := CageBundlePayload{
		Schema:     "vaultnet-bundle/1",
		ExportedAt: time.Now().UTC(),
		Cage:       sanitized,
	}
	if vault != nil {
		payload.VaultHint = &BundleVaultHint{
			CountryCode: vault.CountryCode,
			Timezone:    vault.Timezone,
			Locale:      vault.Locale,
			Anchor:      vault.Anchor.Policy,
			TLSSplit:    vault.TLSSplit,
		}
	}

	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, bundleSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, bundleNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	header := make([]byte, 0, bundleHeaderLen)
	header = append(header, []byte(bundleMagic)...)
	header = append(header, bundleVersion)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], argonTime)
	header = append(header, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], argonMemKiB)
	header = append(header, u32[:]...)
	header = append(header, argonThreads)
	header = append(header, salt...)
	header = append(header, nonce...)

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemKiB, argonThreads, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, header)

	out := make([]byte, 0, len(header)+len(ct))
	out = append(out, header...)
	out = append(out, ct...)
	return out, nil
}

// ImportEncryptedBundle validates header & KDF bounds, decrypts a .vaultnet bundle, and returns its payload.
func ImportEncryptedBundle(blob []byte, passphrase string) (CageBundlePayload, error) {
	if len(blob) < bundleHeaderLen+chacha20poly1305.Overhead {
		return CageBundlePayload{}, errors.New("bundle is truncated or invalid")
	}
	if string(blob[:6]) != bundleMagic {
		return CageBundlePayload{}, errors.New("not a valid .vaultnet encrypted bundle")
	}
	if blob[6] != bundleVersion {
		return CageBundlePayload{}, fmt.Errorf("unsupported bundle format version %d", blob[6])
	}

	argonTime := binary.BigEndian.Uint32(blob[7:11])
	argonMemKiB := binary.BigEndian.Uint32(blob[11:15])
	argonThreads := blob[15]
	if argonTime < minArgonTime || argonTime > maxArgonTime ||
		argonMemKiB < minArgonMemKiB || argonMemKiB > maxArgonMemKiB ||
		argonThreads < minArgonThreads || argonThreads > maxArgonThreads {
		return CageBundlePayload{}, errors.New("bundle KDF parameters out of safe bounds")
	}

	header := blob[:bundleHeaderLen]
	salt := blob[16 : 16+bundleSaltLen]
	nonce := blob[16+bundleSaltLen : bundleHeaderLen]
	ciphertext := blob[bundleHeaderLen:]

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemKiB, argonThreads, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return CageBundlePayload{}, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return CageBundlePayload{}, errors.New("decryption failed — wrong passphrase or corrupted bundle")
	}
	var payload CageBundlePayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return CageBundlePayload{}, fmt.Errorf("invalid bundle payload: %w", err)
	}
	if payload.Schema != "vaultnet-bundle/1" {
		return CageBundlePayload{}, fmt.Errorf("unexpected bundle schema %q", payload.Schema)
	}
	return payload, nil
}
