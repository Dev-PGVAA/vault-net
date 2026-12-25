package cages

import (
	"encoding/binary"
	"testing"

	"vaultnet/internal/types"
)

func TestCloneCageConfigRegeneratesIdentity(t *testing.T) {
	mgr := NewManager(t.TempDir())
	src := types.AGYCageConfig{
		ID:              "claude-api",
		Name:            "Claude API",
		FolderID:        "agents",
		VaultID:         "v-de",
		RuntimeMode:     types.CageModeContainer,
		Program:         "claude",
		MachineID:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Hostname:        "cage-claude-api",
		HomeDir:         "/tmp/old-home",
		WrapperPath:     "/tmp/old-wrapper",
		PinnedPorts:     []int{3000, 8080},
		BlockedHosts:    []string{"telemetry.example.com"},
		IdleStopMinutes: 45,
		Projects:        []types.CageProject{{Name: "app", HostPath: "/work/app", GuestPath: "/work/app"}},
		Modules:         &types.CageModules{Agents: true, Browser: true, Vault: true, Device: true},
	}

	cloned := mgr.CloneCageConfig(src, "Claude API", "v-nl", map[string]bool{"claude-api": true})
	if cloned.ID == src.ID || cloned.ID != "claude-api-2" {
		t.Fatalf("expected unique slug claude-api-2, got %q", cloned.ID)
	}
	if cloned.MachineID == src.MachineID || len(cloned.MachineID) != 32 {
		t.Fatalf("expected fresh 32-hex MachineID, got %q", cloned.MachineID)
	}
	if cloned.Hostname == src.Hostname || cloned.HomeDir == src.HomeDir || cloned.WrapperPath == src.WrapperPath {
		t.Fatalf("expected fresh hostname/home/wrapper: %+v", cloned)
	}
	if cloned.VaultID != "v-nl" || cloned.IdleStopMinutes != 45 || len(cloned.PinnedPorts) != 2 || len(cloned.Projects) != 1 {
		t.Fatalf("clone lost expected non-secret settings: %+v", cloned)
	}
}

func TestEncryptedBundleRoundTripAndHardening(t *testing.T) {
	cage := types.AGYCageConfig{
		ID:              "research-1",
		Name:            "Research DE",
		FolderID:        "privacy",
		RuntimeMode:     types.CageModeContainer,
		Program:         "claude",
		HomeDir:         "/Users/secret/home",
		MachineID:       "11112222333344445555666677778888",
		PinnedPorts:     []int{3000},
		IdleStopMinutes: 30,
	}
	vault := &types.VaultConfig{
		CountryCode: "DE",
		Timezone:    "Europe/Berlin",
		Locale:      "de_DE.UTF-8",
		Anchor:      types.ExitAnchor{Policy: types.AnchorCity},
		TLSSplit:    true,
	}

	// Use fast valid KDF params in unit test (8 MiB, time=1, threads=1)
	blob, err := exportEncryptedBundleWithParams(cage, vault, "correct-horse-battery", 1, 8*1024, 1)
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	decoded, err := ImportEncryptedBundle(blob, "correct-horse-battery")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if decoded.Cage.Name != "Research DE" || decoded.Cage.HomeDir != "" || decoded.Cage.MachineID != "" {
		t.Fatalf("unexpected decoded cage (host paths/machine-id must be stripped): %+v", decoded.Cage)
	}
	if decoded.VaultHint == nil || decoded.VaultHint.CountryCode != "DE" || !decoded.VaultHint.TLSSplit {
		t.Fatalf("unexpected vault hint: %+v", decoded.VaultHint)
	}

	// Wrong passphrase must fail
	if _, err := ImportEncryptedBundle(blob, "wrong-passphrase"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}

	// Tampered header (AAD) must fail
	tampered := append([]byte(nil), blob...)
	tampered[15] = 2 // flip threads byte
	if _, err := ImportEncryptedBundle(tampered, "correct-horse-battery"); err == nil {
		t.Fatalf("expected tampered AAD header to fail")
	}

	// Oversized KDF memory parameter (DoS attempt) must be rejected before running Argon2
	dos := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(dos[11:15], 1024*1024) // 1 GiB
	if _, err := ImportEncryptedBundle(dos, "correct-horse-battery"); err == nil {
		t.Fatalf("expected oversized KDF memory to be rejected")
	}
}
