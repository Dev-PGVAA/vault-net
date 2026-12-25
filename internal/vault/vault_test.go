package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultnet/internal/types"
)

func TestGenerateTOTP_RFC6238Vectors(t *testing.T) {
	// RFC 6238 SHA-1 test seed "12345678901234567890" encoded in Base32
	seed := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		unix int64
		want string
		rem  int
	}{
		{59, "287082", 1},          // RFC 6238 8-digit 94287082 -> 6-digit 287082
		{1111111109, "081804", 1},  // RFC 6238 8-digit 07081804 -> 6-digit 081804
		{1111111111, "050471", 29}, // RFC 6238 8-digit 14050471 -> 6-digit 050471
		{1234567890, "005924", 30}, // RFC 6238 8-digit 89005924 -> 6-digit 005924
	}
	for _, tc := range cases {
		code, rem, err := GenerateTOTP(seed, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("GenerateTOTP(%d): %v", tc.unix, err)
		}
		if code != tc.want || rem != tc.rem {
			t.Fatalf("unix=%d got (%q, %d), want (%q, %d)", tc.unix, code, rem, tc.want, tc.rem)
		}
	}
}

func TestParseOTPAuthURI(t *testing.T) {
	uri := "otpauth://totp/Anthropic:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Anthropic"
	sec, label, user, err := ParseOTPAuthInput(uri)
	if err != nil {
		t.Fatalf("ParseOTPAuthInput failed: %v", err)
	}
	if sec != "JBSWY3DPEHPK3PXP" || label != "Anthropic" || user != "user@example.com" {
		t.Fatalf("unexpected parse result: sec=%q label=%q user=%q", sec, label, user)
	}
}

func TestVaultStore_EncryptedPersistenceAndRedaction(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	const secretPassword = "super-secret-password-9988"
	const secretSeed = "JBSWY3DPEHPK3PXP"
	sum, err := st.Upsert(types.VaultEntry{
		CageID:     "claude-api",
		Label:      "Anthropic Console",
		URL:        "https://console.anthropic.com",
		Username:   "dev@example.com",
		Password:   secretPassword,
		TOTPSecret: "otpauth://totp/Anthropic:dev@example.com?secret=" + secretSeed + "&issuer=Anthropic",
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if !sum.HasPassword || !sum.HasTOTP || len(sum.TOTPCode) != 6 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Summary JSON must never contain the raw password or raw TOTP seed.
	rawSumJSON, _ := json.Marshal(sum)
	if strings.Contains(string(rawSumJSON), secretPassword) || strings.Contains(string(rawSumJSON), secretSeed) {
		t.Fatalf("summary leaked secrets: %s", string(rawSumJSON))
	}

	// vault.enc on disk must be encrypted and must not contain plaintext secrets.
	diskBytes, err := os.ReadFile(filepath.Join(dir, vaultFileName))
	if err != nil {
		t.Fatalf("read vault.enc: %v", err)
	}
	if bytes.Contains(diskBytes, []byte(secretPassword)) || bytes.Contains(diskBytes, []byte(secretSeed)) {
		t.Fatalf("vault.enc stored plaintext secrets!")
	}

	// Re-open from disk and verify counts + reveal.
	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	counts := st2.CountsByCage()
	if counts["claude-api"].ItemCount != 1 || counts["claude-api"].TOTPCount != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	pw, err := st2.RevealSecret("claude-api", sum.ID, "password")
	if err != nil || pw != secretPassword {
		t.Fatalf("RevealSecret password: got %q err=%v", pw, err)
	}
	if err := st2.Delete("claude-api", sum.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(st2.ListSummaries("claude-api", time.Now())) != 0 {
		t.Fatalf("expected empty list after delete")
	}
}
