package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vaultnet/internal/types"
)

var slugRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,32}$`)

// DefaultLoginURL returns the official sign-in page for a provider inside its isolated Safebox browser.
func DefaultLoginURL(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude", "anthropic":
		return "https://claude.ai/login"
	case "antigravity", "google", "gemini":
		return "https://antigravity.google"
	case "openai", "chatgpt":
		return "https://chatgpt.com"
	case "cursor":
		return "https://cursor.com"
	default:
		return "https://claude.ai"
	}
}

// NewProfile validates inputs and builds an AccountProfile with isolated CLI config directory.
func NewProfile(dataDir, name, provider, vaultID, notes string) (types.AccountProfile, error) {
	slug := strings.TrimSpace(name)
	if !slugRe.MatchString(slug) {
		return types.AccountProfile{}, fmt.Errorf("account name %q must be 2-32 chars (letters, digits, ., _, -)", name)
	}
	if strings.TrimSpace(vaultID) == "" {
		return types.AccountProfile{}, fmt.Errorf("vault_id is required")
	}
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" {
		prov = "claude"
	}
	id := "acct-" + randHex(4)
	return types.AccountProfile{
		ID:        id,
		Name:      slug,
		Provider:  prov,
		VaultID:   vaultID,
		ConfigDir: filepath.Join(dataDir, "accounts", slug),
		LoginURL:  DefaultLoginURL(prov),
		Notes:     strings.TrimSpace(notes),
		CreatedAt: time.Now().UTC(),
	}, nil
}

// ResolveTimezoneForCountry maps an ISO 3166-1 alpha-2 country code to a matching IANA timezone and locale.
func ResolveTimezoneForCountry(countryCode string) (tz, locale string) {
	switch strings.ToUpper(strings.TrimSpace(countryCode)) {
	case "US":
		return "America/New_York", "en_US.UTF-8"
	case "CA":
		return "America/Toronto", "en_CA.UTF-8"
	case "GB", "UK":
		return "Europe/London", "en_GB.UTF-8"
	case "NL":
		return "Europe/Amsterdam", "en_US.UTF-8"
	case "DE":
		return "Europe/Berlin", "en_US.UTF-8"
	case "LT":
		return "Europe/Vilnius", "en_US.UTF-8"
	case "LV":
		return "Europe/Riga", "en_US.UTF-8"
	case "EE":
		return "Europe/Tallinn", "en_US.UTF-8"
	case "FI":
		return "Europe/Helsinki", "en_US.UTF-8"
	case "SE":
		return "Europe/Stockholm", "en_US.UTF-8"
	case "FR":
		return "Europe/Paris", "en_US.UTF-8"
	case "PL":
		return "Europe/Warsaw", "en_US.UTF-8"
	case "CH":
		return "Europe/Zurich", "en_US.UTF-8"
	case "JP":
		return "Asia/Tokyo", "en_US.UTF-8"
	case "SG":
		return "Asia/Singapore", "en_US.UTF-8"
	default:
		return "UTC", "en_US.UTF-8"
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
