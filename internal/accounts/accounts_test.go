package accounts

import (
	"path/filepath"
	"testing"
)

func TestNewProfileAndTimezoneSync(t *testing.T) {
	p, err := NewProfile("/tmp/vn", "claude-main", "claude", "vault-1", "Pro account")
	if err != nil {
		t.Fatalf("new profile: %v", err)
	}
	if p.ConfigDir != filepath.Join("/tmp/vn", "accounts", "claude-main") || p.LoginURL != "https://claude.ai/login" {
		t.Fatalf("unexpected profile: %+v", p)
	}
	if _, err := NewProfile("/tmp/vn", "bad name/..", "claude", "vault-1", ""); err == nil {
		t.Fatalf("expected invalid account slug to fail")
	}
	tz, loc := ResolveTimezoneForCountry("LT")
	if tz != "Europe/Vilnius" || loc != "en_US.UTF-8" {
		t.Fatalf("unexpected LT timezone: %s %s", tz, loc)
	}
}
