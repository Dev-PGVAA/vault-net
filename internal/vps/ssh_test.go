package vps

import (
	"context"
	"strings"
	"testing"
)

func TestDeployOverSSHRequiresPinnedFingerprint(t *testing.T) {
	_, err := DeployOverSSH(context.Background(), SSHDeployRequest{
		Host: "198.51.100.10",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("expected fingerprint requirement error, got: %v", err)
	}
}

func TestPickBestSANDomain(t *testing.T) {
	got := pickBestSANDomain([]string{"*.example.com", "internal.local", "cdn.corp-site.eu"})
	if got != "cdn.corp-site.eu" {
		t.Fatalf("expected non-wildcard public domain, got %q", got)
	}
}
