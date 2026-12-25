package netguard

import "testing"

func TestGuardBlocksDangerousTargets(t *testing.T) {
	g := New()

	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.5.10",
		"169.254.169.254",
		"100.64.0.1",
		"198.18.0.1",
		"::1",
		"2606:4700:4700::1111",
		"64:ff9b::1.1.1.1",
		"2002:c000:0201::1",
		"2001:0000:4136:e378::1",
		"localhost",
		"foo.localhost",
		"metadata.google.internal",
		"printer.local",
		"router.lan",
	}
	for _, target := range blocked {
		if err := g.CheckHost(target); err == nil {
			t.Errorf("expected %q to be blocked, got nil", target)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"chatgpt.com",
		"api.anthropic.com",
		"antigravity.google",
	}
	for _, target := range allowed {
		if err := g.CheckHost(target); err != nil {
			t.Errorf("expected %q to be allowed, got err: %v", target, err)
		}
	}
}
