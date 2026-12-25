package launcher

import (
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestBuildVaultEnvStripsHostProxyAndSetsOAuthHook(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"HTTP_PROXY=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://127.0.0.1:7890",
		"TZ=Europe/Moscow",
	}
	v := types.VaultConfig{
		ID:         "vault-us",
		Name:       "AI Work US",
		ListenPort: 24801,
		Timezone:   "America/New_York",
		Locale:     "en_US.UTF-8",
	}
	env := BuildVaultEnv(base, v, "/usr/local/bin/vaultnet")
	joined := strings.Join(env, "\n")

	if strings.Contains(joined, "7890") {
		t.Fatalf("host proxy leaked into vault env:\n%s", joined)
	}
	if strings.Contains(joined, "Europe/Moscow") {
		t.Fatalf("host timezone leaked into vault env:\n%s", joined)
	}
	for _, want := range []string{
		"ALL_PROXY=socks5h://127.0.0.1:24801",
		"TZ=America/New_York",
		"LC_ALL=en_US.UTF-8",
		"BROWSER=/usr/local/bin/vaultnet open --vault=vault-us",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in env:\n%s", want, joined)
		}
	}
}

func TestBuildBrowserArgsHardened(t *testing.T) {
	v := types.VaultConfig{
		ID:         "vault-nl",
		ListenPort: 24802,
		ProfileDir: "/tmp/vn-profile",
	}
	args := strings.Join(BuildBrowserArgs(v, "https://claude.ai"), " ")
	for _, want := range []string{
		"--user-data-dir=/tmp/vn-profile",
		"--proxy-server=socks5://127.0.0.1:24802",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"https://claude.ai",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in browser args: %s", want, args)
		}
	}
}
