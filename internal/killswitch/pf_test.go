package killswitch

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"vaultnet/internal/types"
)

func TestBuildAnchorRulesFixesAgswitchWeaknesses(t *testing.T) {
	cfg := types.KillSwitchConfig{
		AnchorName:   "com.vaultnet.ks",
		TUNInterface: "utun99",
		Targets:      []string{"google", "anthropic", "openai"},
	}
	rules, err := BuildAnchorRules(cfg, "/tmp/cidrs.txt")
	if err != nil {
		t.Fatalf("build anchor: %v", err)
	}

	passIdx := strings.Index(rules, "pass out quick on utun99 to <vaultnet_ks> keep state")
	blockIdx := strings.Index(rules, "block drop out log quick to <vaultnet_ks>")
	if passIdx == -1 || blockIdx == -1 {
		t.Fatalf("missing expected rules:\n%s", rules)
	}
	if passIdx > blockIdx {
		t.Fatalf("pass quick on pinned TUN must precede block drop quick:\n%s", rules)
	}
	if strings.Contains(rules, "utun*") || strings.Contains(rules, "{ utun") {
		t.Fatalf("must not allow wildcard utun interfaces:\n%s", rules)
	}

	// Reject shell/pf injection in interface name
	badCfg := cfg
	badCfg.TUNInterface = "utun99; rm -rf /"
	if _, err := BuildAnchorRules(badCfg, "/tmp/cidrs.txt"); err == nil {
		t.Fatalf("expected invalid TUN interface name to be rejected")
	}
}

func TestBuildStrictKillSwitchUnderAppleAnchorAndPFValidate(t *testing.T) {
	if got := NormalizeAnchorName("com.vaultnet.ks"); got != "com.apple/vaultnet.ks" {
		t.Fatalf("expected legacy anchor to normalize to com.apple/vaultnet.ks, got %q", got)
	}
	cfg := types.KillSwitchConfig{
		Mode:         "strict",
		AnchorName:   "com.apple/vaultnet.ks",
		TUNInterface: "utun99",
	}
	rules, err := BuildAnchorRulesWithServers(cfg, "", []string{"138.226.222.197", "198.51.100.10/32"})
	if err != nil {
		t.Fatalf("BuildAnchorRulesWithServers strict: %v", err)
	}
	for _, must := range []string{
		"table <vaultnet_lan> const",
		"table <vaultnet_vpn> const { 138.226.222.197/32, 198.51.100.10/32 }",
		"pass out quick to <vaultnet_vpn> keep state",
		"pass out quick on utun99 all keep state",
		"block return-rst out log quick inet proto tcp all",
		"block drop out log quick all",
	} {
		if !strings.Contains(rules, must) {
			t.Fatalf("expected %q in strict rules:\n%s", must, rules)
		}
	}
	if strings.Index(rules, "pass out quick on utun99 all keep state") > strings.Index(rules, "block drop out log quick all") {
		t.Fatalf("expected utun99 pass before block drop all")
	}
}

func TestWriteAnchorFilesReusesCachedCIDRsInTargetedMode(t *testing.T) {
	dir := t.TempDir()
	cidrs := make([]string, 0, 120)
	for i := 0; i < 120; i++ {
		cidrs = append(cidrs, fmt.Sprintf("198.51.%d.0/24", i))
	}

	strictCfg := types.KillSwitchConfig{
		Mode:            "strict",
		AnchorName:      "com.apple/vaultnet.ks",
		TUNInterface:    "utun99",
		ProtectedRanges: len(cidrs),
	}
	if _, err := WriteAnchorFiles(dir, strictCfg, cidrs, []string{"138.226.222.197"}); err != nil {
		t.Fatalf("initial WriteAnchorFiles: %v", err)
	}

	// Switching to targeted mode with nil fresh CIDRs must reuse cached killswitch_cidrs.txt on disk without failing.
	targetedCfg := strictCfg
	targetedCfg.Mode = "targeted"
	prev, err := WriteAnchorFiles(dir, targetedCfg, nil, []string{"138.226.222.197"})
	if err != nil {
		t.Fatalf("WriteAnchorFiles targeted with cached table failed: %v", err)
	}
	if prev.PrefixCount != 120 {
		t.Fatalf("expected 120 cached prefixes, got %d", prev.PrefixCount)
	}
	loaded, err := LoadCachedCIDRs(prev.TableFile)
	if err != nil || len(loaded) != 120 {
		t.Fatalf("expected 120 cached CIDRs on disk, got len=%d err=%v", len(loaded), err)
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/sbin/pfctl", "-nf", prev.AnchorFile).CombinedOutput(); err != nil {
			t.Fatalf("pfctl -nf rejected generated targeted anchor: %v: %s", err, string(out))
		}
	}
}
