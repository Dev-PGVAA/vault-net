package sysctrl

import "testing"

func TestNormalizePFStatusStripsLegacyV2ALTQStderr(t *testing.T) {
	// 1. Legacy v2 helper on an EMPTY flushed anchor returned rule_count=1 ("ALTQ related functions disabled")
	// and cidr_count=2 ("ALTQ..." + "pfctl: Table does not exist."). Must normalize to disabled (0 rules, 0 CIDRs).
	en, rules, cidrs := normalizePFStatus(pfHelperStatus{
		PFActive:  true,
		Enabled:   true,
		RuleCount: 1,
		CIDRCount: 2,
	}, LegacyV2HelperVersion)
	if en || rules != 0 || cidrs != 0 {
		t.Fatalf("expected legacy v2 empty anchor to normalize to (false, 0, 0), got (%v, %d, %d)", en, rules, cidrs)
	}

	// 2. Legacy v2 helper with 12 strict rules loaded returned rule_count=13, cidr_count=2.
	en, rules, cidrs = normalizePFStatus(pfHelperStatus{
		PFActive:  true,
		Enabled:   true,
		RuleCount: 13,
		CIDRCount: 2,
	}, LegacyV2HelperVersion)
	if !en || rules != 12 || cidrs != 0 {
		t.Fatalf("expected legacy v2 strict anchor to normalize to (true, 12, 0), got (%v, %d, %d)", en, rules, cidrs)
	}

	// 3. Legacy v2 helper with 5 targeted rules + 148 CIDRs returned rule_count=6, cidr_count=149.
	en, rules, cidrs = normalizePFStatus(pfHelperStatus{
		PFActive:  true,
		Enabled:   true,
		RuleCount: 6,
		CIDRCount: 149,
	}, LegacyV2HelperVersion)
	if !en || rules != 5 || cidrs != 148 {
		t.Fatalf("expected legacy v2 targeted anchor to normalize to (true, 5, 148), got (%v, %d, %d)", en, rules, cidrs)
	}

	// 4. Current v3 helper stdout-only counts pass through untouched.
	en, rules, cidrs = normalizePFStatus(pfHelperStatus{
		Version:   ExpectedHelperVersion,
		PFActive:  true,
		Enabled:   false,
		RuleCount: 0,
		CIDRCount: 0,
	}, ExpectedHelperVersion)
	if en || rules != 0 || cidrs != 0 {
		t.Fatalf("expected v3 empty anchor (false, 0, 0), got (%v, %d, %d)", en, rules, cidrs)
	}

	en, rules, cidrs = normalizePFStatus(pfHelperStatus{
		Version:   ExpectedHelperVersion,
		PFActive:  true,
		Enabled:   true,
		RuleCount: 12,
		CIDRCount: 148,
	}, ExpectedHelperVersion)
	if !en || rules != 12 || cidrs != 148 {
		t.Fatalf("expected v3 armed anchor (true, 12, 148), got (%v, %d, %d)", en, rules, cidrs)
	}
}

func TestCountPFRuleLinesFiltersALTQAndErrors(t *testing.T) {
	sample := `No ALTQ support in kernel
ALTQ related functions disabled
pfctl: Table does not exist.
# comment
pass out quick on utun99 all keep state
block drop out log quick all
`
	if got := countPFRuleLines(sample); got != 2 {
		t.Fatalf("expected 2 real pf rule lines, got %d", got)
	}
}
