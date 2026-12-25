package scanner

import "strings"

// ServiceTarget describes an external endpoint probed by "Как вас видят сервисы".
type ServiceTarget struct {
	Key          string
	Name         string
	Host         string
	Vendor       string
	Category     string // "ai", "google", "control_ru"
	ProbeType    string // "cf_trace", "google_dns_txt", "http_status"
	RegionPolicy string // "openai", "anthropic", "gemini", ""
}

// DefaultServiceTargets mirrors the 18 AI services + Cloudflare baseline + Google/Gemini + RU control.
var DefaultServiceTargets = []ServiceTarget{
	{Key: "chatgpt", Name: "ChatGPT", Host: "chatgpt.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
	{Key: "openai-api", Name: "OpenAI API", Host: "api.openai.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
	{Key: "openai-auth", Name: "OpenAI Auth", Host: "auth.openai.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
	{Key: "sora", Name: "Sora", Host: "sora.chatgpt.com", Vendor: "OpenAI", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "openai"},
	{Key: "claude", Name: "Claude", Host: "claude.ai", Vendor: "Anthropic", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "anthropic"},
	{Key: "claude-api", Name: "Claude API", Host: "api.anthropic.com", Vendor: "Anthropic", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "anthropic"},
	{Key: "claude-console", Name: "Claude Console", Host: "platform.claude.com", Vendor: "Anthropic", Category: "ai", ProbeType: "cf_trace", RegionPolicy: "anthropic"},
	{Key: "google-gemini", Name: "Google DoH (TXT)", Host: "dns.google", Vendor: "Google", Category: "google", ProbeType: "google_dns_txt"},
	{Key: "perplexity", Name: "Perplexity", Host: "www.perplexity.ai", Vendor: "Perplexity", Category: "ai", ProbeType: "cf_trace"},
	{Key: "grok", Name: "Grok", Host: "grok.com", Vendor: "xAI", Category: "ai", ProbeType: "cf_trace"},
	{Key: "mistral", Name: "Le Chat", Host: "chat.mistral.ai", Vendor: "Mistral", Category: "ai", ProbeType: "cf_trace"},
	{Key: "copilot", Name: "Copilot", Host: "copilot.microsoft.com", Vendor: "Microsoft", Category: "ai", ProbeType: "cf_trace"},
	{Key: "midjourney", Name: "Midjourney", Host: "www.midjourney.com", Vendor: "Midjourney", Category: "ai", ProbeType: "cf_trace"},
	{Key: "suno", Name: "Suno", Host: "suno.com", Vendor: "Suno", Category: "ai", ProbeType: "cf_trace"},
	{Key: "openrouter", Name: "OpenRouter", Host: "openrouter.ai", Vendor: "OpenRouter", Category: "ai", ProbeType: "cf_trace"},
	{Key: "poe", Name: "Poe", Host: "poe.com", Vendor: "Quora", Category: "ai", ProbeType: "cf_trace"},
	{Key: "character", Name: "Character.AI", Host: "character.ai", Vendor: "Character.AI", Category: "ai", ProbeType: "cf_trace"},
	{Key: "lmarena", Name: "LMArena", Host: "lmarena.ai", Vendor: "LMArena", Category: "ai", ProbeType: "cf_trace"},
	{Key: "notion", Name: "Notion", Host: "www.notion.so", Vendor: "Notion", Category: "ai", ProbeType: "cf_trace"},
	{Key: "cloudflare-edge", Name: "Cloudflare 1.1.1.1", Host: "1.1.1.1", Vendor: "Cloudflare", Category: "ai", ProbeType: "cf_trace"},
	{Key: "control-ru", Name: "Yandex (HTTP Control)", Host: "ya.ru", Vendor: "Yandex", Category: "control_ru", ProbeType: "http_status"},
}

// BlockedCountriesByVendor tracks countries where major AI vendors restrict access.
// Checked against official OpenAI/Anthropic/Google geo-restriction lists (not exhaustive legal advice).
var BlockedCountriesByVendor = map[string]map[string]bool{
	"openai":    countrySet("RU BY CN HK KP IR SY CU VE AF"),
	"anthropic": countrySet("RU BY CN HK MO KP IR SY CU VE"),
	"gemini":    countrySet("RU BY CN HK KP IR SY CU"),
}

func countrySet(codes string) map[string]bool {
	m := make(map[string]bool)
	for _, c := range strings.Fields(codes) {
		m[strings.ToUpper(c)] = true
	}
	return m
}

// IsCountryAllowed returns nil if policy is empty or country is unknown, else true/false.
func IsCountryAllowed(policy, country string) *bool {
	country = strings.ToUpper(strings.TrimSpace(country))
	if policy == "" || country == "" || country == "XX" {
		return nil
	}
	blocked, ok := BlockedCountriesByVendor[policy]
	if !ok {
		return nil
	}
	allowed := !blocked[country]
	return &allowed
}

// CountryTimezones maps common exit country codes to representative IANA timezone prefixes/regions.
var CountryTimezonePrefixes = map[string][]string{
	"US": {"America/", "Pacific/Honolulu"},
	"CA": {"America/"},
	"GB": {"Europe/London"},
	"DE": {"Europe/Berlin"},
	"NL": {"Europe/Amsterdam"},
	"FR": {"Europe/Paris"},
	"FI": {"Europe/Helsinki"},
	"SE": {"Europe/Stockholm"},
	"LT": {"Europe/Vilnius"},
	"LV": {"Europe/Riga"},
	"EE": {"Europe/Tallinn"},
	"PL": {"Europe/Warsaw"},
	"CH": {"Europe/Zurich"},
	"AT": {"Europe/Vienna"},
	"JP": {"Asia/Tokyo"},
	"SG": {"Asia/Singapore"},
	"KR": {"Asia/Seoul"},
	"TR": {"Europe/Istanbul"},
	"RU": {"Europe/Moscow", "Asia/"},
}
