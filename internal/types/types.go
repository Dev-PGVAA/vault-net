package types

import "time"

// GateState represents the Fail-Closed state machine of a Safebox EgressGate.
type GateState string

const (
	GateClosed   GateState = "LOCKED_IDLE"
	GateChecking GateState = "ARMING_VERIFYING"
	GateOpen     GateState = "ACTIVE_GUARDED"
	GateDegraded GateState = "DEGRADED_HOLD"
	GateFrozen   GateState = "FROZEN_PAUSED"
)

// ExitAnchorPolicy controls how strictly a Safebox enforces exit IP consistency.
type ExitAnchorPolicy string

const (
	AnchorStatic  ExitAnchorPolicy = "static"
	AnchorCity    ExitAnchorPolicy = "dynamic:city"
	AnchorRegion  ExitAnchorPolicy = "dynamic:region"
	AnchorCountry ExitAnchorPolicy = "dynamic:country"
	AnchorAny     ExitAnchorPolicy = "dynamic:any"
)

// RoutingMode controls how the system-level VPN routes traffic.
type RoutingMode string

const (
	RoutingSmartSplit   RoutingMode = "smart_split"   // RU/LAN direct, AI/Google/foreign via Proxy
	RoutingSelectiveVPN RoutingMode = "selective_vpn" // Only AI/YouTube/Proxy rules via Proxy, everything else Direct
	RoutingFullTunnel   RoutingMode = "full_tunnel"   // Everything except LAN via Proxy
	RoutingProxyOnly    RoutingMode = "proxy_only"    // System VPN off; only Safeboxes active
)

// TransitStrategy selects how a Multi-Hop transit pool picks an active hop.
type TransitStrategy string

const (
	TransitLowestLatency TransitStrategy = "urltest"  // Auto-select lowest RTT node
	TransitFailover      TransitStrategy = "fallback" // Strict priority order failover
)

// NodeProtocol identifies the outbound proxy protocol.
type NodeProtocol string

const (
	ProtoVLESS       NodeProtocol = "vless"
	ProtoHysteria2   NodeProtocol = "hysteria2"
	ProtoTrojan      NodeProtocol = "trojan"
	ProtoVMess       NodeProtocol = "vmess"
	ProtoShadowsocks NodeProtocol = "shadowsocks"
	ProtoTUIC        NodeProtocol = "tuic"
	ProtoWireGuard   NodeProtocol = "wireguard"
	ProtoSOCKS5      NodeProtocol = "socks5"
	ProtoHTTP        NodeProtocol = "http"
	ProtoSSH         NodeProtocol = "ssh"
)

// ProxyNode represents an imported or deployed proxy server.
// Secret fields are never exported in diagnostics or /api/state (see internal/redact).
type ProxyNode struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Protocol        NodeProtocol `json:"protocol"`
	Server          string       `json:"server"`
	Port            int          `json:"port"`
	UUID            string       `json:"uuid,omitempty"`
	Password        string       `json:"password,omitempty"`
	Username        string       `json:"username,omitempty"`
	Method          string       `json:"method,omitempty"` // Shadowsocks cipher / VMess security
	AlterID         int          `json:"alter_id,omitempty"`
	Flow            string       `json:"flow,omitempty"`
	SNI             string       `json:"sni,omitempty"`
	Fingerprint     string       `json:"fingerprint,omitempty"`
	PublicKey       string       `json:"public_key,omitempty"`  // REALITY pbk or WireGuard peer pubkey
	PrivateKey      string       `json:"private_key,omitempty"` // WireGuard / SSH private key
	ShortID         string       `json:"short_id,omitempty"`    // REALITY sid
	SpiderX         string       `json:"spider_x,omitempty"`    // REALITY spx
	MLDSA65Verify   string       `json:"mldsa65_verify,omitempty"`
	Security        string       `json:"security,omitempty"` // reality, tls, none
	ALPN            string       `json:"alpn,omitempty"`
	LocalAddress    string       `json:"local_address,omitempty"`
	CongestionCtrl  string       `json:"congestion_control,omitempty"` // TUIC
	Transport       string       `json:"transport,omitempty"`          // tcp, ws, grpc, httpupgrade, xhttp
	TransportPath   string       `json:"transport_path,omitempty"`
	TransportHost   string       `json:"transport_host,omitempty"`
	XHTTPMode       string       `json:"xhttp_mode,omitempty"`  // auto, packet-up, stream-up, stream-one
	XHTTPExtra      string       `json:"xhttp_extra,omitempty"` // raw JSON extra object for xhttp
	UpstreamServer  string       `json:"-"`                     // original server host before local xray bridge rewrite
	UpstreamIPs     []string     `json:"-"`                     // resolved server IPv4s excluded from TUN loop
	Obfs            string       `json:"obfs,omitempty"`        // Hysteria2 salamander / SS obfs
	ObfsPassword    string       `json:"obfs_password,omitempty"`
	UpMbps          int          `json:"up_mbps,omitempty"`
	DownMbps        int          `json:"down_mbps,omitempty"`
	Insecure        bool         `json:"insecure,omitempty"`
	Country         string       `json:"country,omitempty"`
	Tag             string       `json:"tag,omitempty"`
	Source          string       `json:"source,omitempty"`          // e.g. "Clash Verge Rev", "Surge Mac", "Subscription", "My VPS", "Manual"
	SubscriptionID  string       `json:"subscription_id,omitempty"` // Non-empty when owned by a refreshable subscription
	UnderlyingProxy string       `json:"underlying_proxy,omitempty"`
	SourceURI       string       `json:"source_uri,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	LastLatencyMs   int          `json:"last_latency_ms,omitempty"`
	LastJitterMs    float64      `json:"last_jitter_ms,omitempty"`
	LastLossPct     float64      `json:"last_loss_pct,omitempty"`
	StrippedDirects int          `json:"stripped_directs,omitempty"`
}

// SkippedItem records why a node or rule was skipped during sanitized import (zero secrets).
type SkippedItem struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// ImportAudit summarizes everything accepted, stripped, or skipped from an import source.
type ImportAudit struct {
	Source              string        `json:"source"`
	ImportedCount       int           `json:"imported_count"`
	StrippedDirects     int           `json:"stripped_directs"`
	PlaceholdersSkipped int           `json:"placeholders_skipped"`
	Skipped             []SkippedItem `json:"skipped,omitempty"`
}

// LocalClientSource describes a third-party proxy app config discovered read-only on macOS.
type LocalClientSource struct {
	ID              string `json:"id"`
	AppName         string `json:"app_name"`
	ProfileName     string `json:"profile_name"`
	ConfigPath      string `json:"config_path"`
	Format          string `json:"format"` // clash_yaml, surge_conf, singbox_json, encrypted
	EstimatedNodes  int    `json:"estimated_nodes"`
	Encrypted       bool   `json:"encrypted"`
	Warning         string `json:"warning,omitempty"`
	SubscriptionURL string `json:"subscription_url,omitempty"`
}

// Subscription represents a refreshable remote proxy subscription source (standard or Smart).
type Subscription struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	URL            string      `json:"url"` // Never echoed raw to UI if tokenized; redacted in /api/state
	HostHint       string      `json:"host_hint,omitempty"`
	AutoUpdate     bool        `json:"auto_update"`
	UpdateHours    int         `json:"update_hours,omitempty"`
	SmartEnabled   bool        `json:"smart_enabled,omitempty"`
	SmartStrategy  string      `json:"smart_strategy,omitempty"` // lowest_latency | failover
	IncludeFilter  string      `json:"include_filter,omitempty"`
	ExcludeFilter  string      `json:"exclude_filter,omitempty"`
	AutoPingOnSync bool        `json:"auto_ping_on_sync,omitempty"`
	AutoSelectBest bool        `json:"auto_select_best,omitempty"`
	ViaProxy       bool        `json:"via_proxy,omitempty"`
	BestNodeID     string      `json:"best_node_id,omitempty"`
	BestNodeName   string      `json:"best_node_name,omitempty"`
	BestLatencyMs  int         `json:"best_latency_ms,omitempty"`
	NodeCount      int         `json:"node_count"`
	HasUserinfo    bool        `json:"has_userinfo,omitempty"`
	UploadBytes    int64       `json:"upload_bytes,omitempty"`
	DownloadBytes  int64       `json:"download_bytes,omitempty"`
	TotalBytes     int64       `json:"total_bytes,omitempty"`
	ExpireUnix     int64       `json:"expire_unix,omitempty"`
	QuotaNote      string      `json:"quota_note,omitempty"`
	SupportURL     string      `json:"support_url,omitempty"`
	LastUpdatedAt  *time.Time  `json:"last_updated_at,omitempty"`
	LastError      string      `json:"last_error,omitempty"`
	LastAudit      ImportAudit `json:"last_audit,omitempty"`
	CreatedAt      time.Time   `json:"created_at"`
}

// ExitAnchor pins the expected egress identity for a Safebox.
type ExitAnchor struct {
	Policy     ExitAnchorPolicy `json:"policy"`
	ExpectedIP string           `json:"expected_ip,omitempty"`
	Country    string           `json:"country,omitempty"`
	Region     string           `json:"region,omitempty"`
	City       string           `json:"city,omitempty"`
	ASN        string           `json:"asn,omitempty"`
	LockedAt   *time.Time       `json:"locked_at,omitempty"`
}

// VaultConfig defines a Safebox ("Клетка") isolated workspace.
type VaultConfig struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	AccountLabel    string          `json:"account_label,omitempty"` // e.g. claude-main, agy-pro
	BadgeColor      string          `json:"badge_color"`
	CountryCode     string          `json:"country_code"`
	Timezone        string          `json:"timezone"` // IANA TZ e.g. America/New_York
	AutoSyncTZ      bool            `json:"auto_sync_tz"`
	Locale          string          `json:"locale"` // e.g. en_US.UTF-8
	ListenPort      int             `json:"listen_port"`
	SidecarPort     int             `json:"sidecar_port"`
	NodeID          string          `json:"node_id"`                    // Primary transit node (backward compatible)
	TransitNodeIDs  []string        `json:"transit_node_ids,omitempty"` // Multi-node Transit Pool (1..N)
	TransitStrategy TransitStrategy `json:"transit_strategy,omitempty"` // urltest or fallback
	ExitHopNodeID   string          `json:"exit_hop_node_id,omitempty"` // Pinned Final Exit (Residential / Static ISP)
	PhysicalNIC     string          `json:"physical_nic,omitempty"`     // e.g. en0
	TLSSplit        bool            `json:"tls_split"`                  // Split ClientHello > 1000B into 2 segments
	AllowIPv6       bool            `json:"allow_ipv6,omitempty"`       // Allow & prefer IPv6 egress (useful for AI services on dual-stack exits)
	Anchor          ExitAnchor      `json:"anchor"`
	ProfileDir      string          `json:"profile_dir"`
	Disposable      bool            `json:"disposable"`                  // Wipe browser profile dir on stop
	ClaudeConfigDir string          `json:"claude_config_dir,omitempty"` // Isolated CLAUDE_CONFIG_DIR
	CustomRemoteDoH string          `json:"custom_remote_doh,omitempty"` // Optional per-Safebox DoH override
	TargetApps      []string        `json:"target_apps,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

// VaultRuntime represents live operational state of a Safebox.
type VaultRuntime struct {
	VaultID       string     `json:"vault_id"`
	State         GateState  `json:"state"`
	ExitIP        string     `json:"exit_ip,omitempty"`
	ExitCountry   string     `json:"exit_country,omitempty"`
	ActiveTransit string     `json:"active_transit,omitempty"`
	LeaseExpires  *time.Time `json:"lease_expires,omitempty"`
	LeaseSecsLeft int        `json:"lease_secs_left"`
	ActiveConns   int        `json:"active_conns"`
	HeldConns     int        `json:"held_conns"`
	BlockedConns  int64      `json:"blocked_conns"`
	SidecarPID    int        `json:"sidecar_pid,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	LastCheckAt   *time.Time `json:"last_check_at,omitempty"`
}

// AccountProfile binds a named AI identity (Claude, Antigravity, OpenAI) to a dedicated Safebox & isolated config.
type AccountProfile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`     // CLI slug e.g. claude-main, agy-pro
	Provider  string    `json:"provider"` // claude, antigravity, openai, cursor
	VaultID   string    `json:"vault_id"`
	ConfigDir string    `json:"config_dir"`
	LoginURL  string    `json:"login_url,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// DNSConfig provides full control over Bootstrap DNS, Remote DoH pool, strategy, hosts, and leak blocking.
type DNSConfig struct {
	BootstrapServers    []string          `json:"bootstrap_servers"`     // Numeric UDP DNS servers over physical NIC (e.g. 1.1.1.1, 9.9.9.9, 223.5.5.5)
	RemoteDoH           string            `json:"remote_doh"`            // Primary encrypted DoH inside tunnel
	BackupDoHs          []string          `json:"backup_dohs"`           // Up to 4 fallback DoH servers inside tunnel
	Strategy            string            `json:"strategy"`              // ipv4_only, prefer_ipv4, prefer_ipv6
	TunnelDirectQueries bool              `json:"tunnel_direct_queries"` // Resolve direct sites through tunnel DoH in split modes
	FakeIP              bool              `json:"fake_ip"`               // Enable 198.18.0.0/15 FakeIP in TUN mode
	BlockDoT853         bool              `json:"block_dot_853"`         // Reject port 853 DoT bypass
	BlockedDomains      []string          `json:"blocked_domains"`       // Domains rejected at DNS + route level
	StaticHosts         map[string]string `json:"static_hosts"`          // Custom domain -> IP overrides
}

// CustomRouteRule defines a granular user routing rule (domain, CIDR, macOS process, port, or protocol).
type CustomRouteRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	MatchType string `json:"match_type"` // domain_suffix, domain, domain_keyword, ip_cidr, process_name, process_path, port, protocol
	Value     string `json:"value"`      // comma-separated patterns
	Outbound  string `json:"outbound"`   // proxy, direct, block
}

// RouteSimulationResult reports how VaultNet routes and resolves a test query.
type RouteSimulationResult struct {
	Query       string `json:"query"`
	ProcessName string `json:"process_name,omitempty"`
	MatchedRule string `json:"matched_rule"`
	Outbound    string `json:"outbound"`   // proxy, direct, block
	DNSServer   string `json:"dns_server"` // remote-doh, bootstrap-doh, blocked
	Explanation string `json:"explanation"`
}

// RoutingConfig defines system VPN split-routing behavior, full DNS config, rule packs, and custom rules.
type RoutingConfig struct {
	Mode            RoutingMode       `json:"mode"`
	ActiveNodeID    string            `json:"active_node_id,omitempty"`
	TransitNodeIDs  []string          `json:"transit_node_ids,omitempty"`
	TransitStrategy TransitStrategy   `json:"transit_strategy,omitempty"`
	ExitHopNodeID   string            `json:"exit_hop_node_id,omitempty"`
	TUNInterface    string            `json:"tun_interface"` // e.g. utun99
	StrictRoute     *bool             `json:"strict_route,omitempty"`
	PhysicalNIC     string            `json:"physical_nic,omitempty"`
	RemoteDoH       string            `json:"remote_doh"` // kept synced with DNS.RemoteDoH
	BackupDoHs      []string          `json:"backup_dohs,omitempty"`
	DNS             DNSConfig         `json:"dns"`
	RulePacks       map[string]bool   `json:"rule_packs,omitempty"`
	CustomRules     []CustomRouteRule `json:"custom_rules,omitempty"`
	ProxyDomains    []string          `json:"proxy_domains"`
	DirectDomains   []string          `json:"direct_domains"`
}

// SystemRuntime tracks live status of the System TUN daemon and kernel pf Kill Switch.
type SystemRuntime struct {
	TUNRunning       bool   `json:"tun_running"`
	TUNPID           int    `json:"tun_pid,omitempty"`
	TUNInterface     string `json:"tun_interface"`
	TUNLastError     string `json:"tun_last_error,omitempty"`
	ConflictingVPN   string `json:"conflicting_vpn,omitempty"`
	PFEnabled        bool   `json:"pf_enabled"`
	PFOrphanDetected bool   `json:"pf_orphan_detected"`
	PFRuleCount      int    `json:"pf_rule_count"`
	PFCIDRCount      int    `json:"pf_cidr_count"`
	LastWakeAt       string `json:"last_wake_at,omitempty"`
}

// VectorCheckResult represents 1 of the 11 hermetic safety checks in `vault-safety/1`.
type VectorCheckResult struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"` // pass, warn, fail
	Detail   string `json:"detail"`
	Duration int64  `json:"duration_ms"`
}

// SelfCheckReport is the output of the 11-vector `vault-safety/1` hermetic audit.
type SelfCheckReport struct {
	Schema      string              `json:"schema"` // vault-safety/1
	VaultID     string              `json:"vault_id"`
	VaultName   string              `json:"vault_name"`
	CompletedAt time.Time           `json:"completed_at"`
	DurationMs  int64               `json:"duration_ms"`
	PassedCount int                 `json:"passed_count"`
	TotalCount  int                 `json:"total_count"`
	AllPassed   bool                `json:"all_passed"`
	ExitIP      string              `json:"exit_ip,omitempty"`
	ExitCountry string              `json:"exit_country,omitempty"`
	Vectors     []VectorCheckResult `json:"vectors"`
}

// KillSwitchConfig controls the macOS pf kernel kill switch.
type KillSwitchConfig struct {
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode,omitempty"` // "strict" (Full Internet) or "targeted" (AI & Google CIDRs)
	AnchorName      string   `json:"anchor_name"`    // com.apple/vaultnet.ks
	TUNInterface    string   `json:"tun_interface"`  // exact pinned interface (utun99)
	Targets         []string `json:"targets"`        // google, openai, anthropic
	AutoRollback    bool     `json:"auto_rollback"`
	ProtectedRanges int      `json:"protected_ranges"`
}

// ServiceProbeResult holds the result of probing one external AI/control service.
type ServiceProbeResult struct {
	Key            string `json:"key"`
	Name           string `json:"name"`
	Host           string `json:"host"`
	Vendor         string `json:"vendor"`
	Category       string `json:"category"` // ai, google, control_ru
	Endpoint       string `json:"endpoint"`
	IP             string `json:"ip,omitempty"`
	ProbeType      string `json:"probe_type,omitempty"`
	DoHResolverIP  string `json:"doh_resolver_ip,omitempty"`
	EDNSSubnet     string `json:"edns_subnet,omitempty"`
	IPVersion      int    `json:"ip_version,omitempty"` // 4 or 6
	Country        string `json:"country,omitempty"`
	Colo           string `json:"colo,omitempty"` // Cloudflare edge airport code
	Allowed        *bool  `json:"allowed,omitempty"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	RTTMs          int64  `json:"rtt_ms"`
	Error          string `json:"error,omitempty"`
	IsDirectSignal bool   `json:"is_direct_signal,omitempty"`
}

// MultiIPCause classifies why different services see 2+ exit IPs.
type MultiIPCause string

const (
	MultiIPNone          MultiIPCause = "none"
	MultiIPDirectLeak    MultiIPCause = "direct_leak"
	MultiIPWarpCFSplit   MultiIPCause = "warp_cf_split"
	MultiIPPoolRotation  MultiIPCause = "multi_exit_pool"
	MultiIPDualStackV4V6 MultiIPCause = "ipv4_ipv6_split"
)

// MultiIPDiagnosis explains detected multi-IP anomalies.
type MultiIPDiagnosis struct {
	UniqueIPs      []string            `json:"unique_ips"`
	UniqueCount    int                 `json:"unique_count"`
	Cause          MultiIPCause        `json:"cause"`
	SummarySimple  string              `json:"summary_simple"`
	SummaryTech    string              `json:"summary_tech"`
	IPGroups       map[string][]string `json:"ip_groups"`
	Recommendation string              `json:"recommendation,omitempty"`
}

// FindingSeverity marks how serious a scanner finding is.
type FindingSeverity string

const (
	SeverityOK   FindingSeverity = "ok"
	SeverityInfo FindingSeverity = "info"
	SeverityWarn FindingSeverity = "warn"
	SeverityBad  FindingSeverity = "bad"
)

// ScanFinding is a single scored item in Simple + Technical wording.
type ScanFinding struct {
	ID           string          `json:"id"`
	Category     string          `json:"category"`
	Severity     FindingSeverity `json:"severity"`
	Penalty      int             `json:"penalty"`
	TitleSimple  string          `json:"title_simple"`
	DetailSimple string          `json:"detail_simple"`
	TitleTech    string          `json:"title_tech"`
	DetailTech   string          `json:"detail_tech"`
	ActionHint   string          `json:"action_hint,omitempty"`
}

// IPIntel holds ASN/geo/reputation metadata for an observed exit IP.
type IPIntel struct {
	IP               string                   `json:"ip"`
	Country          string                   `json:"country,omitempty"`
	CountryName      string                   `json:"country_name,omitempty"`
	Region           string                   `json:"region,omitempty"`
	City             string                   `json:"city,omitempty"`
	Timezone         string                   `json:"timezone,omitempty"`
	ASN              string                   `json:"asn,omitempty"`
	Org              string                   `json:"org,omitempty"`
	IsHosting        bool                     `json:"is_hosting"`
	IsVPN            bool                     `json:"is_vpn"`
	IsProxy          bool                     `json:"is_proxy"`
	IsTor            bool                     `json:"is_tor"`
	IsAbuser         bool                     `json:"is_abuser"`
	RiskScore        int                      `json:"risk_score,omitempty"`
	KnownFlags       []string                 `json:"known_flags,omitempty"`
	GeoSource        string                   `json:"geo_source,omitempty"`
	Source           string                   `json:"source"`
	CountryMismatch  bool                     `json:"country_mismatch,omitempty"`
	TimezoneMismatch bool                     `json:"timezone_mismatch,omitempty"`
	ObservedCountries []string                `json:"observed_countries,omitempty"`
	ObservedTimezones []string                `json:"observed_timezones,omitempty"`
	Providers        []IPProviderObservation  `json:"providers,omitempty"`
	Error            string                   `json:"error,omitempty"`
}

// IPProviderObservation records a single reputation/geo provider response.
type IPProviderObservation struct {
	Provider  string `json:"provider"`
	Status    string `json:"status"` // ok, error
	Country   string `json:"country,omitempty"`
	Timezone  string `json:"timezone,omitempty"`
	ASN       string `json:"asn,omitempty"`
	Org       string `json:"org,omitempty"`
	RiskScore int    `json:"risk_score,omitempty"`
	IsHosting bool   `json:"is_hosting,omitempty"`
	IsVPN     bool   `json:"is_vpn,omitempty"`
	IsProxy   bool   `json:"is_proxy,omitempty"`
	IsTor     bool   `json:"is_tor,omitempty"`
	IsAbuser  bool   `json:"is_abuser,omitempty"`
	Error     string `json:"error,omitempty"`
}

// JournalEntry records one outbound connection attempt observed by a Safebox EgressGate.
type JournalEntry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Protocol  string    `json:"protocol"` // socks5 | http
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Allowed   bool      `json:"allowed"`
	Reason    string    `json:"reason,omitempty"`
}

// LeakCheckSummary captures non-service-table checks (IPv6, DNS, WebRTC STUN, Clock, Env, Anchor, Fail-Closed).
type LeakCheckSummary struct {
	IPv6Reachable    bool   `json:"ipv6_reachable"`
	IPv6Address      string `json:"ipv6_address,omitempty"`
	DNSChecked       bool   `json:"dns_checked,omitempty"`
	DNSResolverIP    string `json:"dns_resolver_ip,omitempty"`
	DNSCountry       string `json:"dns_country,omitempty"`
	DNSOrg           string `json:"dns_org,omitempty"`
	DNSAnycast       bool   `json:"dns_anycast,omitempty"`
	DNSLeakSuspected bool   `json:"dns_leak_suspected"`
	WebRTCChecked    bool   `json:"webrtc_checked,omitempty"`
	WebRTCBlocked    bool   `json:"webrtc_blocked,omitempty"`
	WebRTCIP         string `json:"webrtc_ip,omitempty"`
	WebRTCCountry    string `json:"webrtc_country,omitempty"`
	ClockDriftMs     int64  `json:"clock_drift_ms"`
	ClockChecked     bool   `json:"clock_checked"`
	LocalTimezone    string `json:"local_timezone"`
	LocalLocale      string `json:"local_locale"`
	ExpectedTimezone string `json:"expected_timezone,omitempty"`
	TimezoneMatch    *bool  `json:"timezone_match,omitempty"`
	AnchorMatched    *bool  `json:"anchor_matched,omitempty"`
	AnchorExpectedIP string `json:"anchor_expected_ip,omitempty"`
	FailClosedPassed *bool  `json:"fail_closed_passed,omitempty"`
	Note             string `json:"note,omitempty"`
}

// ScanReport is the full output of a VaultNet leak & visibility scan.
type ScanReport struct {
	MethodVersion  int                  `json:"method_version,omitempty"`
	ID             string               `json:"id"`
	Target         string               `json:"target"`
	TargetLabel    string               `json:"target_label"`
	ProxyURL       string               `json:"proxy_url,omitempty"`
	StartedAt      time.Time            `json:"started_at"`
	CompletedAt    time.Time            `json:"completed_at"`
	DurationMs     int64                `json:"duration_ms"`
	Score          int                  `json:"score"`
	Grade          string               `json:"grade"` // ok, warn, bad
	PrimaryIP      string               `json:"primary_ip,omitempty"`
	PrimaryCountry string               `json:"primary_country,omitempty"`
	Services       []ServiceProbeResult `json:"services"`
	MultiIP        MultiIPDiagnosis     `json:"multi_ip"`
	IPIntel        map[string]IPIntel   `json:"ip_intel"`
	Leaks          LeakCheckSummary     `json:"leaks"`
	Findings       []ScanFinding        `json:"findings"`
	Limitations    []string             `json:"limitations"`
}

// ChannelStageTiming breaks down connect latency across protocol layers.
type ChannelStageTiming struct {
	DNSMs       int64  `json:"dns_ms"`
	TCPMs       int64  `json:"tcp_ms"`
	TLSMs       int64  `json:"tls_ms"`
	TTFBMs      int64  `json:"ttfb_ms"`
	TotalMs     int64  `json:"total_ms"`
	TLSVersion  string `json:"tls_version,omitempty"`
	FailureCode string `json:"failure_code,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ChannelSample records one RTT probe inside a burst test (drives the 64-dot matrix).
type ChannelSample struct {
	Seq   int    `json:"seq"`
	RTTMs int64  `json:"rtt_ms"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// SpeedPoint records one throughput sample during a download or upload speed phase.
type SpeedPoint struct {
	Phase     string  `json:"phase"` // "download" or "upload"
	ElapsedMs int64   `json:"elapsed_ms"`
	Mbps      float64 `json:"mbps"`
	Bytes     int64   `json:"bytes"`
}

// ChannelTestReport captures Channel Quality Benchmark ("Test Канала") results.
type ChannelTestReport struct {
	ID             string             `json:"id"`
	Target         string             `json:"target"`
	TargetLabel    string             `json:"target_label"`
	StartedAt      time.Time          `json:"started_at"`
	CompletedAt    time.Time          `json:"completed_at"`
	DurationMs     int64              `json:"duration_ms"`
	ExitIP         string             `json:"exit_ip,omitempty"`
	ExitCountry    string             `json:"exit_country,omitempty"`
	Stages         ChannelStageTiming `json:"stages"`
	Samples        []ChannelSample    `json:"samples"`
	MinRTTMs       int64              `json:"min_rtt_ms,omitempty"`
	AvgRTTMs       float64            `json:"avg_rtt_ms,omitempty"`
	MedianRTTMs    int64              `json:"median_rtt_ms"`
	P95RTTMs       int64              `json:"p95_rtt_ms"`
	MaxRTTMs       int64              `json:"max_rtt_ms,omitempty"`
	JitterMs       float64            `json:"jitter_ms"`
	LossPct        float64            `json:"loss_pct"`
	DownloadMbps   float64            `json:"download_mbps,omitempty"`
	UploadMbps     float64            `json:"upload_mbps,omitempty"`
	DownloadBytes  int64              `json:"download_bytes,omitempty"`
	DownloadMs     int64              `json:"download_ms,omitempty"`
	UploadBytes    int64              `json:"upload_bytes,omitempty"`
	UploadMs       int64              `json:"upload_ms,omitempty"`
	SpeedSamples   []SpeedPoint       `json:"speed_samples,omitempty"`
	SpeedTested    bool               `json:"speed_tested"`
	SpeedError     string             `json:"speed_error,omitempty"`
	PQTLSOK        bool               `json:"pq_tls_ok"`
	PQTLSError     string             `json:"pq_tls_error,omitempty"`
	SSEStreamOK    bool               `json:"sse_stream_ok"`
	SSEStreamMs    int64              `json:"sse_stream_ms"`
	SSEStreamError string             `json:"sse_stream_error,omitempty"`
	RecommendSplit bool               `json:"recommend_tls_split"`
	Verdict        string             `json:"verdict"` // ok, warn, bad
	SummarySimple  string             `json:"summary_simple"`
	SummaryTech    string             `json:"summary_tech"`
}

// ScanCompareReport compares Host vs Safebox side-by-side to prove isolation.
type ScanCompareReport struct {
	Host        ScanReport `json:"host"`
	Safebox     ScanReport `json:"safebox"`
	IPsIsolated bool       `json:"ips_isolated"`
	Summary     string     `json:"summary"`
}

// CageRuntimeMode determines where a cage program runs.
type CageRuntimeMode string

const (
	CageModeContainer CageRuntimeMode = "container" // Isolated OrbStack/Docker Linux arm64 container with iptables egress lock
	CageModeNative    CageRuntimeMode = "native"    // Host process with a dedicated HOME and proxy environment
)

// ProfileFolder organizes Cages/Profiles into sidebar groups (e.g. Agents, Privacy, Labs).
type ProfileFolder struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color,omitempty"`
}

// CageProject links a host project folder to a Cage/Profile.
type CageProject struct {
	Name      string   `json:"name"`
	HostPath  string   `json:"host_path"`
	GuestPath string   `json:"guest_path"`
	Ignore    []string `json:"ignore,omitempty"`
}

// CageModules toggles which optional sections appear in a profile's Connected Modules hub.
type CageModules struct {
	Agents  bool `json:"agents"`
	Browser bool `json:"browser"`
	Vault   bool `json:"vault"`
	Device  bool `json:"device"`
	Journal bool `json:"journal"`
}

// VaultEntry stores a per-profile credential and optional TOTP secret inside encrypted vault.enc.
// Never returned directly in /api/state or list endpoints.
type VaultEntry struct {
	ID         string    `json:"id"`
	CageID     string    `json:"cage_id"`
	Label      string    `json:"label"`
	URL        string    `json:"url,omitempty"`
	Username   string    `json:"username,omitempty"`
	Password   string    `json:"password,omitempty"`
	TOTPSecret string    `json:"totp_secret,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// VaultEntrySummary is the safe read projection of a VaultEntry: exposes live 6-digit TOTP codes
// and metadata, but never raw passwords or raw TOTP seeds.
type VaultEntrySummary struct {
	ID                string    `json:"id"`
	CageID            string    `json:"cage_id"`
	Label             string    `json:"label"`
	URL               string    `json:"url,omitempty"`
	Username          string    `json:"username,omitempty"`
	HasPassword       bool      `json:"has_password"`
	HasTOTP           bool      `json:"has_totp"`
	TOTPCode          string    `json:"totp_code,omitempty"`
	TOTPRemainingSecs int       `json:"totp_remaining_secs,omitempty"`
	Notes             string    `json:"notes,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// VaultCageSummary exposes only item/2FA counts per cage for /api/state (zero secrets).
type VaultCageSummary struct {
	ItemCount int `json:"item_count"`
	TOTPCount int `json:"totp_count"`
}

// HarnessStatus reports presence and version of a known AI CLI agent harness inside a cage.
type HarnessStatus struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Binary      string `json:"binary"`
	Description string `json:"description"`
	InstallHint string `json:"install_hint"`
	Installed   bool   `json:"installed"`
	Version     string `json:"version,omitempty"`
	Path        string `json:"path,omitempty"`
}

// CageIdleStatus reports Smart Idle Auto-Stop countdown & 60s grace window state for a cage.
type CageIdleStatus struct {
	CageID         string     `json:"cage_id"`
	Enabled        bool       `json:"enabled"`
	State          string     `json:"state"` // active | idle | grace | stopped
	IdleSecs       int64      `json:"idle_secs"`
	TimeoutSecs    int64      `json:"timeout_secs"`
	GraceSecsLeft  int64      `json:"grace_secs_left,omitempty"`
	SnoozedUntil   *time.Time `json:"snoozed_until,omitempty"`
	LastActivityAt time.Time  `json:"last_activity_at"`
}

// ChannelBatchItem holds one node's result in a concurrent batch channel benchmark.
type ChannelBatchItem struct {
	NodeID   string             `json:"node_id"`
	NodeName string             `json:"node_name"`
	Protocol NodeProtocol       `json:"protocol"`
	Country  string             `json:"country,omitempty"`
	Report   *ChannelTestReport `json:"report,omitempty"`
	Error    string             `json:"error,omitempty"`
}

// CagePort describes a detected listening TCP port inside a container and optional 127.0.0.1 forward.
type CagePort struct {
	GuestPort int    `json:"guest_port"`
	HostPort  int    `json:"host_port,omitempty"`
	Process   string `json:"process,omitempty"`
	Listening bool   `json:"listening"`
	Pinned    bool   `json:"pinned,omitempty"`
}

// CageMetrics holds live CPU, RAM, disk, and port telemetry for one Cage/Profile.
type CageMetrics struct {
	CageID         string     `json:"cage_id"`
	Running        bool       `json:"running"`
	CPUPercent     float64    `json:"cpu_percent"`
	CPUCores       int        `json:"cpu_cores"`
	MemUsedBytes   int64      `json:"mem_used_bytes"`
	MemLimitBytes  int64      `json:"mem_limit_bytes"`
	DiskUsedBytes  int64      `json:"disk_used_bytes"`
	DiskLimitBytes int64      `json:"disk_limit_bytes,omitempty"`
	PIDs           int        `json:"pids,omitempty"`
	UptimeSecs     int64      `json:"uptime_secs,omitempty"`
	Ports          []CagePort `json:"ports,omitempty"`
	MeasuredAt     time.Time  `json:"measured_at"`
}

// QuarantineItem reports a sensitive autorun/config file changed inside a cage's project folder.
type QuarantineItem struct {
	ProjectName string `json:"project_name"`
	RelPath     string `json:"rel_path"`
	Category    string `json:"category"` // review | host_only | never
	Status      string `json:"status"`   // added | modified | deleted
	Diff        string `json:"diff,omitempty"`
}

// ProbeFinding records one potential host-identity leak detected inside a cage.
type ProbeFinding struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// ProbeReport summarizes an offline host-vs-guest isolation probe (markers compared strictly on host).
type ProbeReport struct {
	CageID         string            `json:"cage_id"`
	OK             bool              `json:"ok"`
	MarkersChecked int               `json:"markers_checked"`
	Facts          map[string]string `json:"facts"`
	Findings       []ProbeFinding    `json:"findings,omitempty"`
	CheckedAt      time.Time         `json:"checked_at"`
}

// ExternalAppInfo describes an installed macOS IDE or AI manager available for 1-click Connect App.
type ExternalAppInfo struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Kind      string `json:"kind"` // editor | manager
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Scheme    string `json:"scheme,omitempty"`
}

// T3IntegrationStatus describes how a cage is wired into T3 Code's providerInstances settings.
type T3IntegrationStatus struct {
	Supported       bool   `json:"supported"`
	Driver          string `json:"driver,omitempty"` // antigravity | codex | claudeAgent | opencode
	T3Detected      bool   `json:"t3_detected"`
	T3Installed     bool   `json:"t3_installed"`
	Connected       bool   `json:"connected"`
	InstanceID      string `json:"instance_id,omitempty"`
	DisplayName     string `json:"display_name,omitempty"`
	BinaryPath      string `json:"binary_path"`
	WrapperPath     string `json:"wrapper_path"`
	HomePath        string `json:"home_path,omitempty"`
	AuthReady       bool   `json:"auth_ready"`
	TokenLinked     bool   `json:"token_linked"`
	SettingsPath    string `json:"settings_path,omitempty"`
	UnsupportedHint string `json:"unsupported_hint,omitempty"`
}

// AGYCageConfig also supports arbitrary cage programs. The name is retained for existing callers.
type AGYCageConfig struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	FolderID         string          `json:"folder_id,omitempty"`
	Pinned           bool            `json:"pinned,omitempty"`
	ProviderName     string          `json:"provider_name"` // Display label in T3 Code (e.g. "Antigravity #1")
	VaultID          string          `json:"vault_id"`      // Linked Safebox (dedicated EgressGate + pinned Exit IP)
	RuntimeMode         CageRuntimeMode `json:"runtime_mode"` // container | native
	Program             string          `json:"program,omitempty"`
	PreinstallHarnesses []string        `json:"preinstall_harnesses,omitempty"`
	Args                []string        `json:"args"`
	LoginArgs        []string        `json:"login_args"`
	Image            string          `json:"image"` // e.g. vaultnet/agy-cage:latest
	ContainerName    string          `json:"container_name"`
	WorkspaceRoot    string          `json:"workspace_root"` // Bind-mounted at identical path inside container
	Projects         []CageProject   `json:"projects,omitempty"`
	Modules          *CageModules    `json:"modules,omitempty"`
	PinnedPorts      []int           `json:"pinned_ports,omitempty"`
	BlockedHosts     []string        `json:"blocked_hosts,omitempty"`
	IdleStopMinutes  int             `json:"idle_stop_minutes,omitempty"` // 0 = disabled; otherwise auto-stop after idle + 60s grace
	HomeDir          string          `json:"home_dir"`       // Persistent isolated home/credentials dir
	MachineID        string          `json:"machine_id"`     // Unique 32-hex /etc/machine-id
	Hostname         string          `json:"hostname"`
	WrapperPath      string          `json:"wrapper_path"` // Executable wrapper for T3 Code (~/.local/bin/vaultnet-agy-<id>)
	DisableTelemetry bool            `json:"disable_telemetry"`
	FirewallLock     bool            `json:"firewall_lock"` // iptables/ip6tables OUTPUT DROP except EgressGate
	BadgeColor       string          `json:"badge_color"`
	Notes            string          `json:"notes,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
}

// AGYCageStatus reports live operational status of an AGY Cage.
type AGYCageStatus struct {
	CageID           string          `json:"cage_id"`
	RuntimeMode      CageRuntimeMode `json:"runtime_mode"`
	Running          bool            `json:"running"`
	ContainerState   string          `json:"container_state"` // running, exited, missing, native-ready
	ContainerID      string          `json:"container_id,omitempty"`
	WrapperInstalled bool            `json:"wrapper_installed"`
	WrapperPath      string          `json:"wrapper_path"`
	GateState        GateState       `json:"gate_state"`
	ExitIP           string          `json:"exit_ip,omitempty"`
	ExitCountry      string          `json:"exit_country,omitempty"`
	Timezone         string          `json:"timezone,omitempty"`
	FirewallLocked   bool            `json:"firewall_locked"`
	UptimeSecs       int64           `json:"uptime_secs,omitempty"`
	LastVerifiedIP   string          `json:"last_verified_ip,omitempty"`
	LastError        string          `json:"last_error,omitempty"`
}

// ContainerEngineInfo reports Docker / OrbStack availability on macOS.
type ContainerEngineInfo struct {
	DockerAvailable bool   `json:"docker_available"`
	OrbStackRunning bool   `json:"orbstack_running"`
	ImageBuilt      bool   `json:"image_built"`
	ImageName       string `json:"image_name"`
	Arch            string `json:"arch,omitempty"`
	Version         string `json:"version,omitempty"`
	Error           string `json:"error,omitempty"`
}

// AppPreferences stores persistent user-configurable application settings.
type AppPreferences struct {
	LaunchAtLogin      bool   `json:"launch_at_login"`
	AutoConnectOnStart bool   `json:"auto_connect_on_start"`
	DisconnectOnQuit   bool   `json:"disconnect_on_quit"`
	AutoArmKillSwitch  bool   `json:"auto_arm_kill_switch"`
	SyncAppTimezone    bool   `json:"sync_app_timezone"`
	AutoHealKeys       bool   `json:"auto_heal_keys"`
	AutoSyncSubs       bool   `json:"auto_sync_subs"`
	DefaultSubHours    int    `json:"default_sub_hours"`
	ScanTimeoutSec     int    `json:"scan_timeout_sec"`
	DefaultBenchProbes int    `json:"default_bench_probes"`
	DefaultBenchSpeed  bool   `json:"default_bench_speed"`
	DefaultAnchorPol   string `json:"default_anchor_policy"`
	DefaultTLSSplit    bool   `json:"default_tls_split"`
	PollIntervalSec    int    `json:"poll_interval_sec"`
	DefaultStartTab    string `json:"default_start_tab"`
}

// AppState is the persisted local configuration stored with 0600 permissions.
type AppState struct {
	Version       int                 `json:"version"`
	Preferences   *AppPreferences     `json:"preferences,omitempty"`
	Nodes         []ProxyNode         `json:"nodes"`
	Subscriptions []Subscription      `json:"subscriptions,omitempty"`
	Vaults        []VaultConfig       `json:"vaults"`
	Cages         []AGYCageConfig     `json:"cages,omitempty"`
	CageFolders   []ProfileFolder     `json:"cage_folders,omitempty"`
	Accounts      []AccountProfile    `json:"accounts,omitempty"`
	Routing       RoutingConfig       `json:"routing"`
	KillSwitch    KillSwitchConfig    `json:"kill_switch"`
	LastScans     []ScanReport        `json:"last_scans,omitempty"`
	LastChannels  []ChannelTestReport `json:"last_channels,omitempty"`
}
