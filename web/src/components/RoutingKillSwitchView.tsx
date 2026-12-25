import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AppWindow,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Globe,
  Layers,
  Lock,
  Network,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react'
import {
  disablePFKillSwitch,
  enablePFKillSwitch,
  fetchKillSwitchPreview,
  simulateRoute,
  startSystemTUN,
  stopSystemTUN,
  syncGoogleCIDRs,
  updateKillSwitchMode,
  updateRouting,
} from '../api'
import type {
  AppStateResponse,
  CustomRouteRule,
  KillSwitchMode,
  KillSwitchPreview,
  RouteSimulationResult,
  RoutingConfig,
  RoutingMode,
  TransitStrategy,
} from '../types'
import { DropdownSelect } from './primitives/DropdownSelect'
import { NodePicker } from './primitives/NodePicker'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import { WindowToolbar } from './primitives/WindowToolbar'

interface Props {
  state: AppStateResponse
  onRefreshState: () => Promise<void>
}

const MODE_CARDS: Array<{
  id: RoutingMode
  title: string
  short: string
  defaultFlow: string
  tone: 'vpn' | 'direct' | 'neutral'
}> = [
  {
    id: 'smart_split',
    title: 'RU Direct + VPN',
    short: 'RU sites, banks & LAN stay Direct. Everything else goes via VPN.',
    defaultFlow: 'Default: VPN · .ru Direct',
    tone: 'vpn',
  },
  {
    id: 'selective_vpn',
    title: 'Selected Only',
    short: 'Only enabled packs & VPN rules use tunnel. Everything else stays Direct.',
    defaultFlow: 'Default: Direct · Selected VPN',
    tone: 'direct',
  },
  {
    id: 'full_tunnel',
    title: 'Full VPN',
    short: 'All internet traffic (including .ru) goes through VPN except local LAN.',
    defaultFlow: 'Default: All via VPN',
    tone: 'vpn',
  },
  {
    id: 'proxy_only',
    title: 'Cages Only',
    short: 'System VPN stays off. Only Safeboxes & Cages use their isolated proxies.',
    defaultFlow: 'System VPN Off',
    tone: 'neutral',
  },
]

const RULE_PACKS: Array<{
  key: string
  label: string
  desc: string
  tag: 'Direct' | 'VPN' | 'Block'
  defaultOn: boolean
}> = [
  {
    key: 'ru_direct',
    label: 'Russia Direct',
    desc: '.ru, .рф, Sber, T-Bank, Yandex, VK, Gosuslugi, Ozon, WB, Avito',
    tag: 'Direct',
    defaultOn: true,
  },
  {
    key: 'ai_caged_apps',
    label: 'AI Desktop & CLI Apps',
    desc: 'T3 Code, Antigravity, Claude, ChatGPT, Cursor, Windsurf, Codex',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'google_antigravity',
    label: 'Google & Gemini',
    desc: 'antigravity.google, googleapis.com, google.com, recaptcha.net',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'youtube_media',
    label: 'YouTube, Discord & Social',
    desc: 'YouTube, Discord, Instagram, X/Twitter, Spotify',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'openai_codex',
    label: 'OpenAI & ChatGPT',
    desc: 'chatgpt.com, openai.com, oaistatic.com, sora.com',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'anthropic_claude',
    label: 'Anthropic & Claude',
    desc: 'claude.ai, anthropic.com, claude.com',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'cursor_dev',
    label: 'Cursor, Windsurf & OpenRouter',
    desc: 'cursor.com, windsurf.com, openrouter.ai, perplexity.ai, grok.com',
    tag: 'VPN',
    defaultOn: true,
  },
  {
    key: 'docker_dev',
    label: 'Docker, GitHub & Registries',
    desc: 'docker.io, ghcr.io, gcr.io, npmjs.org, pypi.org, crates.io',
    tag: 'VPN',
    defaultOn: false,
  },
  {
    key: 'telegram_proxy',
    label: 'Telegram via VPN',
    desc: 'Routes Telegram app & DC IP subnets through VPN (Off = Direct)',
    tag: 'VPN',
    defaultOn: false,
  },
  {
    key: 'block_quic_stun',
    label: 'Block QUIC & WebRTC STUN',
    desc: 'Forces TCP/TLS and blocks raw UDP STUN IP leaks',
    tag: 'Block',
    defaultOn: false,
  },
]

const QUICK_RULE_PRESETS: Array<{
  label: string
  match_type: CustomRouteRule['match_type']
  value: string
  outbound: CustomRouteRule['outbound']
}> = [
  { label: 'RU Streaming → Direct', match_type: 'domain_suffix', value: 'kinopoisk.ru, rutube.ru, ivi.ru, okko.tv, wink.ru', outbound: 'direct' },
  { label: 'YouTube → VPN', match_type: 'domain_suffix', value: 'youtube.com, googlevideo.com, ytimg.com, youtu.be', outbound: 'proxy' },
  { label: 'Discord → VPN', match_type: 'domain_suffix', value: 'discord.com, discordapp.com, discord.gg, discord.media', outbound: 'proxy' },
  { label: 'Docker Hub → VPN', match_type: 'domain_suffix', value: 'docker.io, docker.com, ghcr.io, gcr.io', outbound: 'proxy' },
  { label: 'Telegram → Direct', match_type: 'process_name', value: 'Telegram', outbound: 'direct' },
]

const DOH_PRESETS = [
  { label: 'Cloudflare', val: '1.1.1.1', desc: 'Fastest global Anycast DoH inside tunnel' },
  { label: 'Quad9 Security', val: '9.9.9.9', desc: 'Blocks malicious & phishing domains' },
  { label: 'AdGuard DNS', val: 'dns.adguard-dns.com', desc: 'Filters ads & trackers at DNS level' },
  { label: 'Google DoH', val: '8.8.8.8', desc: 'Google public encrypted DNS' },
]

const COMMON_MAC_APPS = [
  'T3 Code',
  'Antigravity',
  'agy',
  'Claude',
  'ChatGPT',
  'Cursor',
  'Windsurf',
  'codex',
  'Perplexity',
  'Notion',
  'Telegram',
  'Safari',
  'Brave Browser',
  'OrbStack',
  'Docker',
]

function inferMatchType(raw: string): {
  matchType: CustomRouteRule['match_type']
  cleaned: string
} {
  const s = raw.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s)) {
    return { matchType: 'ip_cidr', cleaned: s.includes('/') ? s : `${s}/32` }
  }
  if (/^\d{2,5}$/.test(s)) {
    return { matchType: 'port', cleaned: s }
  }
  if (s.startsWith('/')) {
    return { matchType: 'process_path', cleaned: s }
  }
  if (!s.includes('.') && /^[A-Za-z][A-Za-z0-9 _-]{1,30}$/.test(s) && s !== 'ru' && s !== 'su') {
    if (COMMON_MAC_APPS.some((a) => a.toLowerCase() === s.toLowerCase())) {
      return { matchType: 'process_name', cleaned: s }
    }
  }
  const cleanDomain = s
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .replace(/^\*\./, '')
    .replace(/^\./, '')
  return { matchType: 'domain_suffix', cleaned: cleanDomain || s }
}

function humanMatchType(t: CustomRouteRule['match_type']): { label: string; isApp: boolean } {
  switch (t) {
    case 'process_name':
    case 'process_path':
      return { label: 'App', isApp: true }
    case 'ip_cidr':
      return { label: 'IP / CIDR', isApp: false }
    case 'port':
      return { label: 'Port', isApp: false }
    case 'domain_keyword':
      return { label: 'Keyword', isApp: false }
    case 'protocol':
      return { label: 'Protocol', isApp: false }
    default:
      return { label: 'Site', isApp: false }
  }
}

export function RoutingKillSwitchView({ state, onRefreshState }: Props) {
  const [subTab, setSubTab] = useState<'routing' | 'dns' | 'pf'>('routing')

  const [mode, setMode] = useState<RoutingMode>(state.routing.mode)
  const [activeNodeID, setActiveNodeID] = useState(state.routing.active_node_id || '')
  const [transitStrategy, setTransitStrategy] = useState<TransitStrategy>(
    state.routing.transit_strategy || 'urltest',
  )
  const [exitHopNodeID, setExitHopNodeID] = useState(state.routing.exit_hop_node_id || '')
  const [tunIface, setTunIface] = useState(state.routing.tun_interface || 'utun99')
  const [physicalNIC, setPhysicalNIC] = useState(state.routing.physical_nic || '')

  const dnsInit = state.routing.dns
  const [remoteDoH, setRemoteDoH] = useState(
    dnsInit?.remote_doh || state.routing.remote_doh || '1.1.1.1',
  )
  const [backupDoHs, setBackupDoHs] = useState((dnsInit?.backup_dohs || ['9.9.9.9']).join('\n'))
  const [bootstrapDNS, setBootstrapDNS] = useState(
    (dnsInit?.bootstrap_servers || ['77.88.8.8', '9.9.9.9', '223.5.5.5']).join(', '),
  )
  const [dnsStrategy, setDnsStrategy] = useState(dnsInit?.strategy || 'ipv4_only')
  const [tunnelDirectQueries, setTunnelDirectQueries] = useState(Boolean(dnsInit?.tunnel_direct_queries))
  const [fakeIP, setFakeIP] = useState(Boolean(dnsInit?.fake_ip))
  const [blockDoT853, setBlockDoT853] = useState(dnsInit?.block_dot_853 ?? true)
  const [blockedDomains, setBlockedDomains] = useState((dnsInit?.blocked_domains || []).join('\n'))
  const [staticHostsText, setStaticHostsText] = useState(
    Object.entries(dnsInit?.static_hosts || {})
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  )

  const [rulePacks, setRulePacks] = useState<Record<string, boolean>>(() => {
    const defaults: Record<string, boolean> = {}
    for (const p of RULE_PACKS) defaults[p.key] = p.defaultOn
    return { ...defaults, ...(state.routing.rule_packs || {}) }
  })
  const [customRules, setCustomRules] = useState<CustomRouteRule[]>(
    state.routing.custom_rules || [],
  )
  const [quickInput, setQuickInput] = useState('')
  const [builderKind, setBuilderKind] = useState<'site' | 'app' | 'network'>('site')
  const [quickOutbound, setQuickOutbound] = useState<CustomRouteRule['outbound']>('proxy')
  const [ruleFilter, setRuleFilter] = useState<'all' | 'apps' | 'sites' | 'proxy' | 'direct' | 'block'>('all')
  const [ruleSearch, setRuleSearch] = useState('')

  const [proxyDomains, setProxyDomains] = useState((state.routing.proxy_domains || []).join('\n'))
  const [directDomains, setDirectDomains] = useState((state.routing.direct_domains || []).join('\n'))
  const [showDomainLists, setShowDomainLists] = useState(false)
  const [showAdvancedDNS, setShowAdvancedDNS] = useState(false)
  const [showPfCode, setShowPfCode] = useState(false)
  const [needsTunnelReload, setNeedsTunnelReload] = useState(false)

  const [simQuery, setSimQuery] = useState('')
  const [simProc, setSimProc] = useState('')
  const [simResult, setSimResult] = useState<RouteSimulationResult | null>(null)

  const [ksPreview, setKsPreview] = useState<KillSwitchPreview | null>(null)
  const [busySys, setBusySys] = useState('')
  const [savedFlash, setSavedFlash] = useState(false)
  const [copiedKey, setCopiedKey] = useState('')
  const [banner, setBanner] = useState('')
  const [error, setError] = useState('')

  const lastRoutingSig = useRef<string>('')
  useEffect(() => {
    const r = state.routing
    const sig = JSON.stringify({
      node: r.active_node_id || '',
      mode: r.mode,
      ds: r.dns?.strategy || 'ipv4_only',
      doh: r.dns?.remote_doh || r.remote_doh || '1.1.1.1',
      tdq: Boolean(r.dns?.tunnel_direct_queries),
      fip: Boolean(r.dns?.fake_ip),
      dot: r.dns?.block_dot_853 ?? true,
    })
    if (sig === lastRoutingSig.current) return
    lastRoutingSig.current = sig
    setActiveNodeID(r.active_node_id || '')
    setMode(r.mode)
    setDnsStrategy(r.dns?.strategy || 'ipv4_only')
    setRemoteDoH(r.dns?.remote_doh || r.remote_doh || '1.1.1.1')
    setTunnelDirectQueries(Boolean(r.dns?.tunnel_direct_queries))
    setFakeIP(Boolean(r.dns?.fake_ip))
    setBlockDoT853(r.dns?.block_dot_853 ?? true)
  }, [state.routing])

  useEffect(() => {
    fetchKillSwitchPreview()
      .then(setKsPreview)
      .catch(() => {})
  }, [state.kill_switch.protected_ranges, state.kill_switch.mode, state.routing.tun_interface, state.nodes.length])

  const appCandidates = useMemo(() => {
    const names = new Set<string>(COMMON_MAC_APPS)
    for (const a of state.environment.desktop_apps || []) {
      if (a.name) names.add(a.name)
    }
    return Array.from(names).sort((a, b) => a.localeCompare(b))
  }, [state.environment.desktop_apps])

  function parseStaticHosts(text: string): Record<string, string> {
    const out: Record<string, string> = {}
    for (const line of text.split('\n')) {
      const t = line.trim()
      if (!t || t.startsWith('#')) continue
      const eq = t.indexOf('=')
      if (eq > 0) {
        const host = t.slice(0, eq).trim().toLowerCase()
        const ip = t.slice(eq + 1).trim()
        if (host && ip) out[host] = ip
      }
    }
    return out
  }

  function buildPayload(
    overrides?: Partial<{
      mode: RoutingMode
      activeNodeID: string
      transitStrategy: TransitStrategy
      exitHopNodeID: string
      remoteDoH: string
      dnsStrategy: string
      tunnelDirectQueries: boolean
      fakeIP: boolean
      blockDoT853: boolean
      rulePacks: Record<string, boolean>
      customRules: CustomRouteRule[]
    }>,
  ): RoutingConfig {
    const nextDoH = (overrides?.remoteDoH ?? remoteDoH).trim() || '1.1.1.1'
    const backups = backupDoHs
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    const bootstraps = bootstrapDNS
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)

    const chosenNode = (overrides?.activeNodeID ?? activeNodeID) || undefined
    const curPool = state.routing.transit_node_ids || []
    const nextPool =
      overrides?.activeNodeID && chosenNode
        ? [chosenNode]
        : chosenNode
          ? curPool.length > 1
            ? [chosenNode, ...curPool.filter((id) => id !== chosenNode)]
            : [chosenNode]
          : curPool

    return {
      mode: overrides?.mode ?? mode,
      active_node_id: chosenNode,
      transit_node_ids: nextPool,
      transit_strategy: overrides?.transitStrategy ?? transitStrategy,
      exit_hop_node_id: (overrides?.exitHopNodeID ?? exitHopNodeID) || undefined,
      tun_interface: tunIface.trim() || 'utun99',
      physical_nic: physicalNIC.trim() || undefined,
      remote_doh: nextDoH,
      backup_dohs: backups,
      dns: {
        bootstrap_servers: bootstraps.length > 0 ? bootstraps : ['77.88.8.8', '9.9.9.9'],
        remote_doh: nextDoH,
        backup_dohs: backups,
        strategy: overrides?.dnsStrategy ?? dnsStrategy,
        tunnel_direct_queries: overrides?.tunnelDirectQueries ?? tunnelDirectQueries,
        fake_ip: overrides?.fakeIP ?? fakeIP,
        block_dot_853: overrides?.blockDoT853 ?? blockDoT853,
        blocked_domains: blockedDomains
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        static_hosts: parseStaticHosts(staticHostsText),
      },
      rule_packs: overrides?.rulePacks ?? rulePacks,
      custom_rules: overrides?.customRules ?? customRules,
      proxy_domains: proxyDomains
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
      direct_domains: directDomains
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
    }
  }

  const sys = state.system
  const tunRunning = Boolean(sys?.tun_running)
  const pfArmed = Boolean(sys?.pf_enabled)

  async function persistConfig(cfg: RoutingConfig, notify = false) {
    setError('')
    try {
      await updateRouting(cfg)
      setSavedFlash(true)
      setTimeout(() => setSavedFlash(false), 1400)
      if (tunRunning) setNeedsTunnelReload(true)
      if (notify) setBanner('Routing rules saved.')
      await onRefreshState()
      fetchKillSwitchPreview().then(setKsPreview).catch(() => {})
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings')
    }
  }

  async function handleApplyLiveTunnel() {
    setBusySys('reload')
    setError('')
    try {
      await updateRouting(buildPayload())
      await startSystemTUN()
      setNeedsTunnelReload(false)
      setBanner('Applied updated routing rules to active VPN tunnel.')
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reload active tunnel')
    } finally {
      setBusySys('')
    }
  }

  const draftRule = useMemo(() => {
    const raw = quickInput.trim()
    if (!raw) return null
    if (builderKind === 'app') {
      return {
        matchType: (raw.startsWith('/') ? 'process_path' : 'process_name') as CustomRouteRule['match_type'],
        value: raw,
        humanDesc: `App "${raw}"`,
      }
    }
    if (builderKind === 'network') {
      if (/^\d{1,5}$/.test(raw)) {
        return { matchType: 'port' as const, value: raw, humanDesc: `Port ${raw}` }
      }
      const cidr = raw.includes('/') ? raw : `${raw}/32`
      return { matchType: 'ip_cidr' as const, value: cidr, humanDesc: `IP / Subnet ${cidr}` }
    }
    // Website / Domain mode: clean pasted URLs, wildcard prefixes, or comma-separated domains
    const parts = raw
      .split(',')
      .map((s) =>
        s
          .trim()
          .replace(/^https?:\/\//i, '')
          .replace(/\/.*$/, '')
          .replace(/^\*\./, '')
          .replace(/^\./, '')
          .toLowerCase(),
      )
      .filter(Boolean)
    const cleaned = parts.join(', ')
    if (!cleaned) return null
    // If user typed an IP or CIDR inside the site field by habit, still handle it gracefully!
    if (parts.length === 1 && /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(parts[0])) {
      const inferred = inferMatchType(parts[0])
      return { matchType: inferred.matchType, value: inferred.cleaned, humanDesc: `IP / Subnet ${inferred.cleaned}` }
    }
    return {
      matchType: 'domain_suffix' as const,
      value: cleaned,
      humanDesc:
        parts.length > 1
          ? `Sites ${parts.map((p) => `"${p}"`).join(', ')}`
          : `Site "${cleaned}" & subdomains`,
    }
  }, [quickInput, builderKind])

  const existingDraftMatch = useMemo(() => {
    if (!draftRule) return null
    return (
      customRules.find(
        (r) =>
          r.match_type === draftRule.matchType &&
          r.value.toLowerCase() === draftRule.value.toLowerCase(),
      ) ?? null
    )
  }, [draftRule, customRules])

  async function handleQuickAddRule(e: React.FormEvent) {
    e.preventDefault()
    if (!draftRule) return

    let next: CustomRouteRule[]
    if (existingDraftMatch) {
      next = customRules.map((r) =>
        r.id === existingDraftMatch.id ? { ...r, enabled: true, outbound: quickOutbound } : r,
      )
    } else {
      const rule: CustomRouteRule = {
        id: `rule-${Date.now().toString(36)}`,
        name: `${draftRule.value} → ${quickOutbound}`,
        enabled: true,
        match_type: draftRule.matchType,
        value: draftRule.value,
        outbound: quickOutbound,
      }
      next = [rule, ...customRules]
    }
    setCustomRules(next)
    setQuickInput('')
    await persistConfig(buildPayload({ customRules: next }))
  }

  async function handleQuickAddApp(appName: string) {
    if (!appName) return
    const existing = customRules.find(
      (r) => r.match_type === 'process_name' && r.value.toLowerCase() === appName.toLowerCase(),
    )
    let next: CustomRouteRule[]
    if (existing) {
      next = customRules.map((r) =>
        r.id === existing.id ? { ...r, enabled: true, outbound: quickOutbound } : r,
      )
    } else {
      const rule: CustomRouteRule = {
        id: `app-${appName.toLowerCase().replace(/\s+/g, '-')}-${Date.now().toString(36)}`,
        name: appName,
        enabled: true,
        match_type: 'process_name',
        value: appName,
        outbound: quickOutbound,
      }
      next = [rule, ...customRules]
    }
    setCustomRules(next)
    await persistConfig(buildPayload({ customRules: next }))
  }

  async function handleAddPresetChip(preset: (typeof QUICK_RULE_PRESETS)[number]) {
    const exists = customRules.some(
      (r) => r.match_type === preset.match_type && r.value === preset.value && r.outbound === preset.outbound,
    )
    if (exists) return
    const rule: CustomRouteRule = {
      id: `preset-${Date.now().toString(36)}`,
      name: preset.label,
      enabled: true,
      match_type: preset.match_type,
      value: preset.value,
      outbound: preset.outbound,
    }
    const next = [rule, ...customRules]
    setCustomRules(next)
    await persistConfig(buildPayload({ customRules: next }))
  }

  async function runSimulationFor(query: string, proc = simProc) {
    const q = query.trim()
    if (!q && !proc.trim()) return
    setSimQuery(q)
    await persistConfig(buildPayload())
    try {
      const res = await simulateRoute(q || 'example.com', proc.trim())
      setSimResult(res)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Route test failed')
    }
  }

  async function handleToggleTUN(start: boolean) {
    setBusySys('tun')
    setError('')
    setBanner('')
    try {
      await persistConfig(buildPayload())
      if (start) {
        await startSystemTUN()
        setNeedsTunnelReload(false)
      } else {
        await stopSystemTUN()
      }
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'System VPN toggle failed')
    } finally {
      setBusySys('')
    }
  }

  async function handleTogglePF(enable: boolean) {
    setBusySys('pf')
    setError('')
    setBanner('')
    try {
      if (enable) {
        const res = await enablePFKillSwitch()
        setBanner(`Kernel Kill Switch armed on ${res.anchor}.`)
      } else {
        await disablePFKillSwitch()
        setBanner('Kernel Kill Switch disarmed.')
      }
      await onRefreshState()
      fetchKillSwitchPreview().then(setKsPreview).catch(() => {})
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Kill Switch toggle failed')
    } finally {
      setBusySys('')
    }
  }

  async function handleSwitchKSMode(nextMode: KillSwitchMode) {
    setBusySys('ksmode')
    setError('')
    setBanner('')
    try {
      const prev = await updateKillSwitchMode(nextMode)
      setKsPreview(prev)
      setBanner(
        nextMode === 'strict'
          ? 'Kill Switch mode set to Full Internet Lock.'
          : 'Kill Switch mode set to AI & Google CIDRs Only.',
      )
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to switch Kill Switch mode')
    } finally {
      setBusySys('')
    }
  }

  async function handleSyncCIDRs() {
    setBusySys('cidr')
    setError('')
    setBanner('')
    try {
      const prev = await syncGoogleCIDRs()
      setKsPreview(prev)
      setBanner(`Synced ${prev.prefix_count} Google & AI CIDR blocks.`)
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CIDR sync failed')
    } finally {
      setBusySys('')
    }
  }

  const activePacksCount = useMemo(
    () => RULE_PACKS.filter((p) => Boolean(rulePacks[p.key])).length,
    [rulePacks],
  )
  const enabledCustomCount = useMemo(
    () => customRules.filter((r) => r.enabled).length,
    [customRules],
  )
  const appRulesCount = useMemo(
    () => customRules.filter((r) => humanMatchType(r.match_type).isApp).length,
    [customRules],
  )
  const siteRulesCount = customRules.length - appRulesCount

  const visibleCustomRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase()
    return customRules.filter((r) => {
      const info = humanMatchType(r.match_type)
      if (ruleFilter === 'apps' && !info.isApp) return false
      if (ruleFilter === 'sites' && info.isApp) return false
      if (ruleFilter === 'proxy' && r.outbound !== 'proxy') return false
      if (ruleFilter === 'direct' && r.outbound !== 'direct') return false
      if (ruleFilter === 'block' && r.outbound !== 'block') return false
      if (!q) return true
      return r.value.toLowerCase().includes(q) || r.name.toLowerCase().includes(q)
    })
  }, [customRules, ruleFilter, ruleSearch])

  const activeModeMeta = MODE_CARDS.find((m) => m.id === mode) ?? MODE_CARDS[0]
  const effectiveNodeID = activeNodeID || state.nodes[0]?.id || ''

  return (
    <>
      <WindowToolbar
        title="Routing Rules"
        center={
          <div className="segmented" role="tablist" aria-label="Network configuration sections">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'routing'}
              className={subTab === 'routing' ? 'active' : ''}
              onClick={() => setSubTab('routing')}
            >
              Split Rules
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'dns'}
              className={subTab === 'dns' ? 'active' : ''}
              onClick={() => setSubTab('dns')}
            >
              DNS &amp; IPv6
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'pf'}
              className={subTab === 'pf' ? 'active' : ''}
              onClick={() => setSubTab('pf')}
            >
              Kill Switch
            </button>
          </div>
        }
        trailing={
          <>
            {tunRunning && needsTunnelReload && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busySys === 'reload'}
                onClick={() => void handleApplyLiveTunnel()}
              >
                <RefreshCw size={12} className={busySys === 'reload' ? 'vn-spin-ico' : ''} />
                {busySys === 'reload' ? 'Applying…' : 'Apply to Active VPN'}
              </button>
            )}
            {savedFlash && (
              <span className="tag tag-ok">
                <Check size={11} /> Saved
              </span>
            )}
          </>
        }
      />

      <div className="canvas-body canvas-wide">
        {sys?.pf_orphan_detected && (
          <div className="notice notice-warn">
            <span>
              Kernel anchor <span className="mono">{state.kill_switch.anchor_name}</span> remained loaded from a previous session.
            </span>
            <button type="button" className="btn btn-sm" onClick={() => handleTogglePF(false)}>
              Flush Rules
            </button>
          </div>
        )}

        {error && <div className="notice notice-bad">{error}</div>}
        {banner && <div className="notice notice-ok">{banner}</div>}

        {/* ==================================================================
            TAB 1: CLEAR TRAFFIC FLOW, PACKS, CUSTOM RULES & LIVE CHECKER
           ================================================================== */}
        {subTab === 'routing' && (
          <div className="rt-stack">
            {/* 1. Traffic Mode Selector (4 Visual Cards) + System VPN Bar */}
            <section className="rt-section">
              <div className="rt-head">
                <div>
                  <h2 className="section-title">1. How Traffic Is Routed</h2>
                  <p className="rt-sub">
                    Pick a base strategy. VaultNet checks rules top to bottom: Custom Rules → Service Packs → Base Mode.
                  </p>
                </div>
                <div className="rt-pipeline-chip" title="Rule evaluation order">
                  <span>1. Custom ({enabledCustomCount})</span>
                  <ArrowRight size={11} />
                  <span>2. Packs ({activePacksCount})</span>
                  <ArrowRight size={11} />
                  <span className={`rt-pipe-end is-${activeModeMeta.tone}`}>{activeModeMeta.defaultFlow}</span>
                </div>
              </div>

              <div className="rt-mode-grid">
                {MODE_CARDS.map((card) => {
                  const active = mode === card.id
                  return (
                    <button
                      key={card.id}
                      type="button"
                      className={`rt-mode-card ${active ? 'is-active' : ''}`}
                      onClick={() => {
                        setMode(card.id)
                        void persistConfig(buildPayload({ mode: card.id }))
                      }}
                    >
                      <div className="rt-mode-top">
                        <span className="rt-mode-title">{card.title}</span>
                        {active && <Check size={14} className="rt-mode-check" />}
                      </div>
                      <p className="rt-mode-desc">{card.short}</p>
                    </button>
                  )
                })}
              </div>

              {/* Compact Live System VPN Control Bar */}
              <div className="rt-vpn-bar">
                <div className="rt-vpn-left">
                  <span className={`nx-pulse-dot ${tunRunning ? 'ok' : ''}`} />
                  <div>
                    <div className="rt-vpn-title">
                      System VPN <span className="mono rt-dim">({tunIface} via {physicalNIC || state.environment.physical_nic || 'en0'})</span>
                    </div>
                    <div className="rt-vpn-sub">
                      {tunRunning
                        ? 'Active — split rules are enforced system-wide'
                        : 'Standby — turn on to apply split routing across macOS'}
                    </div>
                  </div>
                </div>
                <div className="rt-vpn-right">
                  {state.nodes.length > 0 && (
                    <div style={{ width: 370, minWidth: 260, maxWidth: '100%', flex: '1 1 320px' }}>
                      <NodePicker
                        nodes={state.nodes}
                        value={effectiveNodeID}
                        disabled={busySys === 'tun'}
                        onChange={async (v) => {
                          setActiveNodeID(v)
                          await persistConfig(buildPayload({ activeNodeID: v }))
                          if (tunRunning) {
                            setBusySys('tun')
                            try {
                              await startSystemTUN()
                              setNeedsTunnelReload(false)
                              const chosen = state.nodes.find((n) => n.id === v)
                              setBanner(`Switched active VPN tunnel to ${chosen?.name || v}.`)
                              await onRefreshState()
                            } catch (err) {
                              setError(err instanceof Error ? err.message : 'Node switch failed')
                            } finally {
                              setBusySys('')
                            }
                          }
                        }}
                      />
                    </div>
                  )}
                  <ToggleSwitch
                    checked={tunRunning}
                    busy={busySys === 'tun'}
                    tone="ok"
                    disabled={state.nodes.length === 0 && !tunRunning}
                    ariaLabel="Toggle System VPN"
                    onChange={handleToggleTUN}
                  />
                </div>
              </div>
            </section>

            {/* 2. Instant Route Checker ("Where does a site or app go?") */}
            <section className="rt-tester-card">
              <div className="rt-tester-head">
                <span className="rt-tester-label">
                  <Search size={13} /> Where does a site or app go?
                </span>
                <div className="rt-chip-row">
                  {['ya.ru', 'gosuslugi.ru', 'youtube.com', 'chatgpt.com', 'claude.ai'].map((sample) => (
                    <button
                      key={sample}
                      type="button"
                      className="rt-mini-chip mono"
                      onClick={() => void runSimulationFor(sample)}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              </div>
              <form
                className="rt-tester-form"
                onSubmit={(e) => {
                  e.preventDefault()
                  void runSimulationFor(simQuery)
                }}
              >
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={simQuery}
                  onChange={(e) => setSimQuery(e.target.value)}
                  placeholder="Enter domain or IP (e.g. youtube.com, sberbank.ru, 1.1.1.1)"
                />
                <input
                  className="input"
                  style={{ width: 170 }}
                  value={simProc}
                  onChange={(e) => setSimProc(e.target.value)}
                  placeholder="App name (optional)"
                />
                <button type="submit" className="btn">
                  Check Route
                </button>
              </form>

              {simResult && (
                <div className={`rt-sim-result is-${simResult.outbound}`}>
                  <span className={`rt-dest-badge is-${simResult.outbound}`}>
                    {simResult.outbound === 'proxy'
                      ? 'VPN Tunnel'
                      : simResult.outbound === 'block'
                        ? 'Blocked'
                        : 'Direct (No VPN)'}
                  </span>
                  <span className="rt-sim-text">{simResult.explanation}</span>
                  <span className="rt-sim-meta mono">
                    {simResult.matched_rule} · DNS: {simResult.dns_server}
                  </span>
                </div>
              )}
            </section>

            {/* 3. Service & Region Packs (Clean 2-Column Grid) */}
            <section className="rt-section">
              <div className="rt-head">
                <div>
                  <h2 className="section-title">
                    2. Ready-Made Service Packs <span className="rt-count">{activePacksCount}/{RULE_PACKS.length} on</span>
                  </h2>
                  <p className="rt-sub">
                    Turn on common groups of websites and apps in one click.
                  </p>
                </div>
              </div>

              <div className="rt-pack-grid">
                {RULE_PACKS.map((p) => {
                  const enabled = Boolean(rulePacks[p.key])
                  const destKey = p.tag === 'VPN' ? 'proxy' : p.tag === 'Block' ? 'block' : 'direct'
                  return (
                    <div
                      key={p.key}
                      className={`rt-pack-card ${enabled ? 'is-on' : ''}`}
                    >
                      <div className="rt-pack-info">
                        <div className="rt-pack-top">
                          <span className="rt-pack-name">{p.label}</span>
                          <span className={`rt-dest-badge is-${destKey}`}>{p.tag}</span>
                        </div>
                        <div className="rt-pack-desc">{p.desc}</div>
                      </div>
                      <ToggleSwitch
                        size="sm"
                        checked={enabled}
                        ariaLabel={`Toggle ${p.label}`}
                        onChange={(val) => {
                          const next = { ...rulePacks, [p.key]: val }
                          setRulePacks(next)
                          void persistConfig(buildPayload({ rulePacks: next }))
                        }}
                      />
                    </div>
                  )
                })}
              </div>
            </section>

            {/* 4. Custom Rules (Apps & Sites) — Guided Builder + Filterable List */}
            <section className="rt-section">
              <div className="rt-head">
                <div>
                  <h2 className="section-title">
                    3. Your Custom Rules <span className="rt-count">{customRules.length}</span>
                  </h2>
                  <p className="rt-sub">
                    Highest priority — overrides service packs and default mode for specific websites, apps, or IPs.
                  </p>
                </div>
              </div>

              {/* Guided Step-by-Step Add Rule Builder */}
              <form className="rt-builder-card" onSubmit={handleQuickAddRule}>
                <div className="rt-builder-top">
                  <div className="rt-builder-tabs" role="tablist" aria-label="Rule target type">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={builderKind === 'site'}
                      className={`rt-builder-tab ${builderKind === 'site' ? 'is-active' : ''}`}
                      onClick={() => setBuilderKind('site')}
                    >
                      <Globe size={13} /> Website / Domain
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={builderKind === 'app'}
                      className={`rt-builder-tab ${builderKind === 'app' ? 'is-active' : ''}`}
                      onClick={() => setBuilderKind('app')}
                    >
                      <AppWindow size={13} /> macOS App
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={builderKind === 'network'}
                      className={`rt-builder-tab ${builderKind === 'network' ? 'is-active' : ''}`}
                      onClick={() => setBuilderKind('network')}
                    >
                      <Network size={13} /> IP / Subnet / Port
                    </button>
                  </div>

                  <div className="rt-dest-switch" role="group" aria-label="Rule destination">
                    {(
                      [
                        ['proxy', 'Via VPN'],
                        ['direct', 'Direct (No VPN)'],
                        ['block', 'Block'],
                      ] as const
                    ).map(([out, label]) => (
                      <button
                        key={out}
                        type="button"
                        className={`rt-dest-opt is-${out} ${quickOutbound === out ? 'is-active' : ''}`}
                        onClick={() => setQuickOutbound(out)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="rt-builder-row">
                  <input
                    className={`input ${builderKind === 'app' ? '' : 'mono'}`}
                    style={{ flex: 1 }}
                    placeholder={
                      builderKind === 'site'
                        ? 'Paste domain or link — e.g. youtube.com, kinopoisk.ru, or https://example.com'
                        : builderKind === 'app'
                          ? 'Type macOS app name — e.g. Telegram, Safari, Docker, or pick below'
                          : 'Enter IP, CIDR subnet, or port — e.g. 192.168.1.0/24, 1.1.1.1, or 443'
                    }
                    value={quickInput}
                    onChange={(e) => setQuickInput(e.target.value)}
                  />
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={!draftRule}
                  >
                    <Plus size={14} /> {existingDraftMatch ? 'Update Rule' : 'Add Rule'}
                  </button>
                </div>

                {/* Live Plain-Language Rule Preview */}
                {draftRule && (
                  <div className="rt-builder-preview">
                    <span className="rt-dim">
                      {existingDraftMatch ? 'Will update existing rule:' : 'New rule:'}
                    </span>
                    <strong style={{ color: 'var(--text)' }}>{draftRule.humanDesc}</strong>
                    <ArrowRight size={12} className="rt-dim" />
                    <span className={`rt-dest-badge is-${quickOutbound}`}>
                      {quickOutbound === 'proxy'
                        ? 'Via VPN'
                        : quickOutbound === 'direct'
                          ? 'Direct (No VPN)'
                          : 'Blocked'}
                    </span>
                  </div>
                )}

                {/* Contextual Quick-Pick Chips */}
                {builderKind === 'app' ? (
                  <div className="rt-builder-chips">
                    <span className="rt-dim" style={{ fontSize: 11.5 }}>Quick add app:</span>
                    {appCandidates.slice(0, 12).map((app) => {
                      const already = customRules.find(
                        (r) => r.match_type === 'process_name' && r.value.toLowerCase() === app.toLowerCase(),
                      )
                      return (
                        <button
                          key={app}
                          type="button"
                          className={`rt-mini-chip ${already ? 'is-added' : ''}`}
                          onClick={() => void handleQuickAddApp(app)}
                          title={
                            already
                              ? `Already routed (${already.outbound}) — click to set to ${quickOutbound}`
                              : `Add ${app} → ${quickOutbound}`
                          }
                        >
                          {already ? <Check size={10} /> : <Plus size={10} />} {app}
                        </button>
                      )
                    })}
                  </div>
                ) : (
                  <div className="rt-builder-chips">
                    <span className="rt-dim" style={{ fontSize: 11.5 }}>Popular templates:</span>
                    {QUICK_RULE_PRESETS.map((preset) => {
                      const already = customRules.some(
                        (r) => r.match_type === preset.match_type && r.value === preset.value,
                      )
                      return (
                        <button
                          key={preset.label}
                          type="button"
                          className={`rt-mini-chip ${already ? 'is-added' : ''}`}
                          disabled={already}
                          onClick={() => void handleAddPresetChip(preset)}
                        >
                          {already ? <Check size={10} /> : <Plus size={10} />} {preset.label}
                        </button>
                      )
                    })}
                  </div>
                )}
              </form>

              <div className="inset-group">
                {/* Filter Tabs + Search */}
                <div className="rt-filter-bar" style={{ borderTop: 0 }}>
                  <div className="rt-filter-pills">
                    {(
                      [
                        ['all', `All (${customRules.length})`],
                        ['apps', `Apps (${appRulesCount})`],
                        ['sites', `Sites & IPs (${siteRulesCount})`],
                        ['proxy', 'VPN'],
                        ['direct', 'Direct'],
                        ['block', 'Block'],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        className={`rt-filter-pill ${ruleFilter === key ? 'is-active' : ''}`}
                        onClick={() => setRuleFilter(key)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div style={{ position: 'relative', width: 185 }}>
                    <Search
                      size={12}
                      style={{
                        position: 'absolute',
                        left: 9,
                        top: '50%',
                        transform: 'translateY(-50%)',
                        color: 'var(--muted)',
                      }}
                    />
                    <input
                      className="input"
                      style={{ height: 28, paddingLeft: 26, fontSize: 12 }}
                      placeholder="Filter rules…"
                      value={ruleSearch}
                      onChange={(e) => setRuleSearch(e.target.value)}
                    />
                  </div>
                </div>

                {/* Rule List */}
                {visibleCustomRules.length === 0 ? (
                  <div className="rt-empty">
                    <span>
                      {customRules.length === 0
                        ? 'No custom rules yet. Use the builder above to route any website, macOS app, or IP.'
                        : 'No rules match this filter.'}
                    </span>
                  </div>
                ) : (
                  visibleCustomRules.map((r) => {
                    const kind = humanMatchType(r.match_type)
                    return (
                      <div
                        key={r.id}
                        className={`inset-row rt-rule-row ${!r.enabled ? 'is-muted' : ''}`}
                      >
                        <div className="row-leading" style={{ gap: 10 }}>
                          <ToggleSwitch
                            size="sm"
                            checked={r.enabled}
                            ariaLabel={`Toggle ${r.value}`}
                            onChange={(val) => {
                              const next = customRules.map((x) =>
                                x.id === r.id ? { ...x, enabled: val } : x,
                              )
                              setCustomRules(next)
                              void persistConfig(buildPayload({ customRules: next }))
                            }}
                          />
                          <span className="rt-rule-icon">
                            {kind.isApp ? <AppWindow size={14} /> : <Globe size={14} />}
                          </span>
                          <div style={{ minWidth: 0 }}>
                            <div className="row-title" style={{ gap: 7 }}>
                              <span className={kind.isApp ? '' : 'mono'} style={{ fontWeight: 550 }}>
                                {r.value}
                              </span>
                              <span className="rt-kind-pill">{kind.label}</span>
                            </div>
                          </div>
                        </div>

                        <div className="row-trailing" style={{ gap: 8 }}>
                          <div className="rt-dest-switch">
                            {(
                              [
                                ['proxy', 'VPN'],
                                ['direct', 'Direct'],
                                ['block', 'Block'],
                              ] as const
                            ).map(([out, label]) => (
                              <button
                                key={out}
                                type="button"
                                className={`rt-dest-opt is-${out} ${r.outbound === out ? 'is-active' : ''}`}
                                onClick={() => {
                                  const next = customRules.map((x) =>
                                    x.id === r.id ? { ...x, outbound: out } : x,
                                  )
                                  setCustomRules(next)
                                  void persistConfig(buildPayload({ customRules: next }))
                                }}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                          <button
                            type="button"
                            className="toolbar-icon-btn"
                            aria-label={`Delete ${r.value}`}
                            onClick={() => {
                              const next = customRules.filter((x) => x.id !== r.id)
                              setCustomRules(next)
                              void persistConfig(buildPayload({ customRules: next }))
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
            </section>

            {/* 5. Collapsible Raw Domain Lists (Power Users) */}
            <div className="inset-group">
              <div
                className="inset-row clickable"
                onClick={() => setShowDomainLists((v) => !v)}
              >
                <div className="row-leading">
                  <Layers size={14} style={{ color: 'var(--muted)' }} />
                  <div>
                    <div className="row-title">Bulk Domain Lists (Advanced)</div>
                    <div className="row-sub">
                      Paste multi-line lists of VPN or Direct domains
                    </div>
                  </div>
                </div>
                {showDomainLists ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </div>

              {showDomainLists && (
                <div style={{ padding: '4px 16px 16px' }}>
                  <div className="grid-2" style={{ marginBottom: 10 }}>
                    <div>
                      <label className="field-label">VPN Domains (1 per line)</label>
                      <textarea
                        className="textarea mono"
                        rows={5}
                        value={proxyDomains}
                        onChange={(e) => setProxyDomains(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label">Direct Domains (1 per line)</label>
                      <textarea
                        className="textarea mono"
                        rows={5}
                        value={directDomains}
                        onChange={(e) => setDirectDomains(e.target.value)}
                      />
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void persistConfig(buildPayload(), true)}
                  >
                    Save Domain Lists
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ==================================================================
            TAB 2: DNS & IPv6 STRATEGY
           ================================================================== */}
        {subTab === 'dns' && (
          <div className="rt-stack">
            <section className="rt-section">
              <div className="rt-head">
                <div>
                  <h2 className="section-title">Tunnel DNS-over-HTTPS Provider</h2>
                  <p className="rt-sub">All tunneled DNS lookups are encrypted inside your VPN connection.</p>
                </div>
              </div>

              <div className="rt-mode-grid">
                {DOH_PRESETS.map((p) => {
                  const selected = remoteDoH === p.val
                  return (
                    <button
                      key={p.val}
                      type="button"
                      className={`rt-mode-card ${selected ? 'is-active' : ''}`}
                      onClick={() => {
                        setRemoteDoH(p.val)
                        void persistConfig(buildPayload({ remoteDoH: p.val }))
                      }}
                    >
                      <div className="rt-mode-top">
                        <span className="rt-mode-title">{p.label}</span>
                        {selected && <Check size={14} className="rt-mode-check" />}
                      </div>
                      <p className="rt-mode-desc">
                        <span className="mono">{p.val}</span> · {p.desc}
                      </p>
                    </button>
                  )
                })}
              </div>
            </section>

            <section className="rt-section">
              <div className="rt-head">
                <div>
                  <h2 className="section-title">IPv4 / IPv6 &amp; Leak Protection</h2>
                </div>
              </div>

              <div className="inset-group">
                <div className="inset-row" style={{ flexWrap: 'wrap', gap: 10 }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">IP Stack Strategy (IPv4 / IPv6)</div>
                      <div className="row-sub">
                        {dnsStrategy === 'prefer_ipv6'
                          ? 'Prefers IPv6 (AAAA) for AI & tunnel domains with automatic IPv4 fallback.'
                          : dnsStrategy === 'prefer_ipv4'
                            ? 'Allows dual-stack IPv6 fallback while resolving tunnel domains IPv4-first.'
                            : 'Forces IPv4-only resolution and drops ::/0 IPv6 traffic inside TUN.'}
                      </div>
                    </div>
                  </div>
                  <div className="segmented" role="group" aria-label="DNS IP strategy">
                    {(
                      [
                        ['ipv4_only', 'IPv4 Only'],
                        ['prefer_ipv4', 'Prefer IPv4'],
                        ['prefer_ipv6', 'Prefer IPv6'],
                      ] as const
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={dnsStrategy === val ? 'active' : ''}
                        onClick={() => {
                          setDnsStrategy(val)
                          void persistConfig(buildPayload({ dnsStrategy: val }))
                        }}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Use tunnel DNS for direct sites</div>
                      <div className="row-sub">
                        Sends captured DNS lookups through encrypted tunnel DoH even for direct sites (reconnect System VPN to apply).
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={tunnelDirectQueries}
                    ariaLabel="Use tunnel DNS for direct sites"
                    onChange={(val) => {
                      setTunnelDirectQueries(val)
                      void persistConfig(buildPayload({ tunnelDirectQueries: val }))
                    }}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Block Port 853 (DNS-over-TLS Bypass)</div>
                      <div className="row-sub">Rejects direct port 853 DoT traffic outside the tunnel.</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={blockDoT853}
                    ariaLabel="Toggle Block Port 853"
                    onChange={(val) => {
                      setBlockDoT853(val)
                      void persistConfig(buildPayload({ blockDoT853: val }))
                    }}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">FakeIP Mapping (198.18.0.0/15)</div>
                      <div className="row-sub">Maps proxied domains to synthetic IPs so TUN preserves hostnames for clean IPv6 routing and fast lookups; direct local domains keep real IPs.</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={fakeIP}
                    ariaLabel="Toggle FakeIP"
                    onChange={(val) => {
                      setFakeIP(val)
                      void persistConfig(buildPayload({ fakeIP: val }))
                    }}
                  />
                </div>
              </div>
            </section>

            {/* Collapsible Advanced DNS & Interface Overrides */}
            <div className="inset-group">
              <div
                className="inset-row clickable"
                onClick={() => setShowAdvancedDNS((v) => !v)}
              >
                <div className="row-leading">
                  <Network size={14} style={{ color: 'var(--muted)' }} />
                  <div>
                    <div className="row-title">Advanced DNS, Multi-Hop &amp; Interface Overrides</div>
                    <div className="row-sub">
                      Custom DoH, bootstrap DNS, blocked domains, static hosts, and TUN/NIC bindings
                    </div>
                  </div>
                </div>
                {showAdvancedDNS ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </div>

              {showAdvancedDNS && (
                <div style={{ padding: '6px 16px 16px' }}>
                  <div className="grid-2" style={{ marginBottom: 12 }}>
                    <div>
                      <label className="field-label">Custom Primary DoH</label>
                      <input
                        className="input mono"
                        value={remoteDoH}
                        onChange={(e) => setRemoteDoH(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label">Direct Bootstrap DNS (UDP)</label>
                      <input
                        className="input mono"
                        value={bootstrapDNS}
                        onChange={(e) => setBootstrapDNS(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label">TUN Interface</label>
                      <input
                        className="input mono"
                        value={tunIface}
                        onChange={(e) => setTunIface(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label">
                        Physical NIC Override (Auto: {state.environment.physical_nic || 'en0'})
                      </label>
                      <input
                        className="input mono"
                        value={physicalNIC}
                        onChange={(e) => setPhysicalNIC(e.target.value)}
                        placeholder={state.environment.physical_nic || 'en0'}
                      />
                    </div>
                  </div>

                  <div className="grid-2" style={{ marginBottom: 12 }}>
                    <div>
                      <label className="field-label">Pinned Final Exit (Multi-Hop)</label>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Pinned Final Exit"
                        value={exitHopNodeID}
                        options={[
                          { value: '', label: 'None (Single Hop)' },
                          ...state.nodes.map((n) => ({
                            value: n.id,
                            label: n.name,
                            meta: n.protocol.toUpperCase(),
                          })),
                        ]}
                        onChange={setExitHopNodeID}
                      />
                    </div>
                    <div>
                      <label className="field-label">Transit Pool Strategy</label>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Transit Pool Strategy"
                        value={transitStrategy}
                        options={[
                          { value: 'urltest', label: 'Lowest Latency' },
                          { value: 'fallback', label: 'Strict Priority Failover' },
                        ]}
                        onChange={(v) => setTransitStrategy(v as TransitStrategy)}
                      />
                    </div>
                  </div>

                  <div className="grid-3" style={{ marginBottom: 12 }}>
                    <div>
                      <label className="field-label">Backup DoH Servers</label>
                      <textarea
                        className="textarea mono"
                        rows={3}
                        value={backupDoHs}
                        onChange={(e) => setBackupDoHs(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="field-label">Blocked Domains</label>
                      <textarea
                        className="textarea mono"
                        rows={3}
                        value={blockedDomains}
                        onChange={(e) => setBlockedDomains(e.target.value)}
                        placeholder="doubleclick.net"
                      />
                    </div>
                    <div>
                      <label className="field-label">Static Hosts (domain=ip)</label>
                      <textarea
                        className="textarea mono"
                        rows={3}
                        value={staticHostsText}
                        onChange={(e) => setStaticHostsText(e.target.value)}
                        placeholder="dev.local=10.0.0.12"
                      />
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => void persistConfig(buildPayload(), true)}
                    >
                      Save Overrides
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ==================================================================
            TAB 3: MACOS KERNEL PF KILL SWITCH
           ================================================================== */}
        {subTab === 'pf' && (
          <div className="rt-stack">
            <div className={`rt-ks-hero ${pfArmed ? 'is-armed' : ''}`}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <div className={`rt-ks-icon ${pfArmed ? 'is-armed' : ''}`}>
                  {pfArmed ? <ShieldCheck size={20} /> : <Shield size={20} />}
                </div>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 15 }}>macOS Kernel Kill Switch</strong>
                    <span className={`tag ${pfArmed ? 'tag-ok' : 'tag-neutral'}`}>
                      {pfArmed ? `Armed · ${sys?.pf_rule_count || 0} rules` : 'Disarmed'}
                    </span>
                    <span className="tag tag-neutral mono">
                      {ksPreview?.anchor_name || state.kill_switch.anchor_name || 'com.apple/vaultnet.ks'}
                    </span>
                  </div>
                  <p className="rt-sub" style={{ marginTop: 3 }}>
                    Blocks direct non-VPN leaks at the macOS pf firewall level if your tunnel drops unexpectedly.
                  </p>
                </div>
              </div>
              <div className="row-trailing">
                {(ksPreview?.mode || state.kill_switch.mode) === 'targeted' && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={handleSyncCIDRs}
                    disabled={busySys !== ''}
                  >
                    <RefreshCw size={12} className={busySys === 'cidr' ? 'vn-spin-ico' : ''} /> Sync CIDRs
                  </button>
                )}
                <ToggleSwitch
                  checked={pfArmed}
                  busy={busySys === 'pf'}
                  tone="ok"
                  ariaLabel="Toggle pf Kill Switch"
                  onChange={handleTogglePF}
                />
              </div>
            </div>

            <div className="rt-mode-grid" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))' }}>
              {(
                [
                  {
                    id: 'strict' as KillSwitchMode,
                    title: 'Full Internet Lock',
                    desc: 'Zero internet packets leave your Mac outside the VPN tunnel (LAN & VPN server IPs stay exempt).',
                    icon: Lock,
                  },
                  {
                    id: 'targeted' as KillSwitchMode,
                    title: 'AI & Google CIDRs Only',
                    desc: `Blocks direct traffic to ${ksPreview?.prefix_count ?? state.kill_switch.protected_ranges} Google, OpenAI & Anthropic subnets while .ru stays accessible.`,
                    icon: Sparkles,
                  },
                ]
              ).map((opt) => {
                const active = (ksPreview?.mode || state.kill_switch.mode || 'strict') === opt.id
                const Icon = opt.icon
                return (
                  <button
                    key={opt.id}
                    type="button"
                    disabled={busySys !== ''}
                    className={`rt-mode-card ${active ? 'is-active' : ''}`}
                    onClick={() => void handleSwitchKSMode(opt.id)}
                  >
                    <div className="rt-mode-top">
                      <span className="rt-mode-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <Icon size={14} /> {opt.title}
                      </span>
                      {active && <Check size={14} className="rt-mode-check" />}
                    </div>
                    <p className="rt-mode-desc">{opt.desc}</p>
                  </button>
                )
              })}
            </div>

            {ksPreview && ksPreview.safety_notes.length > 0 && (
              <div className="inset-group">
                {ksPreview.safety_notes.map((note, idx) => (
                  <div key={idx} className="inset-row" style={{ minHeight: 36 }}>
                    <div className="row-leading">
                      <ShieldAlert size={14} style={{ color: 'var(--vn-ok)', flexShrink: 0 }} />
                      <span style={{ fontSize: 12.5, color: 'var(--vn-text-2)' }}>{note}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {ksPreview && (
              <div className="card" style={{ padding: 16 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: 10,
                  }}
                >
                  <strong style={{ fontSize: 13 }}>Privileged Helper Command</strong>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => setShowPfCode((v) => !v)}
                  >
                    {showPfCode ? (
                      <>
                        Hide pf Anchor <ChevronUp size={12} />
                      </>
                    ) : (
                      <>
                        Inspect pf Anchor… <ChevronDown size={12} />
                      </>
                    )}
                  </button>
                </div>

                <div className="cmd-row">
                  <div className="cmd-text">{ksPreview.enable_command}</div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={async () => {
                      await navigator.clipboard.writeText(ksPreview.enable_command)
                      setCopiedKey('ks')
                      setTimeout(() => setCopiedKey(''), 1400)
                    }}
                  >
                    <Copy size={12} /> {copiedKey === 'ks' ? 'Copied' : 'Copy'}
                  </button>
                </div>

                {showPfCode && (
                  <pre className="code-block" style={{ marginTop: 10 }}>
                    {ksPreview.anchor_content}
                  </pre>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </>
  )
}
