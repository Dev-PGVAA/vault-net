import { useEffect, useMemo, useRef, useState } from 'react'
import type { Tab } from '../../App'
import type { AppStateResponse } from '../../types'

interface CommandItem {
  id: string
  title: string
  sub: string
  tag: string
  run: () => void
}

interface Props {
  open: boolean
  state: AppStateResponse | null
  onClose: () => void
  onNavigate: (tab: Tab) => void
  onTogglePrimary: () => void
  onToggleHideIP: () => void
  onOpenGuide?: () => void
}

export function CommandPalette({
  open,
  state,
  onClose,
  onNavigate,
  onTogglePrimary,
  onToggleHideIP,
  onOpenGuide,
}: Props) {
  const [query, setQuery] = useState('')
  const [sel, setSel] = useState(0)
  const [mounted, setMounted] = useState(open)
  const inputRef = useRef<HTMLInputElement>(null)

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [
      {
        id: 'nav-connect',
        title: 'Go to Overview',
        sub: 'Manage System VPN tunnel, routing mode, and cages',
        tag: '⌘1',
        run: () => onNavigate('deck'),
      },
      {
        id: 'nav-nodes',
        title: 'Go to Subscriptions & Nodes',
        sub: 'Import from Happ, Clash, subscriptions, or proxy links',
        tag: '⌘2',
        run: () => onNavigate('aggregator'),
      },
      {
        id: 'nav-routing',
        title: 'Go to Routing Rules',
        sub: 'Domain packs, macOS app rules, DoH, and pf Kill Switch',
        tag: '⌘3',
        run: () => onNavigate('routing'),
      },
      {
        id: 'nav-diag',
        title: 'Go to Diagnostics',
        sub: '21-service AI visibility audit, speed & ping test, 11-vector check',
        tag: '⌘4',
        run: () => onNavigate('tests'),
      },
      {
        id: 'nav-safeboxes',
        title: 'Go to Cages & Safeboxes',
        sub: 'Per-account isolated cages and CLI bindings',
        tag: '⌘5',
        run: () => onNavigate('safeboxes'),
      },
      {
        id: 'nav-setup',
        title: 'Go to VPS & Tools',
        sub: '1-click SSH Stealth VPS, configs, and CLI commands',
        tag: '⌘6',
        run: () => onNavigate('setup'),
      },
      {
        id: 'nav-settings',
        title: 'Open Settings',
        sub: 'Theme, network, DNS, Kill Switch, privacy, and system info',
        tag: '⌘,',
        run: () => onNavigate('settings'),
      },
      ...(onOpenGuide
        ? [
            {
              id: 'act-guide',
              title: 'Open Quick Start Guide',
              sub: 'Step-by-step walkthrough of VaultNet features',
              tag: 'Help',
              run: () => onOpenGuide(),
            },
          ]
        : []),
      {
        id: 'act-toggle',
        title: 'Toggle Primary Safebox Connection',
        sub: state?.vaults[0] ? state.vaults[0].name : 'Connect or disconnect active workspace',
        tag: 'Action',
        run: () => onTogglePrimary(),
      },
      {
        id: 'act-mask',
        title: 'Toggle IP Address Masking',
        sub: 'Hide or reveal exit IPv4/IPv6 addresses across UI',
        tag: 'Privacy',
        run: () => onToggleHideIP(),
      },
    ]

    for (const n of state?.nodes ?? []) {
      list.push({
        id: `node-${n.id}`,
        title: `Node: ${n.name}`,
        sub: `${n.protocol.toUpperCase()} · ${n.server}:${n.port}`,
        tag: n.source || 'Node',
        run: () => onNavigate('aggregator'),
      })
    }
    return list
  }, [state, onNavigate, onTogglePrimary, onToggleHideIP, onOpenGuide])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items
    return items.filter(
      (it) =>
        it.title.toLowerCase().includes(q) ||
        it.sub.toLowerCase().includes(q) ||
        it.tag.toLowerCase().includes(q),
    )
  }, [items, query])

  useEffect(() => {
    if (open) {
      setMounted(true)
      setQuery('')
      setSel(0)
      const f = window.setTimeout(() => inputRef.current?.focus(), 10)
      return () => window.clearTimeout(f)
    }
    if (!mounted) return
    const t = window.setTimeout(() => setMounted(false), 160)
    return () => window.clearTimeout(t)
  }, [open, mounted])

  if (!mounted) return null

  return (
    <div
      className="modal-backdrop"
      data-state={open ? 'open' : 'closing'}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
    >
      <div className="cmd-box" onClick={(e) => e.stopPropagation()}>
        <input
          ref={inputRef}
          className="cmd-input"
          placeholder="Type a command, screen, or node name…"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setSel(0)
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              onClose()
            } else if (e.key === 'ArrowDown') {
              e.preventDefault()
              setSel((s) => Math.min(filtered.length - 1, s + 1))
            } else if (e.key === 'ArrowUp') {
              e.preventDefault()
              setSel((s) => Math.max(0, s - 1))
            } else if (e.key === 'Enter' && filtered[sel]) {
              e.preventDefault()
              filtered[sel].run()
              onClose()
            }
          }}
        />

        <div className="cmd-results">
          {filtered.length === 0 ? (
            <div style={{ padding: '14px 12px', color: 'var(--subtle)', fontSize: 12.5 }}>
              No matching commands or nodes.
            </div>
          ) : (
            filtered.map((it, idx) => (
              <button
                key={it.id}
                type="button"
                className={`cmd-item ${idx === sel ? 'selected' : ''}`}
                onMouseEnter={() => setSel(idx)}
                onClick={() => {
                  it.run()
                  onClose()
                }}
              >
                <div>
                  <div style={{ fontWeight: 500 }}>{it.title}</div>
                  <div className="cmd-sub">{it.sub}</div>
                </div>
                <span className="tag">{it.tag}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
