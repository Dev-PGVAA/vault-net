import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronsUpDown } from 'lucide-react'
import type { ProxyNode } from '../../types'
import { CountryBadge, stripLeadingFlag } from './CountryBadge'

/** Name without leading flag; trailing "(TCP)"-style tag split out as a variant unless redundant with proto badge. */
function splitName(n: ProxyNode, protoBadge: string): { title: string; variant?: string } {
  const clean = stripLeadingFlag(n.name)
  const m = clean.match(/^(.*?)\s*\(([A-Z0-9_-]{2,12})\)$/)
  if (!m) return { title: clean }
  const v = m[2].toUpperCase()
  const normProto = protoBadge.toUpperCase()
  const redundant =
    normProto.includes(v) ||
    (v === 'HYSTERIA' && n.protocol === 'hysteria2') ||
    (v === 'HY2' && n.protocol === 'hysteria2') ||
    (v === 'TCP' && (!n.transport || n.transport === 'tcp'))
  return redundant ? { title: m[1] } : { title: m[1], variant: m[2] }
}

function protoLabel(n: ProxyNode): string {
  const p = n.protocol === 'hysteria2' ? 'HY2' : n.protocol.toUpperCase()
  const t = n.transport && n.transport !== 'tcp' && n.transport !== n.protocol.replace(/2$/, '')
    ? n.transport.toUpperCase()
    : ''
  return t ? `${p} · ${t}` : p
}

function latencyTone(ms?: number): string {
  if (!ms) return ''
  if (ms < 0) return 'bad'
  if (ms < 150) return 'ok'
  if (ms < 400) return 'warn'
  return 'bad'
}

interface Props {
  nodes: ProxyNode[]
  value: string
  onChange: (id: string) => void
  disabled?: boolean
}

export function NodePicker({ nodes, value, onChange, disabled }: Props) {
  const [open, setOpen] = useState(false)
  const [rendered, setRendered] = useState(false)
  const [hi, setHi] = useState(0)
  const rootRef = useRef<HTMLDivElement>(null)
  const listRef = useRef<HTMLUListElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const [pos, setPos] = useState<{ top: number; left: number; width: number; maxH: number; up: boolean } | null>(null)
  const listId = useId()
  const current = nodes.find((n) => n.id === value) ?? nodes[0]

  useEffect(() => {
    if (open) {
      setRendered(true)
      return
    }
    if (!rendered) return
    const t = window.setTimeout(() => setRendered(false), 155)
    return () => window.clearTimeout(t)
  }, [open, rendered])

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node
      if (!rootRef.current?.contains(t) && !listRef.current?.contains(t)) setOpen(false)
    }
    const close = (e: Event) => {
      if (e.type === 'scroll' && listRef.current?.contains(e.target as Node)) return
      setOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    window.addEventListener('resize', close)
    window.addEventListener('scroll', close, true)
    return () => {
      document.removeEventListener('mousedown', onDown)
      window.removeEventListener('resize', close)
      window.removeEventListener('scroll', close, true)
    }
  }, [open])

  useLayoutEffect(() => {
    if (!open || !triggerRef.current) return
    const r = triggerRef.current.getBoundingClientRect()
    const below = window.innerHeight - r.bottom - 12
    const above = r.top - 12
    const want = Math.min(340, nodes.length * 40 + 12)
    const up = below < want && above > below
    const menuWidth = Math.min(Math.max(r.width, 400), window.innerWidth - 24)
    const left = Math.max(12, Math.min(r.left, window.innerWidth - menuWidth - 12))
    setPos({
      top: up ? r.top - 6 : r.bottom + 6,
      left,
      width: menuWidth,
      maxH: Math.max(140, Math.min(340, up ? above : below)),
      up,
    })
  }, [open, nodes.length])

  useEffect(() => {
    if (open) {
      setHi(Math.max(0, nodes.findIndex((n) => n.id === value)))
      listRef.current?.focus()
    }
  }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  const pick = (id: string) => {
    setOpen(false)
    if (id !== value) onChange(id)
  }

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') return setOpen(false)
    if (e.key === 'ArrowDown') { e.preventDefault(); setHi((i) => Math.min(nodes.length - 1, i + 1)) }
    if (e.key === 'ArrowUp') { e.preventDefault(); setHi((i) => Math.max(0, i - 1)) }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (nodes[hi]) pick(nodes[hi].id) }
  }

  const renderRow = (n: ProxyNode, compact = false) => {
    const pBadge = protoLabel(n)
    const { title, variant } = splitName(n, pBadge)
    return (
      <>
        <CountryBadge code={n.country} name={n.name} size="sm" />
        <span className="np-text">
          <span className="np-title" title={title}>{title}</span>
          {!compact && variant && <span className="np-variant">{variant}</span>}
        </span>
        <span className="np-proto mono">{pBadge}</span>
        {n.last_latency_ms ? (
          <span className={`np-ping mono ${latencyTone(n.last_latency_ms)}`}>
            {n.last_latency_ms < 0 ? 'timeout' : `${n.last_latency_ms}ms`}
          </span>
        ) : null}
      </>
    )
  }

  if (!current) return null

  return (
    <div className={`np-root ${open ? 'open' : ''}`} ref={rootRef}>
      <button
        ref={triggerRef}
        type="button"
        className="np-trigger"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-label="Select VPN node"
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); setOpen(true) }
        }}
      >
        {renderRow(current, true)}
        <ChevronsUpDown size={14} className="np-chevron" />
      </button>

      {rendered && pos && createPortal(
        <ul
          id={listId}
          ref={listRef}
          data-state={open ? 'open' : 'closing'}
          className={`np-menu ${pos.up ? 'up' : ''}`}
          style={{
            left: pos.left,
            width: pos.width,
            maxHeight: pos.maxH,
            ...(pos.up ? { bottom: window.innerHeight - pos.top } : { top: pos.top }),
          }}
          role="listbox"
          tabIndex={-1}
          aria-activedescendant={nodes[hi] ? `${listId}-${hi}` : undefined}
          onKeyDown={onKey}
        >
          {nodes.map((n, i) => {
            const selected = n.id === current.id
            return (
              <li
                key={n.id}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={selected}
                className={`np-option ${selected ? 'selected' : ''} ${i === hi ? 'hi' : ''}`}
                onMouseEnter={() => setHi(i)}
                onClick={() => pick(n.id)}
              >
                {renderRow(n)}
                <span className="np-check">{selected && <Check size={14} strokeWidth={2.5} />}</span>
              </li>
            )
          })}
        </ul>,
        document.body,
      )}
    </div>
  )
}
