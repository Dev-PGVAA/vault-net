import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import { ArrowLeft, ArrowRight, Check, Sparkles, X } from 'lucide-react'
import type { Tab } from '../../App'
import type { AppStateResponse } from '../../types'

interface Props {
  open: boolean
  state: AppStateResponse | null
  activeTab: Tab
  onAcknowledge: () => void
  onRemindLater: () => void
  onNavigate: (tab: Tab) => void
}

interface TourStep {
  id: string
  selector: string
  tab: Tab
  title: string
  desc: string
  placement: 'bottom' | 'top' | 'right' | 'left'
  optional?: boolean
}

const ALL_TOUR_STEPS: TourStep[] = [
  {
    id: 'connect',
    selector: '[data-tour="connect-btn"]',
    tab: 'deck',
    title: 'Connect System VPN',
    desc: 'One click to connect. VaultNet verifies your upstream tunnel first before switching macOS routing so connections never drop.',
    placement: 'bottom',
  },
  {
    id: 'node-picker',
    selector: '[data-tour="node-picker"]',
    tab: 'deck',
    title: 'Server & Protocol Picker',
    desc: 'Hot-switch between VLESS, XHTTP, and Hysteria2 servers here — or click "+ Subs" to import subscriptions.',
    placement: 'bottom',
    optional: true,
  },
  {
    id: 'routing-mode',
    selector: '[data-tour="routing-mode"]',
    tab: 'deck',
    title: 'Instant Split-Routing Mode',
    desc: 'RU Direct + VPN keeps Russian banks and .ru sites direct while sending AI tools and global sites through VPN.',
    placement: 'top',
  },
  {
    id: 'kill-switch',
    selector: '[data-tour="kill-switch"]',
    tab: 'deck',
    title: 'Kernel Kill Switch (pf)',
    desc: 'Arms the macOS pf firewall anchor so zero packets can leak outside utun99 if your tunnel ever disconnects.',
    placement: 'bottom',
  },
  {
    id: 'rail-aggregator',
    selector: '[data-tour="rail-aggregator"]',
    tab: 'aggregator',
    title: 'Subscriptions & Nodes',
    desc: 'Add auto-refreshing subscription URLs, import from Happ or Clash in 1 click, ping nodes, and configure Multi-Hop.',
    placement: 'right',
  },
  {
    id: 'rail-routing',
    selector: '[data-tour="rail-routing"]',
    tab: 'routing',
    title: 'Routing Rules & DNS',
    desc: 'Toggle rule packs, assign per-app macOS rules, configure encrypted Remote DoH, and test any domain in the simulator.',
    placement: 'right',
  },
  {
    id: 'rail-tests',
    selector: '[data-tour="rail-tests"]',
    tab: 'tests',
    title: 'Diagnostics & Speed Test',
    desc: 'Check 21 AI endpoints for IP/DNS/IPv6 leaks, run real Download/Upload/Ping speed tests, and audit Safeboxes.',
    placement: 'right',
  },
  {
    id: 'rail-safeboxes',
    selector: '[data-tour="rail-safeboxes"]',
    tab: 'safeboxes',
    title: 'Cages & Safeboxes',
    desc: 'Set up programs with separate home folders and connect each through a Safebox.',
    placement: 'right',
  },
  {
    id: 'rail-settings',
    selector: '[data-tour="rail-settings"]',
    tab: 'settings',
    title: 'Settings & Preferences',
    desc: 'Configure Launch at Login, Auto-Connect, timezone sync, DNS/TUN overrides, live tunnel logs, and replay this tour anytime (⌘,).',
    placement: 'right',
  },
  {
    id: 'rail-palette',
    selector: '[data-tour="rail-palette"]',
    tab: 'deck',
    title: 'Command Palette (⌘K)',
    desc: 'Jump to any section, toggle IP masking, or replay this interactive tour from anywhere with ⌘K.',
    placement: 'right',
  },
]

interface RectBox {
  top: number
  left: number
  width: number
  height: number
}

export function OnboardingGuide({
  open,
  state,
  activeTab,
  onAcknowledge,
  onRemindLater,
  onNavigate,
}: Props) {
  const steps = useMemo(() => {
    const hasNodes = (state?.nodes?.length ?? 0) > 0
    return ALL_TOUR_STEPS.filter((s) => !(s.id === 'node-picker' && !hasNodes))
  }, [state?.nodes?.length])

  const [stepIdx, setStepIdx] = useState(0)
  const [rect, setRect] = useState<RectBox | null>(null)

  const step = steps[Math.min(stepIdx, steps.length - 1)]
  const isFirst = stepIdx === 0
  const isLast = stepIdx >= steps.length - 1

  // Reset step index when reopened
  useEffect(() => {
    if (open) {
      setStepIdx(0)
    }
  }, [open])

  // Ensure the tour's target tab is visible
  useEffect(() => {
    if (!open || !step || !state) return
    if (activeTab !== step.tab) {
      onNavigate(step.tab)
    }
  }, [open, step, state, activeTab, onNavigate])

  const measure = useCallback(() => {
    if (!open || !step) return
    const el = document.querySelector<HTMLElement>(step.selector)
    if (!el) {
      setRect(null)
      return
    }
    const r = el.getBoundingClientRect()
    if (r.width === 0 && r.height === 0) {
      setRect(null)
      return
    }
    setRect({
      top: r.top,
      left: r.left,
      width: r.width,
      height: r.height,
    })
  }, [open, step])

  useLayoutEffect(() => {
    if (!open || !step || !state) return
    const el = document.querySelector<HTMLElement>(step.selector)
    el?.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'nearest' })
    measure()
    const t1 = setTimeout(measure, 120)
    const t2 = setTimeout(measure, 320)
    window.addEventListener('resize', measure)
    window.addEventListener('scroll', measure, true)
    return () => {
      clearTimeout(t1)
      clearTimeout(t2)
      window.removeEventListener('resize', measure)
      window.removeEventListener('scroll', measure, true)
    }
  }, [open, step, state, activeTab, measure])

  // Keyboard navigation
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onRemindLater()
      } else if (e.key === 'ArrowRight' || e.key === 'Enter') {
        e.preventDefault()
        if (isLast) onAcknowledge()
        else setStepIdx((i) => Math.min(steps.length - 1, i + 1))
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault()
        setStepIdx((i) => Math.max(0, i - 1))
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, isLast, steps.length, onAcknowledge, onRemindLater])

  if (!open || !step || !state) return null

  const pad = 6
  const hole = rect
    ? {
        x: Math.max(4, rect.left - pad),
        y: Math.max(4, rect.top - pad),
        w: rect.width + pad * 2,
        h: rect.height + pad * 2,
      }
    : null

  // Compute popover coordinates safely clamped within viewport
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1200
  const vh = typeof window !== 'undefined' ? window.innerHeight : 800
  const popW = Math.min(352, vw - 32)
  const popH = 205
  const gap = 14

  let popTop = Math.round((vh - popH) / 2)
  let popLeft = Math.round((vw - popW) / 2)

  if (hole) {
    if (step.placement === 'right') {
      popLeft = hole.x + hole.w + gap
      popTop = hole.y + hole.h / 2 - popH / 2
      if (popLeft + popW > vw - 16) {
        popLeft = Math.max(16, hole.x - popW - gap)
      }
    } else if (step.placement === 'left') {
      popLeft = hole.x - popW - gap
      popTop = hole.y + hole.h / 2 - popH / 2
      if (popLeft < 16) {
        popLeft = Math.min(vw - popW - 16, hole.x + hole.w + gap)
      }
    } else if (step.placement === 'top') {
      popTop = hole.y - popH - gap
      popLeft = hole.x + hole.w / 2 - popW / 2
      if (popTop < 16) {
        popTop = hole.y + hole.h + gap
      }
    } else {
      // bottom
      popTop = hole.y + hole.h + gap
      popLeft = hole.x + hole.w / 2 - popW / 2
      if (popTop + popH > vh - 16) {
        popTop = Math.max(16, hole.y - popH - gap)
      }
    }
    popLeft = Math.max(16, Math.min(vw - popW - 16, popLeft))
    popTop = Math.max(16, Math.min(vh - popH - 16, popTop))
  }

  return (
    <div className="tour-layer" role="dialog" aria-modal="true" aria-labelledby="vn-tour-title">
      {/* SVG Spotlight Cutout Overlay */}
      <svg className="tour-scrim-svg" width="100%" height="100%" aria-hidden="true">
        <defs>
          <mask id="vn-tour-mask">
            <rect width="100%" height="100%" fill="#ffffff" />
            {hole && (
              <rect
                x={hole.x}
                y={hole.y}
                width={hole.w}
                height={hole.h}
                rx={14}
                ry={14}
                fill="#000000"
              />
            )}
          </mask>
        </defs>
        <rect
          width="100%"
          height="100%"
          className="tour-scrim-fill"
          mask="url(#vn-tour-mask)"
        />
      </svg>

      {/* Highlight Pulse Ring around the actual button */}
      {hole && (
        <div
          className="tour-ring"
          style={{
            top: hole.y,
            left: hole.x,
            width: hole.w,
            height: hole.h,
          }}
        />
      )}

      {/* Floating Coach-Mark Card */}
      <div
        className="tour-card"
        style={{
          top: popTop,
          left: popLeft,
          width: popW,
        }}
      >
        <div className="tour-card-top">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Sparkles size={13} style={{ color: 'var(--emerald)' }} />
            <span className="mono" style={{ fontSize: 11, fontWeight: 600, color: 'var(--muted)' }}>
              Step {stepIdx + 1} of {steps.length}
            </span>
          </div>
          <button
            type="button"
            className="tour-close-btn"
            onClick={onRemindLater}
            title="Close for now (shows again next launch)"
            aria-label="Close guide for now"
          >
            <X size={14} />
          </button>
        </div>

        <h3 id="vn-tour-title" className="tour-card-title">
          {step.title}
        </h3>
        <p className="tour-card-desc">{step.desc}</p>

        {/* Interactive Progress Dots */}
        <div className="tour-dots" role="tablist" aria-label="Tour steps">
          {steps.map((s, idx) => (
            <button
              key={s.id}
              type="button"
              className={`tour-dot ${idx === stepIdx ? 'active' : idx < stepIdx ? 'done' : ''}`}
              onClick={() => setStepIdx(idx)}
              aria-label={`Go to step ${idx + 1}: ${s.title}`}
            />
          ))}
        </div>

        <div className="tour-card-foot">
          <button
            type="button"
            className="link-btn"
            style={{ fontSize: 11.5, color: 'var(--muted)' }}
            onClick={onAcknowledge}
          >
            Got it, don&apos;t show again
          </button>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {!isFirst && (
              <button
                type="button"
                className="btn-sm"
                onClick={() => setStepIdx((i) => Math.max(0, i - 1))}
              >
                <ArrowLeft size={12} /> Back
              </button>
            )}
            {isLast ? (
              <button type="button" className="btn-sm btn-primary" onClick={onAcknowledge}>
                <Check size={12} /> Got it
              </button>
            ) : (
              <button
                type="button"
                className="btn-sm btn-primary"
                onClick={() => setStepIdx((i) => Math.min(steps.length - 1, i + 1))}
              >
                Next <ArrowRight size={12} />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
