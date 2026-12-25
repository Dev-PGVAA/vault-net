import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronsUpDown } from 'lucide-react'

export interface DropdownOption {
  value: string
  label: string
  meta?: string
  icon?: React.ReactNode
  disabled?: boolean
}

export interface DropdownSelectProps {
  options: DropdownOption[]
  value: string
  onChange: (value: string) => void
  placeholder?: string
  disabled?: boolean
  size?: 'xs' | 'sm' | 'md'
  variant?: 'default' | 'ghost'
  minMenuWidth?: number
  className?: string
  style?: React.CSSProperties
  ariaLabel?: string
  mono?: boolean
}

export function DropdownSelect({
  options,
  value,
  onChange,
  placeholder = 'Select…',
  disabled = false,
  size = 'sm',
  variant = 'default',
  minMenuWidth,
  className = '',
  style,
  ariaLabel,
  mono = false,
}: DropdownSelectProps) {
  const [open, setOpen] = useState(false)
  const [rendered, setRendered] = useState(false)
  const [hi, setHi] = useState(0)
  const rootRef = useRef<HTMLDivElement>(null)
  const listRef = useRef<HTMLUListElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const [pos, setPos] = useState<{ top: number; left: number; width: number; maxH: number; up: boolean } | null>(null)
  const listId = useId()

  const selectedIdx = options.findIndex((o) => o.value === value)
  const current = selectedIdx >= 0 ? options[selectedIdx] : undefined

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
      if (!rootRef.current?.contains(t) && !listRef.current?.contains(t)) {
        setOpen(false)
      }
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
    const want = Math.min(320, options.length * 36 + 12)
    const up = below < want && above > below
    const desiredW = Math.max(r.width, minMenuWidth ?? Math.min(240, Math.max(r.width, 180)))
    const menuWidth = Math.min(desiredW, window.innerWidth - 24)
    const left = Math.max(12, Math.min(r.left, window.innerWidth - menuWidth - 12))
    setPos({
      top: up ? r.top - 6 : r.bottom + 6,
      left,
      width: menuWidth,
      maxH: Math.max(120, Math.min(320, up ? above : below)),
      up,
    })
  }, [open, options.length, minMenuWidth])

  useEffect(() => {
    if (!open) return
    const firstEnabled = options.findIndex((o) => !o.disabled)
    setHi(selectedIdx >= 0 && !options[selectedIdx]?.disabled ? selectedIdx : Math.max(0, firstEnabled))
    window.requestAnimationFrame(() => listRef.current?.focus())
  }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  const moveHi = (dir: 1 | -1) => {
    if (options.length === 0) return
    let idx = hi
    for (let step = 0; step < options.length; step++) {
      idx = (idx + dir + options.length) % options.length
      if (!options[idx]?.disabled) {
        setHi(idx)
        const el = listRef.current?.children[idx] as HTMLElement | undefined
        el?.scrollIntoView({ block: 'nearest' })
        return
      }
    }
  }

  const pick = (opt: DropdownOption) => {
    if (opt.disabled) return
    setOpen(false)
    if (opt.value !== value) onChange(opt.value)
    triggerRef.current?.focus()
  }

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      setOpen(false)
      triggerRef.current?.focus()
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      moveHi(1)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      moveHi(-1)
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      if (options[hi]) pick(options[hi])
    } else if (e.key === 'Tab') {
      setOpen(false)
    }
  }

  return (
    <div
      className={`ds-root ${open ? 'open' : ''} ${className}`.trim()}
      style={style}
      ref={rootRef}
    >
      <button
        ref={triggerRef}
        type="button"
        className={`ds-trigger ds-trigger-${size} ${variant === 'ghost' ? 'ds-trigger-ghost' : ''}`}
        disabled={disabled || options.length === 0}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-label={ariaLabel}
        onClick={(e) => {
          e.stopPropagation()
          setOpen((o) => !o)
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault()
            setOpen(true)
          }
        }}
      >
        {current?.icon && <span className="ds-icon">{current.icon}</span>}
        <span
          className={`ds-label ${!current ? 'is-placeholder' : ''} ${mono ? 'mono' : ''}`}
          title={current?.label ?? placeholder}
        >
          {current ? current.label : placeholder}
        </span>
        {current?.meta && <span className="ds-trigger-meta mono">{current.meta}</span>}
        <ChevronsUpDown size={13} className="np-chevron ds-chevron" />
      </button>

      {rendered &&
        pos &&
        createPortal(
          <ul
            id={listId}
            ref={listRef}
            data-state={open ? 'open' : 'closing'}
            className={`np-menu ds-menu ${pos.up ? 'up' : ''}`}
            style={{
              left: pos.left,
              width: pos.width,
              maxHeight: pos.maxH,
              ...(pos.up ? { bottom: window.innerHeight - pos.top } : { top: pos.top }),
            }}
            role="listbox"
            tabIndex={-1}
            aria-activedescendant={options[hi] ? `${listId}-${hi}` : undefined}
            onClick={(e) => e.stopPropagation()}
            onKeyDown={onKey}
          >
            {options.map((opt, i) => {
              const selected = opt.value === value
              return (
                <li
                  key={`${opt.value}-${i}`}
                  id={`${listId}-${i}`}
                  role="option"
                  aria-selected={selected}
                  aria-disabled={opt.disabled || undefined}
                  className={`np-option ds-option ${selected ? 'selected' : ''} ${i === hi ? 'hi' : ''} ${
                    opt.disabled ? 'is-disabled' : ''
                  }`}
                  onMouseEnter={() => {
                    if (!opt.disabled) setHi(i)
                  }}
                  onClick={() => pick(opt)}
                >
                  {opt.icon && <span className="ds-icon">{opt.icon}</span>}
                  <span className={`ds-option-label ${mono ? 'mono' : ''}`} title={opt.label}>
                    {opt.label}
                  </span>
                  {opt.meta && <span className="ds-option-meta mono">{opt.meta}</span>}
                  <span className="np-check">{selected && <Check size={13} strokeWidth={2.5} />}</span>
                </li>
              )
            })}
          </ul>,
          document.body,
        )}
    </div>
  )
}
