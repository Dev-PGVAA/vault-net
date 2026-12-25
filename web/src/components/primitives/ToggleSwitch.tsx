interface ToggleSwitchProps {
  checked: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  busy?: boolean
  size?: 'sm' | 'md' | 'lg'
  tone?: 'ok' | 'accent'
  ariaLabel: string
}

export function ToggleSwitch({
  checked,
  onChange,
  disabled = false,
  busy = false,
  size = 'md',
  tone = 'accent',
  ariaLabel,
}: ToggleSwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-busy={busy}
      aria-label={ariaLabel}
      disabled={disabled || busy}
      data-checked={checked ? 'true' : 'false'}
      data-tone={tone}
      className={`vn-toggle vn-toggle-${size} ${busy ? 'is-busy' : ''}`}
      onClick={(e) => {
        e.stopPropagation()
        if (!disabled && !busy) {
          onChange(!checked)
        }
      }}
    >
      <span className="vn-toggle-thumb">
        {busy && <span className="vn-toggle-spinner" aria-hidden="true" />}
      </span>
    </button>
  )
}
