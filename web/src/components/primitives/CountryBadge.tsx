import { Globe } from 'lucide-react'

const LEADING_FLAGS_RE = /^(?:(?:\p{Regional_Indicator}{2}|🌐)\s*)+/u
const FIRST_REGIONAL_PAIR_RE = /(\p{Regional_Indicator})(\p{Regional_Indicator})/u

/** Removes any leading Unicode flag emojis or globe emojis from a node/label name. */
export function stripLeadingFlag(raw?: string): string {
  if (!raw) return ''
  return raw.replace(LEADING_FLAGS_RE, '').trim()
}

/** Extracts a 2-letter uppercase ISO country code from an explicit code or leading flag emoji. */
export function extractCountryCode(code?: string, fallbackName?: string): string {
  const clean = (code || '').trim().toUpperCase()
  if (/^[A-Z]{2}$/.test(clean)) return clean
  if (fallbackName) {
    const m = fallbackName.match(FIRST_REGIONAL_PAIR_RE)
    if (m) {
      const a = m[1].codePointAt(0)
      const b = m[2].codePointAt(0)
      if (a && b && a >= 127462 && a <= 127487 && b >= 127462 && b <= 127487) {
        return String.fromCharCode(a - 127397, b - 127397)
      }
    }
  }
  return ''
}

interface CountryBadgeProps {
  code?: string
  name?: string
  size?: 'xs' | 'sm' | 'md'
}

/** Crisp typographic 2-letter ISO code pill (or vector Globe icon when unknown) — zero emojis. */
export function CountryBadge({ code, name, size = 'sm' }: CountryBadgeProps) {
  const cc = extractCountryCode(code, name)
  if (!cc) {
    const px = size === 'xs' ? 11 : size === 'md' ? 14 : 12
    return (
      <span className={`cc-badge cc-badge-${size} is-empty`} aria-hidden="true">
        <Globe size={px} strokeWidth={1.9} />
      </span>
    )
  }
  return (
    <span className={`cc-badge cc-badge-${size} mono`} aria-label={cc}>
      {cc}
    </span>
  )
}
