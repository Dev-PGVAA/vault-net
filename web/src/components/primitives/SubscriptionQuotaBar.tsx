import { Info } from 'lucide-react'
import type { Subscription } from '../../types'

interface Props {
  sub: Subscription
  compact?: boolean
  showEmptyState?: boolean
}

export function formatQuotaBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 GB'
  const gb = bytes / (1024 ** 3)
  if (gb >= 1024) {
    const tb = gb / 1024
    return `${tb >= 10 || Math.abs(tb - Math.round(tb)) < 0.05 ? Math.round(tb) : tb.toFixed(1)} TB`
  }
  if (gb >= 1) {
    return `${gb >= 100 || Math.abs(gb - Math.round(gb)) < 0.05 ? Math.round(gb) : gb.toFixed(1)} GB`
  }
  const mb = bytes / (1024 ** 2)
  if (mb >= 1) {
    return `${Math.round(mb)} MB`
  }
  const kb = bytes / 1024
  return `${Math.max(1, Math.round(kb))} KB`
}

export function formatSyncStamp(iso?: string): string {
  if (!iso) return 'Not synced'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return 'Not synced'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function formatExpireDate(unix?: number): { label: string; tone: 'neutral' | 'warn' | 'bad' } | null {
  if (!unix || unix <= 0) return null
  const ms = unix * 1000
  const d = new Date(ms)
  if (Number.isNaN(d.getTime())) return null
  const pad = (n: number) => String(n).padStart(2, '0')
  const dateStr = `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`
  const daysLeft = Math.ceil((ms - Date.now()) / 86400000)
  if (daysLeft < 0) return { label: `Expired ${dateStr}`, tone: 'bad' }
  if (daysLeft <= 7) return { label: `Expires: ${dateStr} (${daysLeft}d)`, tone: 'warn' }
  return { label: `Expires: ${dateStr}`, tone: 'neutral' }
}

export function hasSubscriptionQuotaInfo(sub?: Subscription | null): boolean {
  if (!sub) return false
  return Boolean(
    sub.has_userinfo ||
      (sub.quota_note && sub.quota_note.trim() !== '') ||
      (sub.total_bytes && sub.total_bytes > 0) ||
      (sub.download_bytes && sub.download_bytes > 0) ||
      (sub.upload_bytes && sub.upload_bytes > 0) ||
      (sub.expire_unix && sub.expire_unix > 0),
  )
}

export function SubscriptionQuotaBar({ sub, compact = false, showEmptyState = false }: Props) {
  const hasInfo = hasSubscriptionQuotaInfo(sub)
  if (!hasInfo && !showEmptyState) return null

  const up = sub.upload_bytes || 0
  const down = sub.download_bytes || 0
  const used = up + down
  const total = sub.total_bytes || 0
  const hasLimit = total > 0
  const pct = hasLimit ? Math.min(100, Math.max(0, (used / total) * 100)) : 0
  const fillWidth = hasLimit ? (used > 0 ? Math.max(3, pct) : 0) : 0
  const exp = formatExpireDate(sub.expire_unix)

  const tone = !hasLimit
    ? 'neutral'
    : pct >= 90
      ? 'bad'
      : pct >= 75
        ? 'warn'
        : 'ok'

  const remaining = hasLimit ? Math.max(0, total - used) : 0
  const centerText = !hasInfo
    ? 'GB limit not reported by server'
    : hasLimit
      ? `${formatQuotaBytes(used)} / ${formatQuotaBytes(total)}`
      : sub.quota_note && used === 0
        ? sub.quota_note
        : used > 0
          ? `${formatQuotaBytes(used)} / ∞`
          : '0 GB / ∞ · Unlimited'

  const remainingLabel =
    hasInfo && hasLimit
      ? remaining > 0
        ? `${formatQuotaBytes(remaining)} left`
        : 'Limit reached'
      : null

  const tooltipParts = !hasInfo
    ? ['This subscription server did not return a Subscription-Userinfo header or traffic quota note.']
    : [
        `Used: ${formatQuotaBytes(used)} (↑ ${formatQuotaBytes(up)} · ↓ ${formatQuotaBytes(down)})`,
        hasLimit
          ? `Remaining: ${formatQuotaBytes(remaining)} (${Math.max(0, Math.round(100 - pct))}%)`
          : sub.quota_note || 'Unlimited traffic',
      ]
  if (exp) tooltipParts.push(exp.label)
  const tooltip = tooltipParts.join(' · ')

  return (
    <div className={`vn-sub-quota-strip ${compact ? 'is-compact' : ''} ${!hasInfo ? 'is-empty' : ''}`}>
      {sub.support_url ? (
        <a
          className="vn-sub-quota-info"
          href={sub.support_url}
          target="_blank"
          rel="noreferrer"
          title={`${tooltip} — Open provider page`}
          aria-label={tooltip}
        >
          <Info size={compact ? 13 : 15} />
        </a>
      ) : (
        <span className="vn-sub-quota-info" title={tooltip} aria-label={tooltip}>
          <Info size={compact ? 13 : 15} />
        </span>
      )}

      <div
        className="vn-sub-quota-track"
        role="progressbar"
        aria-valuenow={hasLimit ? Math.round(pct) : undefined}
        aria-valuemin={0}
        aria-valuemax={100}
        title={tooltip}
      >
        {fillWidth > 0 && (
          <div className={`vn-sub-quota-fill tone-${tone}`} style={{ width: `${fillWidth}%` }} />
        )}
        <span className="vn-sub-quota-label tabular">{centerText}</span>
      </div>

      {remainingLabel && (
        <span className={`vn-sub-quota-rem tabular tone-${tone}`}>{remainingLabel}</span>
      )}

      {exp && (
        <span className={`vn-sub-quota-exp tabular tone-${exp.tone}`}>
          {exp.label}
        </span>
      )}
    </div>
  )
}
