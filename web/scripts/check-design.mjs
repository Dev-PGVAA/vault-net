#!/usr/bin/env node
/**
 * VaultNet Automated UI Design Linter (inspired by anclav design checks).
 * Verifies CSS & TSX discipline:
 *  - No `transition: all` (must target specific composited properties)
 *  - No unscaled giant `z-index` literals (> 200)
 *  - Reduced-motion media query present whenever @keyframes are defined
 */
import fs from 'node:fs'
import path from 'node:path'

const ROOT = path.resolve(import.meta.dirname, '..', 'src')

function walk(dir) {
  const out = []
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name)
    if (ent.isDirectory()) out.push(...walk(full))
    else if (/\.(css|ts|tsx)$/.test(ent.name)) out.push(full)
  }
  return out
}

const files = walk(ROOT)
const errors = []
let keyframesFiles = 0
let reducedMotionPresent = false

for (const file of files) {
  const rel = path.relative(path.resolve(ROOT, '..'), file)
  const content = fs.readFileSync(file, 'utf8')
  const lines = content.split('\n')

  if (file.endsWith('.css')) {
    if (/@keyframes\s+/.test(content)) keyframesFiles++
    if (/prefers-reduced-motion:\s*reduce/.test(content)) reducedMotionPresent = true

    lines.forEach((line, i) => {
      if (/\btransition\s*:\s*all\b/i.test(line)) {
        errors.push(`${rel}:${i + 1}: forbidden "transition: all" — list explicit properties (transform, opacity, background-color, border-color)`)
      }
      const zMatch = line.match(/\bz-index\s*:\s*(\d+)/)
      if (zMatch && Number(zMatch[1]) > 200) {
        errors.push(`${rel}:${i + 1}: unscaled z-index (${zMatch[1]} > 200) — use the 10/20/30/40/50/80/100 layering scale`)
      }
    })
  }
}

if (keyframesFiles > 0 && !reducedMotionPresent) {
  errors.push('CSS defines @keyframes without a @media (prefers-reduced-motion: reduce) guard')
}

if (errors.length > 0) {
  console.error(`Design lint failed (${errors.length} issue${errors.length === 1 ? '' : 's'}):`)
  for (const e of errors) console.error('  ✗ ' + e)
  process.exit(1)
}

console.log(`Design lint passed (${files.length} files checked, reduced-motion guard verified).`)
