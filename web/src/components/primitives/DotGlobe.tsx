import { useEffect, useRef } from 'react'
import { EARTH_MASK_B64, EARTH_MASK_H, EARTH_MASK_W } from './earthLandMask'
import { isAppVisible, subscribeAppVisibility } from '../../lib/visibility'

export interface GlobeBeacon {
  id: string
  label: string
  country?: string
  color: string
  active: boolean
}

interface Props {
  connected: boolean
  arming?: boolean
  primaryCountry?: string
  primaryCity?: string
  beacons?: GlobeBeacon[]
  size?: number
}

const COUNTRY_COORDS: Record<string, { lat: number; lon: number; city: string }> = {
  NL: { lat: 52.37, lon: 4.89, city: 'Amsterdam' },
  DE: { lat: 50.11, lon: 8.68, city: 'Frankfurt' },
  US: { lat: 40.71, lon: -74.0, city: 'New York' },
  GB: { lat: 51.5, lon: -0.12, city: 'London' },
  UK: { lat: 51.5, lon: -0.12, city: 'London' },
  FI: { lat: 60.17, lon: 24.94, city: 'Helsinki' },
  LT: { lat: 54.68, lon: 25.27, city: 'Vilnius' },
  FR: { lat: 48.85, lon: 2.35, city: 'Paris' },
  CH: { lat: 47.37, lon: 8.54, city: 'Zurich' },
  SE: { lat: 59.33, lon: 18.06, city: 'Stockholm' },
  PL: { lat: 52.23, lon: 21.01, city: 'Warsaw' },
  TR: { lat: 41.01, lon: 28.97, city: 'Istanbul' },
  SG: { lat: 1.35, lon: 103.82, city: 'Singapore' },
  JP: { lat: 35.68, lon: 139.69, city: 'Tokyo' },
  CA: { lat: 43.65, lon: -79.38, city: 'Toronto' },
  AU: { lat: -33.86, lon: 151.21, city: 'Sydney' },
  RU: { lat: 55.75, lon: 37.62, city: 'Moscow' },
  AE: { lat: 25.2, lon: 55.27, city: 'Dubai' },
  AT: { lat: 48.2, lon: 16.37, city: 'Vienna' },
  EE: { lat: 59.43, lon: 24.75, city: 'Tallinn' },
  LV: { lat: 56.95, lon: 24.1, city: 'Riga' },
  CZ: { lat: 50.08, lon: 14.43, city: 'Prague' },
  ES: { lat: 40.42, lon: -3.7, city: 'Madrid' },
  IT: { lat: 41.9, lon: 12.49, city: 'Rome' },
  IE: { lat: 53.35, lon: -6.26, city: 'Dublin' },
  NO: { lat: 59.91, lon: 10.75, city: 'Oslo' },
  KR: { lat: 37.56, lon: 126.97, city: 'Seoul' },
  HK: { lat: 22.32, lon: 114.17, city: 'Hong Kong' },
  BR: { lat: -23.55, lon: -46.63, city: 'Sao Paulo' },
}

interface LandSampler {
  w: number
  h: number
  bits: Uint8Array
}

interface LandCloud {
  // Packed [x, y, z] unit-sphere coordinates for each land dot
  baseCoords: Float32Array
  baseCoast: Uint8Array
  // Secondary finer Fibonacci tier that fades in smoothly when zoomed in
  detailCoords: Float32Array
  detailCoast: Uint8Array
}

let fallbackCloud: LandCloud | null = null
let hiResCloud: LandCloud | null = null
let hiResPromise: Promise<LandCloud | null> | null = null

function sampleBit(s: LandSampler, gx: number, gy: number): number {
  const w = s.w
  const h = s.h
  const x = ((gx % w) + w) % w
  const y = gy < 0 ? 0 : gy >= h ? h - 1 : gy
  const idx = y * w + x
  return (s.bits[idx >> 3] >> (idx & 7)) & 1
}

function buildFibonacciTier(
  sampler: LandSampler,
  totalSamples: number,
  angleOffset: number,
): { coords: Float32Array; coast: Uint8Array } {
  const goldenAngle = Math.PI * (3 - Math.sqrt(5))
  const rad2deg = 180 / Math.PI
  const sw = sampler.w
  const sh = sampler.h
  const tmpCoords: number[] = []
  const tmpCoast: number[] = []

  for (let i = 0; i < totalSamples; i++) {
    const y = 1 - ((i + 0.5) / totalSamples) * 2
    const r = Math.sqrt(Math.max(0, 1 - y * y))
    const theta = i * goldenAngle + angleOffset
    const x = Math.sin(theta) * r
    const z = Math.cos(theta) * r

    const latDeg = Math.asin(y < -1 ? -1 : y > 1 ? 1 : y) * rad2deg
    const lonDeg = Math.atan2(x, z) * rad2deg

    const gx = Math.floor((lonDeg + 180) * (sw / 360))
    const gy = Math.floor((90 - latDeg) * (sh / 180))
    if (sampleBit(sampler, gx, gy) === 0) continue

    // Detect coastline cells so continental silhouettes read with crisp 3D definition
    const step = sw >= 1000 ? 2 : 1
    const isCoast =
      sampleBit(sampler, gx - step, gy) === 0 ||
      sampleBit(sampler, gx + step, gy) === 0 ||
      sampleBit(sampler, gx, gy - step) === 0 ||
      sampleBit(sampler, gx, gy + step) === 0
        ? 1
        : 0

    tmpCoords.push(x, y, z)
    tmpCoast.push(isCoast)
  }

  return {
    coords: new Float32Array(tmpCoords),
    coast: new Uint8Array(tmpCoast),
  }
}

function buildLandCloud(sampler: LandSampler, hiRes: boolean): LandCloud {
  const base = buildFibonacciTier(sampler, hiRes ? 24000 : 15000, 0)
  const detail = buildFibonacciTier(sampler, hiRes ? 36000 : 15000, 1.19998)
  return {
    baseCoords: base.coords,
    baseCoast: base.coast,
    detailCoords: detail.coords,
    detailCoast: detail.coast,
  }
}

function getFallbackCloud(): LandCloud {
  if (fallbackCloud) return fallbackCloud
  const bin = atob(EARTH_MASK_B64)
  const bits = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bits[i] = bin.charCodeAt(i)
  fallbackCloud = buildLandCloud({ w: EARTH_MASK_W, h: EARTH_MASK_H, bits }, false)
  return fallbackCloud
}

function loadHiResCloud(): Promise<LandCloud | null> {
  if (hiResCloud) return Promise.resolve(hiResCloud)
  if (hiResPromise) return hiResPromise
  hiResPromise = fetch('/earth-50m.bin')
    .then((res) => (res.ok ? res.arrayBuffer() : null))
    .then((buf) => {
      if (!buf || buf.byteLength !== (1440 * 720) / 8) return null
      hiResCloud = buildLandCloud({ w: 1440, h: 720, bits: new Uint8Array(buf) }, true)
      return hiResCloud
    })
    .catch(() => null)
  return hiResPromise
}

function latLonToVec3(latDeg: number, lonDeg: number): [number, number, number] {
  const lat = (latDeg * Math.PI) / 180
  const lon = (lonDeg * Math.PI) / 180
  const cosLat = Math.cos(lat)
  return [cosLat * Math.sin(lon), Math.sin(lat), cosLat * Math.cos(lon)]
}

function shortestAngleDelta(from: number, to: number): number {
  let diff = (to - from) % (Math.PI * 2)
  if (diff > Math.PI) diff -= Math.PI * 2
  if (diff < -Math.PI) diff += Math.PI * 2
  return diff
}

function slerpVec3(
  a: [number, number, number],
  b: [number, number, number],
  t: number,
): [number, number, number] {
  const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]))
  const omega = Math.acos(dot)
  if (omega < 1e-4) {
    const x = a[0] + (b[0] - a[0]) * t
    const y = a[1] + (b[1] - a[1]) * t
    const z = a[2] + (b[2] - a[2]) * t
    const len = Math.hypot(x, y, z) || 1
    return [x / len, y / len, z / len]
  }
  const sinO = Math.sin(omega)
  const wA = Math.sin((1 - t) * omega) / sinO
  const wB = Math.sin(t * omega) / sinO
  return [wA * a[0] + wB * b[0], wA * a[1] + wB * b[1], wA * a[2] + wB * b[2]]
}

export function DotGlobe({
  connected,
  arming = false,
  primaryCountry,
  primaryCity,
  beacons = [],
  size = 296,
}: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const camRef = useRef({
    dragging: false,
    userOverride: false,
    lastX: 0,
    lastY: 0,
    rotY: -0.35,
    rotX: 0.36,
    velY: 0.002,
    // Camera zoom factor (0 = full-globe orbit, 1 = close Low-Earth-Orbit dive, up to 1.6 manual)
    dive: 0,
  })
  const stateRef = useRef({ connected, arming, primaryCountry, primaryCity, beacons })
  stateRef.current = { connected, arming, primaryCountry, primaryCity, beacons }

  useEffect(() => {
    camRef.current.userOverride = false
  }, [connected, primaryCountry])

  useEffect(() => {
    void loadHiResCloud()
  }, [])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false
    const originVec = latLonToVec3(55.75, 37.62)
    const RAD2DEG = 180 / Math.PI
    const PI2 = Math.PI * 2

    // Directional studio key-light in camera space (upper-left front) for genuine 3D spherical volume
    const lightLen = Math.hypot(-0.36, 0.42, 0.83)
    const Lx = -0.36 / lightLen
    const Ly = 0.42 / lightLen
    const Lz = 0.83 / lightLen

    let rafId = 0
    let lastDrawTime = 0
    let appVisible = isAppVisible()
    let inViewport = true
    let disposed = false
    const startTime = performance.now()
    const buckets: number[][] = [[], [], [], [], [], [], []]

    const scheduleNext = () => {
      if (disposed || !appVisible || !inViewport) {
        rafId = 0
        return
      }
      if (!rafId) {
        rafId = requestAnimationFrame(render)
      }
    }

    const render = (now: number) => {
      rafId = 0
      if (disposed || !appVisible || !inViewport) return

      const camActive =
        camRef.current.dragging ||
        stateRef.current.arming ||
        (stateRef.current.connected && Math.abs(camRef.current.dive - 1.0) > 0.015) ||
        (!stateRef.current.connected && Math.abs(camRef.current.dive) > 0.015)
      // Run smooth 60fps during interactive drag/zoom/dive/arming, 30fps during calm orbit to save battery
      const minFrameMs = camActive ? 0 : 32
      if (lastDrawTime > 0 && now - lastDrawTime < minFrameMs) {
        scheduleNext()
        return
      }
      lastDrawTime = now

      const elapsed = (now - startTime) / 1000
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      const w = canvas.clientWidth || size
      const h = canvas.clientHeight || size
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr)
        canvas.height = Math.round(h * dpr)
      }

      ctx.save()
      ctx.scale(dpr, dpr)
      ctx.clearRect(0, 0, w, h)

      const isDark = document.documentElement.getAttribute('data-theme') !== 'light'
      const {
        connected: isConn,
        arming: isArm,
        primaryCountry: cc,
        primaryCity: customCity,
        beacons: bList,
      } = stateRef.current

      const primaryCode = (cc || 'NL').toUpperCase()
      const primaryMeta = COUNTRY_COORDS[primaryCode] ?? COUNTRY_COORDS.NL
      const primaryVec = latLonToVec3(primaryMeta.lat, primaryMeta.lon)

      const cam = camRef.current
      if (!cam.dragging) {
        if (isConn && !cam.userOverride) {
          // Oblique Low-Earth-Orbit dive: tilt ~8 deg south of the exit so the 3D elevated flight arc
          // arches dramatically over the curved planet with clear shadow separation on the surface below.
          const focusLon =
            primaryMeta.lon +
            shortestAngleDelta((primaryMeta.lon * Math.PI) / 180, (37.62 * Math.PI) / 180) * RAD2DEG * 0.12
          const focusLat = Math.max(-55, Math.min(62, primaryMeta.lat - 8.5))
          const targetRotY = -(focusLon * Math.PI) / 180
          const targetRotX = (focusLat * Math.PI) / 180
          const targetDive = 1.0
          const ease = reducedMotion ? 1 : 0.058
          cam.rotY += shortestAngleDelta(cam.rotY, targetRotY) * ease
          cam.rotX += (targetRotX - cam.rotX) * ease
          cam.dive += (targetDive - cam.dive) * ease
        } else if (!cam.userOverride) {
          const targetDive = 0.0
          const ease = reducedMotion ? 1 : 0.06
          cam.dive += (targetDive - cam.dive) * ease
          if (!reducedMotion) {
            cam.rotY += isArm ? 0.011 : cam.velY
            cam.velY += (0.002 - cam.velY) * 0.04
            cam.rotX += (0.34 - cam.rotX) * 0.03
          }
        }
      }

      const cx = w / 2
      const cy = h / 2
      const frameR = Math.min(w, h) * 0.435

      // True 3D perspective camera physics:
      // At dive=0: camDist=3.45, scale=1.00 -> full Earth silhouette fits inside frameR.
      // At dive=1: camDist=1.44, scale=1.08 -> ~2.25x regional magnification at center
      //            while preserving the curved 3D planet horizon, arched flight trajectory, and spherical shading!
      const diveClamped = Math.max(-0.2, Math.min(1.6, cam.dive))
      const tNorm = Math.max(0, Math.min(1, diveClamped))
      const extraZoom = Math.max(0, diveClamped - 1)
      const camDist = Math.max(1.24, 3.45 - tNorm * 2.01 - extraZoom * 0.14)
      const scaleBoost = 1.0 + tNorm * 0.08 + extraZoom * 0.42 + Math.min(0, diveClamped) * 0.55
      const zHorizon = 1 / camDist
      const sinHorizon = Math.sqrt(Math.max(0.01, 1 - zHorizon * zHorizon))
      const focal = frameR * Math.sqrt(Math.max(0.1, camDist * camDist - 1)) * scaleBoost
      const sphereScreenR = frameR * scaleBoost
      const clipR = Math.min(frameR * 1.03, sphereScreenR)

      const cosY = Math.cos(cam.rotY)
      const sinY = Math.sin(cam.rotY)
      const cosX = Math.cos(cam.rotX)
      const sinX = Math.sin(cam.rotX)

      const rot3D = (vx: number, vy: number, vz: number): [number, number, number] => {
        const x1 = vx * cosY + vz * sinY
        const z1 = -vx * sinY + vz * cosY
        const y2 = vy * cosX - z1 * sinX
        const z2 = vy * sinX + z1 * cosX
        return [x1, y2, z2]
      }

      const project3D = (x: number, y: number, z: number): [number, number, number] => {
        const inv = focal / (camDist - z)
        return [cx + x * inv, cy - y * inv, inv]
      }

      // 1. Subtle outer atmospheric halo (gives immediate 3D planet presence)
      ctx.save()
      const haloGrad = ctx.createRadialGradient(cx, cy, clipR * 0.86, cx, cy, clipR * 1.13)
      if (isConn) {
        haloGrad.addColorStop(0, isDark ? 'rgba(52, 211, 153, 0.16)' : 'rgba(16, 185, 129, 0.12)')
        haloGrad.addColorStop(0.55, isDark ? 'rgba(52, 211, 153, 0.05)' : 'rgba(16, 185, 129, 0.04)')
        haloGrad.addColorStop(1, 'rgba(52, 211, 153, 0)')
      } else {
        haloGrad.addColorStop(0, isDark ? 'rgba(255, 255, 255, 0.06)' : 'rgba(15, 23, 42, 0.06)')
        haloGrad.addColorStop(1, 'rgba(0, 0, 0, 0)')
      }
      ctx.fillStyle = haloGrad
      ctx.beginPath()
      ctx.arc(cx, cy, clipR * 1.13, 0, PI2)
      ctx.fill()
      ctx.restore()

      // Clip interior to the 3D sphere silhouette
      ctx.save()
      ctx.beginPath()
      ctx.arc(cx, cy, clipR, 0, PI2)
      ctx.clip()

      // 2. 3D directional studio sphere shading (obsidian dome in dark mode, pearl dome in light mode)
      const bodyGrad = ctx.createRadialGradient(
        cx - clipR * 0.34,
        cy - clipR * 0.36,
        clipR * 0.04,
        cx + clipR * 0.1,
        cy + clipR * 0.12,
        clipR * 1.16,
      )
      if (isDark) {
        bodyGrad.addColorStop(0, isConn ? 'rgba(42, 56, 52, 0.42)' : 'rgba(48, 52, 60, 0.34)')
        bodyGrad.addColorStop(0.48, 'rgba(14, 16, 20, 0.78)')
        bodyGrad.addColorStop(0.84, 'rgba(5, 6, 8, 0.94)')
        bodyGrad.addColorStop(1, 'rgba(2, 3, 4, 0.98)')
      } else {
        bodyGrad.addColorStop(0, 'rgba(255, 255, 255, 0.92)')
        bodyGrad.addColorStop(0.58, 'rgba(241, 243, 247, 0.85)')
        bodyGrad.addColorStop(1, 'rgba(218, 222, 230, 0.92)')
      }
      ctx.fillStyle = bodyGrad
      ctx.fillRect(0, 0, w, h)

      // 3. Curved 3D Latitude & Longitude Graticule (bends dramatically with perspective camDist!)
      ctx.save()
      ctx.strokeStyle = isDark ? 'rgba(255, 255, 255, 0.055)' : 'rgba(15, 23, 42, 0.065)'
      ctx.lineWidth = 0.75
      const latStep = tNorm > 0.4 ? 15 : 30
      const lonStep = tNorm > 0.4 ? 15 : 30

      // Parallels
      for (let lat = -75; lat <= 75; lat += latStep) {
        const latR = (lat * Math.PI) / 180
        const cosLat = Math.cos(latR)
        const sinLat = Math.sin(latR)
        ctx.beginPath()
        let penDown = false
        for (let lon = -180; lon <= 180; lon += 6) {
          const lonR = (lon * Math.PI) / 180
          const [rx, ry, rz] = rot3D(cosLat * Math.sin(lonR), sinLat, cosLat * Math.cos(lonR))
          if (rz <= zHorizon + 0.015) {
            penDown = false
            continue
          }
          const [px, py] = project3D(rx, ry, rz)
          if (!penDown) {
            ctx.moveTo(px, py)
            penDown = true
          } else {
            ctx.lineTo(px, py)
          }
        }
        ctx.stroke()
      }

      // Meridians
      for (let lon = -180; lon < 180; lon += lonStep) {
        const lonR = (lon * Math.PI) / 180
        const sinLon = Math.sin(lonR)
        const cosLon = Math.cos(lonR)
        ctx.beginPath()
        let penDown = false
        for (let lat = -84; lat <= 84; lat += 6) {
          const latR = (lat * Math.PI) / 180
          const cosLat = Math.cos(latR)
          const [rx, ry, rz] = rot3D(cosLat * sinLon, Math.sin(latR), cosLat * cosLon)
          if (rz <= zHorizon + 0.015) {
            penDown = false
            continue
          }
          const [px, py] = project3D(rx, ry, rz)
          if (!penDown) {
            ctx.moveTo(px, py)
            penDown = true
          } else {
            ctx.lineTo(px, py)
          }
        }
        ctx.stroke()
      }
      ctx.restore()

      // 4. True 3D Fibonacci Geodesic Land Point Cloud with directional lighting + emerald country spotlight
      const cloud = hiResCloud ?? getFallbackCloud()
      const [pCamX, pCamY, pCamZ] = rot3D(primaryVec[0], primaryVec[1], primaryVec[2])

      // 5 grayscale intensity buckets + 2 emerald exit-highlight buckets
      const bucketStyles = isDark
        ? [
            'rgba(255, 255, 255, 0.18)',
            'rgba(255, 255, 255, 0.36)',
            'rgba(255, 255, 255, 0.58)',
            'rgba(255, 255, 255, 0.80)',
            'rgba(255, 255, 255, 0.96)',
            'rgba(52, 211, 153, 0.78)',
            'rgba(110, 231, 183, 0.98)',
          ]
        : [
            'rgba(15, 23, 42, 0.16)',
            'rgba(15, 23, 42, 0.34)',
            'rgba(15, 23, 42, 0.56)',
            'rgba(15, 23, 42, 0.78)',
            'rgba(15, 23, 42, 0.94)',
            'rgba(16, 185, 129, 0.82)',
            'rgba(5, 150, 105, 0.98)',
          ]
      for (let b = 0; b < buckets.length; b++) buckets[b].length = 0

      const invSpan = 1 / Math.max(0.05, 1 - zHorizon)
      const clipRPad = clipR + 4
      const clipRPad2 = clipRPad * clipRPad
      // Reference focal scale at center for consistent dot sizing across dive levels
      const refInv = focal / (camDist - 1)
      const baseDotR = 0.72 + tNorm * 0.18

      const pushTier = (coords: Float32Array, coast: Uint8Array, alphaMult: number) => {
        if (alphaMult <= 0.04) return
        const len = coords.length
        for (let i = 0, ci = 0; i < len; i += 3, ci++) {
          const vx = coords[i]
          const vy = coords[i + 1]
          const vz = coords[i + 2]

          const x1 = vx * cosY + vz * sinY
          const z1 = -vx * sinY + vz * cosY
          const y2 = vy * cosX - z1 * sinX
          const z2 = vy * sinX + z1 * cosX

          if (z2 <= zHorizon + 0.008) continue

          const inv = focal / (camDist - z2)
          const dx = x1 * inv
          const dy = -y2 * inv
          if (dx * dx + dy * dy > clipRPad2) continue

          const px = cx + dx
          const py = cy + dy

          // True 3D spherical lighting: combine directional key-light + limb foreshortening
          const limb = Math.min(1, (z2 - zHorizon) * invSpan)
          const diffuse = Math.max(0, x1 * Lx + y2 * Ly + z2 * Lz)
          const isCoast = coast[ci] === 1
          const lit = (Math.pow(limb, 0.62) * (0.28 + 0.72 * diffuse) + (isCoast ? 0.16 * limb : 0)) * alphaMult

          // Perspective-foreshortened dot radius (larger near front pole, delicately smaller at curved horizon)
          const perspFactor = Math.min(1.22, Math.max(0.45, inv / refInv))
          const dotR = baseDotR * (0.52 + 0.58 * Math.sqrt(limb)) * perspFactor * (isCoast ? 1.08 : 0.96)

          // Soft emerald illumination on land dots right around the active VPN exit country
          let bIdx: number
          if (isConn && pCamZ > zHorizon) {
            const angDot = x1 * pCamX + y2 * pCamY + z2 * pCamZ
            if (angDot > 0.9945) {
              bIdx = angDot > 0.9982 ? 6 : 5
            } else {
              bIdx = lit < 0.24 ? 0 : lit < 0.42 ? 1 : lit < 0.60 ? 2 : lit < 0.78 ? 3 : 4
            }
          } else {
            bIdx = lit < 0.24 ? 0 : lit < 0.42 ? 1 : lit < 0.60 ? 2 : lit < 0.78 ? 3 : 4
          }
          buckets[bIdx].push(px, py, dotR)
        }
      }

      pushTier(cloud.baseCoords, cloud.baseCoast, 1.0)
      // Fade in secondary micro-dot Fibonacci tier smoothly during zoomed orbital dive
      const detailFade = Math.max(0, Math.min(1, (tNorm - 0.18) / 0.68))
      if (detailFade > 0.04) {
        pushTier(cloud.detailCoords, cloud.detailCoast, detailFade * 0.92)
      }

      for (let b = 0; b < buckets.length; b++) {
        const arr = buckets[b]
        if (arr.length === 0) continue
        ctx.fillStyle = bucketStyles[b]
        ctx.beginPath()
        for (let k = 0; k < arr.length; k += 3) {
          const px = arr[k]
          const py = arr[k + 1]
          const r = arr[k + 2]
          ctx.moveTo(px + r, py)
          ctx.arc(px, py, r, 0, PI2)
        }
        ctx.fill()
      }

      // 5. True 3D Elevated Geodesic Flight Arcs + Ground Shadows + Animated Comet + Beacons
      const targets: { vec: [number, number, number]; color: string; active: boolean; label: string }[] = []
      if (bList.length > 0) {
        for (const b of bList) {
          const meta = COUNTRY_COORDS[(b.country || primaryCode).toUpperCase()] ?? primaryMeta
          targets.push({
            vec: latLonToVec3(meta.lat, meta.lon),
            color: b.id === 'primary' ? '#34d399' : b.color,
            active: b.active,
            label: b.id === 'primary' ? `${primaryCode} · ${customCity || meta.city}` : b.label,
          })
        }
      } else if (isConn || cc) {
        targets.push({
          vec: primaryVec,
          color: '#34d399',
          active: isConn,
          label: `${primaryCode} · ${customCity || primaryMeta.city}`,
        })
      }

      const [ox, oy, oz] = rot3D(originVec[0], originVec[1], originVec[2])
      const [oPx, oPy] = project3D(ox, oy, oz)

      // Subtle origin marker (Moscow) when visible
      if (isConn && oz > zHorizon) {
        ctx.save()
        ctx.strokeStyle = isDark ? 'rgba(255, 255, 255, 0.55)' : 'rgba(15, 23, 42, 0.55)'
        ctx.lineWidth = 1.2
        ctx.beginPath()
        ctx.arc(oPx, oPy, 2.6, 0, PI2)
        ctx.stroke()
        ctx.fillStyle = isDark ? 'rgba(255, 255, 255, 0.9)' : 'rgba(15, 23, 42, 0.85)'
        ctx.beginPath()
        ctx.arc(oPx, oPy, 1.1, 0, PI2)
        ctx.fill()
        ctx.restore()
      }

      for (let tIdx = 0; tIdx < targets.length; tIdx++) {
        const t = targets[tIdx]
        const [tx, ty, tz] = rot3D(t.vec[0], t.vec[1], t.vec[2])
        const [tPx, tPy] = project3D(tx, ty, tz)

        let arcEnterDx = 1
        let arcEnterDy = -0.35

        if (t.active && (oz > zHorizon - 0.15 || tz > zHorizon - 0.15)) {
          const dotOT = Math.max(-1, Math.min(1, originVec[0] * t.vec[0] + originVec[1] * t.vec[1] + originVec[2] * t.vec[2]))
          const angularDist = Math.acos(dotOT)
          // Dramatic orbital arc lift so the flight path visibly arches over the curved Earth in 3D!
          const maxLift = Math.min(0.36, Math.max(0.16, angularDist * 0.28)) + tIdx * 0.04
          const steps = 48

          const groundPts: Array<[number, number, boolean]> = []
          const airPts: Array<[number, number, boolean]> = []

          for (let s = 0; s <= steps; s++) {
            const frac = s / steps
            const p = slerpVec3(originVec, t.vec, frac)
            const [gx, gy, gz] = rot3D(p[0], p[1], p[2])
            const [gpx, gpy] = project3D(gx, gy, gz)
            groundPts.push([gpx, gpy, gz > zHorizon - 0.02])

            const alt = 1.0 + Math.sin(frac * Math.PI) * maxLift
            const ax = gx * alt
            const ay = gy * alt
            const az = gz * alt
            // Elevated point is visible until occluded behind the sphere limb
            const behindLimb = az < zHorizon && Math.hypot(ax, ay) < sinHorizon
            const [apx, apy] = project3D(ax, ay, az)
            airPts.push([apx, apy, !behindLimb && az < camDist - 0.05])
          }

          // Direction the arc arrives at the destination beacon (for collision-free pill placement)
          const nearEnd = airPts[Math.max(0, steps - 5)]
          arcEnterDx = nearEnd[0] - tPx
          arcEnterDy = nearEnd[1] - tPy

          // 5a. Ground-track shadow arc directly on the curved globe surface
          ctx.save()
          ctx.strokeStyle = isDark ? 'rgba(52, 211, 153, 0.20)' : 'rgba(16, 185, 129, 0.22)'
          ctx.lineWidth = 1.0
          ctx.setLineDash([2, 3])
          ctx.beginPath()
          let down = false
          for (const [x, y, vis] of groundPts) {
            if (!vis) {
              down = false
              continue
            }
            if (!down) {
              ctx.moveTo(x, y)
              down = true
            } else {
              ctx.lineTo(x, y)
            }
          }
          ctx.stroke()
          ctx.restore()

          // 5b. Soft luminous outer glow of the elevated 3D arc
          const strokeAir = (width: number, alpha: number, style: string) => {
            ctx.save()
            ctx.strokeStyle = style
            ctx.globalAlpha = alpha
            ctx.lineWidth = width
            ctx.lineCap = 'round'
            ctx.beginPath()
            let pen = false
            for (const [x, y, vis] of airPts) {
              if (!vis) {
                pen = false
                continue
              }
              if (!pen) {
                ctx.moveTo(x, y)
                pen = true
              } else {
                ctx.lineTo(x, y)
              }
            }
            ctx.stroke()
            ctx.restore()
          }

          strokeAir(4.5, 0.18, t.color)
          strokeAir(1.5, 0.9, t.color)

          // 5c. Animated luminous packet comet riding the 3D arc
          if (!reducedMotion) {
            const pT = (elapsed * 0.52 + tIdx * 0.37) % 1
            for (let tail = 5; tail >= 0; tail--) {
              const tf = pT - tail * 0.018
              if (tf < 0 || tf > 1) continue
              const idx = Math.min(steps, Math.max(0, Math.round(tf * steps)))
              const [sx, sy, vis] = airPts[idx]
              if (!vis) continue
              const fracAlpha = 1 - tail / 6
              ctx.save()
              ctx.globalAlpha = fracAlpha * (tail === 0 ? 1 : 0.65)
              ctx.fillStyle = tail === 0 ? '#ffffff' : t.color
              ctx.beginPath()
              ctx.arc(sx, sy, tail === 0 ? 2.4 : 1.7 * fracAlpha, 0, PI2)
              ctx.fill()
              ctx.restore()
            }
          }
        }

        // 5d. Destination beacon + soft glow + collision-free badge
        if (tz > zHorizon) {
          const pulse = (elapsed * 0.95 + tIdx * 0.45) % 1
          ctx.save()
          if (t.active) {
            // Soft ambient emerald pool around beacon
            const glow = ctx.createRadialGradient(tPx, tPy, 0, tPx, tPy, 18)
            glow.addColorStop(0, 'rgba(52, 211, 153, 0.48)')
            glow.addColorStop(1, 'rgba(52, 211, 153, 0)')
            ctx.fillStyle = glow
            ctx.beginPath()
            ctx.arc(tPx, tPy, 18, 0, PI2)
            ctx.fill()

            ctx.strokeStyle = t.color
            ctx.globalAlpha = Math.max(0, 0.8 * (1 - pulse))
            ctx.lineWidth = 1.25
            ctx.beginPath()
            ctx.arc(tPx, tPy, 3.5 + pulse * 15, 0, PI2)
            ctx.stroke()
          }
          ctx.globalAlpha = 1
          ctx.fillStyle = t.active ? '#ffffff' : isDark ? '#71717a' : '#8f949b'
          ctx.beginPath()
          ctx.arc(tPx, tPy, t.active ? 3.2 : 2.3, 0, PI2)
          ctx.fill()
          if (t.active) {
            ctx.strokeStyle = t.color
            ctx.lineWidth = 1.8
            ctx.stroke()
          }

          if (t.active && tIdx === 0) {
            ctx.font = '600 10.5px "Bricolage Grotesque Variable", -apple-system, sans-serif'
            const tw = ctx.measureText(t.label).width
            const pillW = tw + 14
            const pillH = 20

            // Place label on the side OPPOSITE the incoming arc so it never covers the flight path
            const placeLeft = arcEnterDx >= 0
            const placeBelow = arcEnterDy <= 0
            let bx = placeLeft ? tPx - pillW - 11 : tPx + 11
            let by = placeBelow ? tPy + 10 : tPy - pillH - 10
            bx = Math.max(cx - clipR + 10, Math.min(cx + clipR - pillW - 10, bx))
            by = Math.max(cy - clipR + 10, Math.min(cy + clipR - pillH - 10, by))

            ctx.globalAlpha = 0.94
            ctx.fillStyle = isDark ? 'rgba(9, 11, 14, 0.86)' : 'rgba(255, 255, 255, 0.92)'
            ctx.strokeStyle = isDark ? 'rgba(52, 211, 153, 0.28)' : 'rgba(16, 185, 129, 0.30)'
            ctx.lineWidth = 1
            ctx.beginPath()
            ctx.roundRect(bx, by, pillW, pillH, 10)
            ctx.fill()
            ctx.stroke()
            ctx.fillStyle = isDark ? '#f4f4f5' : '#0f172a'
            ctx.fillText(t.label, bx + 7, by + 13.5)
          }
          ctx.restore()
        }
      }

      // 6. Inner 3D spherical limb darkening + upper-left optical Fresnel rim highlight
      ctx.save()
      const limbGrad = ctx.createRadialGradient(cx, cy, clipR * 0.62, cx, cy, clipR * 1.01)
      if (isDark) {
        limbGrad.addColorStop(0, 'rgba(0, 0, 0, 0)')
        limbGrad.addColorStop(0.76, 'rgba(0, 0, 0, 0.18)')
        limbGrad.addColorStop(0.95, 'rgba(0, 0, 0, 0.56)')
        limbGrad.addColorStop(1, isConn ? 'rgba(52, 211, 153, 0.28)' : 'rgba(255, 255, 255, 0.14)')
      } else {
        limbGrad.addColorStop(0, 'rgba(15, 23, 42, 0)')
        limbGrad.addColorStop(0.78, 'rgba(15, 23, 42, 0.05)')
        limbGrad.addColorStop(1, 'rgba(15, 23, 42, 0.16)')
      }
      ctx.fillStyle = limbGrad
      ctx.fillRect(0, 0, w, h)

      // Delicate upper-left specular crescent emphasizing spherical glass curvature
      const specGrad = ctx.createRadialGradient(
        cx - clipR * 0.42,
        cy - clipR * 0.44,
        clipR * 0.05,
        cx - clipR * 0.28,
        cy - clipR * 0.3,
        clipR * 0.85,
      )
      specGrad.addColorStop(0, isDark ? 'rgba(255, 255, 255, 0.075)' : 'rgba(255, 255, 255, 0.45)')
      specGrad.addColorStop(0.5, isDark ? 'rgba(255, 255, 255, 0.015)' : 'rgba(255, 255, 255, 0.08)')
      specGrad.addColorStop(1, 'rgba(255, 255, 255, 0)')
      ctx.fillStyle = specGrad
      ctx.fillRect(0, 0, w, h)
      ctx.restore()

      ctx.restore() // End circular clip

      // 7. Crisp outer rim bezel
      ctx.strokeStyle = isConn
        ? isDark
          ? 'rgba(52, 211, 153, 0.34)'
          : 'rgba(16, 185, 129, 0.36)'
        : isDark
          ? 'rgba(255, 255, 255, 0.12)'
          : 'rgba(15, 23, 42, 0.12)'
      ctx.lineWidth = 1
      ctx.beginPath()
      ctx.arc(cx, cy, clipR, 0, PI2)
      ctx.stroke()

      if (isArm) {
        ctx.save()
        ctx.setLineDash([4, 6])
        ctx.strokeStyle = 'rgba(234, 179, 8, 0.78)'
        ctx.lineWidth = 1.4
        ctx.beginPath()
        ctx.arc(cx, cy, clipR + 4, elapsed * 2.5, elapsed * 2.5 + Math.PI * 1.1)
        ctx.stroke()
        ctx.restore()
      }

      ctx.restore()
      scheduleNext()
    }

    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      camRef.current.userOverride = true
      const next = camRef.current.dive - e.deltaY * 0.0022
      camRef.current.dive = Math.max(-0.2, Math.min(1.6, next))
      scheduleNext()
    }
    canvas.addEventListener('wheel', onWheel, { passive: false })

    const unsubVis = subscribeAppVisibility((vis) => {
      appVisible = vis
      if (vis) {
        lastDrawTime = 0
        scheduleNext()
      } else if (rafId) {
        cancelAnimationFrame(rafId)
        rafId = 0
      }
    })

    let io: IntersectionObserver | null = null
    if (typeof IntersectionObserver !== 'undefined') {
      io = new IntersectionObserver(
        (entries) => {
          inViewport = entries.some((ent) => ent.isIntersecting)
          if (inViewport) {
            lastDrawTime = 0
            scheduleNext()
          } else if (rafId) {
            cancelAnimationFrame(rafId)
            rafId = 0
          }
        },
        { threshold: 0.01 },
      )
      io.observe(canvas)
    }

    scheduleNext()
    return () => {
      disposed = true
      canvas.removeEventListener('wheel', onWheel)
      unsubVis()
      io?.disconnect()
      if (rafId) cancelAnimationFrame(rafId)
    }
  }, [size])

  return (
    <canvas
      ref={canvasRef}
      className="nx-globe-canvas"
      style={{ width: size, height: size }}
      aria-label="Interactive 3D geodesic dot-matrix globe"
      onDoubleClick={() => {
        camRef.current.userOverride = false
      }}
      onPointerDown={(e) => {
        camRef.current.dragging = true
        camRef.current.userOverride = true
        camRef.current.lastX = e.clientX
        camRef.current.lastY = e.clientY
        ;(e.target as HTMLElement).setPointerCapture?.(e.pointerId)
      }}
      onPointerMove={(e) => {
        if (!camRef.current.dragging) return
        const dx = e.clientX - camRef.current.lastX
        const dy = e.clientY - camRef.current.lastY
        camRef.current.lastX = e.clientX
        camRef.current.lastY = e.clientY
        const dragScale = 1 / (1 + Math.max(0, camRef.current.dive) * 0.85)
        camRef.current.rotY += dx * 0.0052 * dragScale
        camRef.current.rotX = Math.max(-1.25, Math.min(1.25, camRef.current.rotX + dy * 0.0042 * dragScale))
        camRef.current.velY = dx * 0.0018 * dragScale
      }}
      onPointerUp={() => {
        camRef.current.dragging = false
      }}
      onPointerCancel={() => {
        camRef.current.dragging = false
      }}
    />
  )
}
