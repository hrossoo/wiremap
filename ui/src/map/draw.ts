// Canvas renderer for the network map.
//
// Plain Canvas 2D rather than a WebGL library: a few hundred nodes and a few thousand
// particles sit well inside its budget, and it keeps the look entirely under our control
// with nothing extra to ship.

import { drawDeviceIcon } from './icons'
import type { Edge, Layout, Node } from './layout'

export interface Camera {
  x: number
  y: number
  scale: number
}

export interface DrawState {
  layout: Layout
  camera: Camera
  hover: string | null
  selected: string | null
  /// Nodes matching the current search, which stay bright while the rest dim.
  matches: Set<string> | null
  /// Per-link share of traffic in the chosen time window, 0..1. Missing means full rate.
  rate: Map<string, number> | null
  /// Edge ids on the path of the current selection.
  litEdges: Set<string>
  litNodes: Set<string>
  /// Host ids carrying a flag, outlined so problems are visible on the map itself.
  flagged: Map<string, 'high' | 'medium' | 'low' | 'info'>
  animate: boolean
  showLabels: boolean
}

const COLOURS = {
  bg: '#0a0c11',
  groupLocal: 'rgba(77, 212, 255, 0.045)',
  groupLocalLine: 'rgba(77, 212, 255, 0.20)',
  groupRouter: 'rgba(251, 191, 36, 0.05)',
  groupRouterLine: 'rgba(251, 191, 36, 0.22)',
  groupExternal: 'rgba(167, 139, 250, 0.045)',
  groupExternalLine: 'rgba(167, 139, 250, 0.20)',
  edge: 'rgba(146, 160, 190, 0.22)',
  edgeLit: 'rgba(226, 236, 255, 0.75)',
  nodeLocal: '#4dd4ff',
  nodeRouter: '#fbbf24',
  nodeExternal: '#a78bfa',
  nodeStroke: '#0a0c11',
  label: '#cfd6e6',
  labelDim: 'rgba(207, 214, 230, 0.35)',
  flagHigh: '#fb7185',
  flagMedium: '#fb923c',
  flagLow: '#fbbf24',
  flagInfo: '#60a5fa',
} as const

/// Protocol colours. Anything unlisted gets a stable colour from its name, so two
/// captures of the same network colour the same protocol the same way.
const APP_COLOURS: Record<string, string> = {
  HTTP: '#f97316',
  'HTTP/JSON': '#f97316',
  TLS: '#34d399',
  TLSv1: '#34d399',
  'TLSv1.2': '#34d399',
  'TLSv1.3': '#34d399',
  SSL: '#34d399',
  QUIC: '#22d3ee',
  DNS: '#60a5fa',
  MDNS: '#818cf8',
  LLMNR: '#818cf8',
  NBNS: '#818cf8',
  DHCP: '#facc15',
  DHCPv6: '#facc15',
  ARP: '#94a3b8',
  ICMP: '#fda4af',
  ICMPv6: '#fda4af',
  SSH: '#4ade80',
  TELNET: '#fb7185',
  FTP: '#fb7185',
  'FTP-DATA': '#fb7185',
  SNMP: '#fb923c',
  SMB: '#c084fc',
  SMB2: '#c084fc',
  NTP: '#a3e635',
  TCP: '#64748b',
  UDP: '#64748b',
  Other: '#64748b',
}

export function appColour(app: string): string {
  const known = APP_COLOURS[app] ?? APP_COLOURS[app.toUpperCase()]
  if (known) return known
  let h = 0
  for (let i = 0; i < app.length; i++) h = (h * 31 + app.charCodeAt(i)) % 360
  return `hsl(${h} 65% 62%)`
}

export function nodeColour(n: Node): string {
  if (n.tier === 1) return COLOURS.nodeRouter
  if (n.tier === 2) return COLOURS.nodeExternal
  return COLOURS.nodeLocal
}

interface Particle {
  edge: number
  t: number
  /// 1 travels source → target, -1 the other way.
  dir: 1 | -1
  speed: number
  colour: string
  size: number
}

/// Drives the animation and draws each frame.
export class MapRenderer {
  private ctx: CanvasRenderingContext2D
  private particles: Particle[] = []
  private lastT = 0
  private dpr = 1

  constructor(private canvas: HTMLCanvasElement) {
    const ctx = canvas.getContext('2d', { alpha: false })
    if (!ctx) throw new Error('This browser cannot draw on a canvas.')
    this.ctx = ctx
  }

  resize(width: number, height: number, dpr: number) {
    this.dpr = dpr
    this.canvas.width = Math.max(1, Math.floor(width * dpr))
    this.canvas.height = Math.max(1, Math.floor(height * dpr))
    this.canvas.style.width = `${width}px`
    this.canvas.style.height = `${height}px`
  }

  get size() {
    return { w: this.canvas.width / this.dpr, h: this.canvas.height / this.dpr }
  }

  /// Rebuilds the particle set. Particles are allocated per edge in proportion to how
  /// much traffic it carried, and split between the two directions the same way, so the
  /// picture of which way data actually flowed is honest rather than decorative.
  seedParticles(state: DrawState) {
    const { layout, rate } = state
    this.particles = []
    if (!state.animate) return

    const BUDGET = 1400
    const weights = layout.edges.map((e) => {
      // A link known only from a configuration file carried nothing, so animating it
      // would claim traffic that was never seen.
      if (e.link.bytes === 0) return 0
      const r = rate?.get(e.id) ?? 1
      return Math.max(0, e.weight * r)
    })
    const total = weights.reduce((a, b) => a + b, 0)
    if (total <= 0) return

    layout.edges.forEach((e, i) => {
      const share = weights[i] / total
      const count = Math.max(weights[i] > 0 ? 1 : 0, Math.round(share * BUDGET))
      const ab = e.link.bytes_ab
      const ba = e.link.bytes_ba
      const sum = ab + ba || 1
      const app = e.link.apps[0] ?? 'Other'
      const colour = appColour(app)
      for (let k = 0; k < count; k++) {
        const forward = Math.random() < ab / sum
        this.particles.push({
          edge: i,
          t: Math.random(),
          dir: forward ? 1 : -1,
          // Busier links move faster, which reads as throughput.
          speed: 0.08 + Math.min(0.5, e.weight * 0.035) + Math.random() * 0.05,
          colour,
          size: 1.2 + Math.min(1.8, e.weight * 0.16),
        })
      }
    })
  }

  frame(state: DrawState, now: number) {
    const dt = this.lastT ? Math.min(0.05, (now - this.lastT) / 1000) : 0
    this.lastT = now
    const { ctx } = this
    const { w, h } = this.size

    ctx.save()
    ctx.scale(this.dpr, this.dpr)
    ctx.fillStyle = COLOURS.bg
    ctx.fillRect(0, 0, w, h)

    const cam = state.camera
    ctx.translate(cam.x, cam.y)
    ctx.scale(cam.scale, cam.scale)

    this.drawGroups(state)
    this.drawEdges(state)
    if (state.animate) this.stepParticles(state, dt)
    this.drawNodes(state)

    ctx.restore()
  }

  /// Zone boxes, largest first so a nested one stays readable on top of the one holding
  /// it. The outer box is the part of the network — a LAN, a WAN, a country — and the
  /// inner ones are the subnets or operators inside it.
  private drawGroups(state: DrawState) {
    const { ctx } = this
    const scale = state.camera.scale
    // Names already written this frame. The boxes come biggest first, so where two names
    // would land on top of each other the larger part of the network keeps its name and
    // the smaller goes unnamed, which is still readable; two names overlaid are not.
    const named: { x: number; y: number; w: number; h: number }[] = []
    for (const g of state.layout.groups) {
      const fill =
        g.tier === 0 ? COLOURS.groupLocal : g.tier === 1 ? COLOURS.groupRouter : COLOURS.groupExternal
      const line =
        g.tier === 0
          ? COLOURS.groupLocalLine
          : g.tier === 1
            ? COLOURS.groupRouterLine
            : COLOURS.groupExternalLine
      roundRect(ctx, g.x, g.y, g.w, g.h, g.isOuter ? 24 : 18)
      // The outer box is left unfilled: two translucent fills stacked turn the inner
      // group into a brighter rectangle, which reads as a different kind of thing.
      if (!g.isOuter) {
        ctx.fillStyle = fill
        ctx.fill()
      }
      ctx.strokeStyle = line
      ctx.lineWidth = (g.isOuter ? 1.6 : 1) / scale
      // Solid for the part of the network, dashed for the groups inside it.
      if (!g.isOuter) ctx.setLineDash([6 / scale, 5 / scale])
      ctx.stroke()
      ctx.setLineDash([])

      if (scale > 0.45 || g.isOuter) {
        const size = g.isOuter ? 12.5 : 11
        const kind = g.kind ? `  ${g.kind}` : ''
        const suffix = g.fromDhcp ? '  ·  from DHCP' : ''
        const text = `${g.label}${kind}  (${g.count})${suffix}`
        const x = g.x + 10 / scale
        const y = g.y - 5 / scale
        // Monospace, so the width is the character count times the advance.
        const w = (text.length * size * 0.62) / scale
        const h = (size * 1.3) / scale
        const box = { x, y: y - h, w, h }
        const clash = named.some(
          (p) =>
            box.x < p.x + p.w && box.x + box.w > p.x && box.y < p.y + p.h && box.y + box.h > p.y,
        )
        if (!clash) {
          named.push(box)
          ctx.font = `${size / scale}px ui-monospace, SFMono-Regular, Menlo, monospace`
          ctx.fillStyle = line.replace(/[\d.]+\)$/, g.isOuter ? '0.95)' : '0.85)')
          ctx.textAlign = 'left'
          ctx.textBaseline = 'bottom'
          ctx.fillText(text, x, y)
        }
      }
    }
  }

  private drawEdges(state: DrawState) {
    const { ctx } = this
    const scale = state.camera.scale
    const dimming = state.selected !== null || state.matches !== null
    for (const e of state.layout.edges) {
      const pts = edgePoints(e, state.layout)
      const lit = state.litEdges.has(e.id)
      const known = e.link.bytes === 0
      const width = known ? 1.1 / scale : Math.max(0.6, Math.min(5, e.weight * 0.55)) / scale
      ctx.beginPath()
      ctx.moveTo(pts[0].x, pts[0].y)
      for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i].x, pts[i].y)
      ctx.lineWidth = lit ? width * 1.9 : width
      ctx.strokeStyle = lit ? COLOURS.edgeLit : dimming ? 'rgba(146,160,190,0.07)' : COLOURS.edge
      // Dashed means "this connection exists" rather than "data went this way".
      if (known) ctx.setLineDash([5 / scale, 4 / scale])
      ctx.stroke()
      ctx.setLineDash([])
    }
  }

  private stepParticles(state: DrawState, dt: number) {
    const { ctx } = this
    const edges = state.layout.edges
    const scale = state.camera.scale
    const dimming = state.selected !== null || state.matches !== null
    for (const p of this.particles) {
      const e = edges[p.edge]
      if (!e) continue
      p.t += p.speed * p.dir * dt
      if (p.t > 1) p.t -= 1
      if (p.t < 0) p.t += 1
      // Particles follow the whole route, so traffic that left the network is seen
      // travelling through the router it actually went through.
      const { x, y } = pointAlong(edgePoints(e, state.layout), p.t)
      const lit = state.litEdges.has(e.id)
      if (dimming && !lit) continue
      ctx.beginPath()
      ctx.arc(x, y, (lit ? p.size * 1.5 : p.size) / scale, 0, Math.PI * 2)
      ctx.fillStyle = p.colour
      ctx.globalAlpha = lit ? 0.95 : 0.6
      ctx.fill()
      ctx.globalAlpha = 1
    }
  }

  private drawNodes(state: DrawState) {
    const { ctx } = this
    const scale = state.camera.scale
    const dimming = state.selected !== null || state.matches !== null
    // Labels already placed this frame, so a crowded cluster does not become a pile of
    // overlapping text. The busiest nodes are drawn first and so keep their labels.
    const placed: { x: number; y: number; w: number; h: number }[] = []
    // A zone's name is drawn above its box and must not be written over: the name of the
    // part of the network is worth more than one more device label.
    for (const g of state.layout.groups) {
      const text = `${g.label}  ${g.kind}  (${g.count})`
      placed.push({ x: g.x + 8, y: g.y - 20, w: text.length * 7.2, h: 20 })
    }
    const ordered = [...state.layout.nodes].sort((a, b) => b.host.bytes - a.host.bytes)
    const labelOrder = new Map(ordered.map((n, i) => [n.id, i]))
    const byLabelPriority = [...state.layout.nodes].sort(
      (a, b) => (labelOrder.get(a.id) ?? 0) - (labelOrder.get(b.id) ?? 0),
    )
    const labelFor = new Set<string>()
    for (const n of byLabelPriority) {
      const r = n.radius
      const text = n.host.label.length > 26 ? `${n.host.label.slice(0, 25)}…` : n.host.label
      const w = text.length * 6.2
      const h = 13
      const x = n.x - w / 2
      const y = n.y + r + 5
      const clash = placed.some(
        (p) => x < p.x + p.w && x + w > p.x && y < p.y + p.h && y + h > p.y,
      )
      // A selected or hovered node always keeps its label.
      if (!clash || n.id === state.selected || n.id === state.hover) {
        placed.push({ x, y, w, h })
        labelFor.add(n.id)
      }
    }

    for (const n of state.layout.nodes) {
      const isLit =
        state.litNodes.has(n.id) || (state.matches ? state.matches.has(n.id) : false)
      const faded = dimming && !isLit
      const r = n.radius
      const colour = nodeColour(n)

      // A halo makes busy nodes read as busy without changing their size much.
      if (!faded && n.host.bytes > 0) {
        const glow = Math.min(14, Math.log10(Math.max(n.host.bytes, 10)) * 2.2)
        const grad = ctx.createRadialGradient(n.x, n.y, r * 0.4, n.x, n.y, r + glow)
        grad.addColorStop(0, hexToRgba(colour, 0.22))
        grad.addColorStop(1, hexToRgba(colour, 0))
        ctx.fillStyle = grad
        ctx.beginPath()
        ctx.arc(n.x, n.y, r + glow, 0, Math.PI * 2)
        ctx.fill()
      }

      ctx.beginPath()
      ctx.arc(n.x, n.y, r, 0, Math.PI * 2)
      ctx.fillStyle = faded ? hexToRgba(colour, 0.18) : colour
      ctx.fill()
      ctx.lineWidth = 2 / scale
      ctx.strokeStyle = COLOURS.nodeStroke
      ctx.stroke()

      // A flag shows on the device it concerns, not only in the table.
      const flag = state.flagged.get(n.id)
      if (flag && !faded) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, r + 5 / scale, 0, Math.PI * 2)
        ctx.lineWidth = 2.4 / scale
        ctx.strokeStyle =
          flag === 'high'
            ? COLOURS.flagHigh
            : flag === 'medium'
              ? COLOURS.flagMedium
              : flag === 'low'
                ? COLOURS.flagLow
                : COLOURS.flagInfo
        ctx.stroke()
      }

      if (n.id === state.selected || n.id === state.hover) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, r + 9 / scale, 0, Math.PI * 2)
        ctx.lineWidth = 1.5 / scale
        ctx.strokeStyle = 'rgba(230,238,255,0.8)'
        ctx.stroke()
      }

      // A node standing for a whole group says so: a ring around it and the number it
      // holds, rather than a device icon it would be wrong to show.
      if (n.stands_for) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, r + 4 / scale, 0, Math.PI * 2)
        ctx.lineWidth = 1.2 / scale
        ctx.strokeStyle = hexToRgba(colour, 0.5)
        ctx.setLineDash([3 / scale, 3 / scale])
        ctx.stroke()
        ctx.setLineDash([])
        ctx.font = `600 ${Math.min(13, r * 0.85) / scale}px ui-sans-serif, system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillStyle = 'rgba(10,12,17,0.92)'
        ctx.fillText(`+${n.stands_for}`, n.x, n.y + 0.5 / scale)
      }

      // The icon says what kind of device this is, so the map can be read without
      // opening anything. Below a certain zoom it would be mud, so it is left out.
      if (!n.stands_for && scale > 0.42) {
        ctx.globalAlpha = faded ? 0.45 : 1
        drawDeviceIcon(
          ctx,
          n.host.device_type,
          n.x,
          n.y,
          r * 1.45,
          'rgba(10,12,17,0.92)',
          scale,
        )
        ctx.globalAlpha = 1
      }

      if (state.showLabels && scale > 0.38 && labelFor.has(n.id)) {
        const label = n.host.label
        ctx.font = `${11.5 / scale}px ui-sans-serif, system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'top'
        const text = label.length > 26 ? `${label.slice(0, 25)}…` : label
        ctx.fillStyle = faded ? COLOURS.labelDim : COLOURS.label
        ctx.fillText(text, n.x, n.y + r + 5 / scale)
      }
    }
  }

  /// The node under a point in screen coordinates, if any.
  hitTest(state: DrawState, sx: number, sy: number): Node | null {
    const cam = state.camera
    return nodeAt(state.layout.nodes, (sx - cam.x) / cam.scale, (sy - cam.y) / cam.scale)
  }

  screenToWorld(cam: Camera, sx: number, sy: number) {
    return { x: (sx - cam.x) / cam.scale, y: (sy - cam.y) / cam.scale }
  }
}

/// Which node a point in the map picks out: the nearest one close enough to have been
/// aimed at, or none.
///
/// Separate from the renderer, and from any canvas, because what it answers is a
/// question about the layout: whether every device drawn can be reached by a click.
///
/// `nodes` is in drawing order, so the later of two at the same distance is the one on
/// top — and the one on top is the one the person aimed at. A strict `<` here returned
/// whichever came first in the array instead, which is the one hidden underneath.
export function nodeAt(nodes: Node[], x: number, y: number): Node | null {
  let best: Node | null = null
  let bestD = Infinity
  for (const n of nodes) {
    const d = Math.hypot(n.x - x, n.y - y)
    if (d <= n.radius + 7 && d <= bestD) {
      best = n
      bestD = d
    }
  }
  return best
}

/// The points a link is drawn through: its two ends, plus any router the traffic was
/// observed passing through. This is what turns the map from "who talked to whom" into
/// "how the traffic actually got there".
export function edgePoints(e: Edge, layout: Layout): { x: number; y: number }[] {
  const s = e.source as Node
  const t = e.target as Node
  const path = e.link.path
  if (path.length <= 2) return [s, t]
  const pts: { x: number; y: number }[] = [s]
  for (const id of path.slice(1, -1)) {
    const hop = layout.byId.get(id)
    // Skip a hop that would double back on an endpoint, which would look like a kink.
    if (hop && hop !== s && hop !== t) pts.push(hop)
  }
  pts.push(t)
  // The path is recorded from a to b; the edge may be drawn the other way round.
  if (path[0] !== s.id && pts.length > 2) pts.reverse()
  return pts
}

/// A point a fraction of the way along a polyline, measured by length so a particle
/// keeps a steady speed through the bends.
function pointAlong(pts: { x: number; y: number }[], t: number): { x: number; y: number } {
  if (pts.length === 2) {
    return {
      x: pts[0].x + (pts[1].x - pts[0].x) * t,
      y: pts[0].y + (pts[1].y - pts[0].y) * t,
    }
  }
  let total = 0
  const segs: number[] = []
  for (let i = 1; i < pts.length; i++) {
    const d = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y)
    segs.push(d)
    total += d
  }
  if (total === 0) return pts[0]
  let want = t * total
  for (let i = 0; i < segs.length; i++) {
    if (want <= segs[i] || i === segs.length - 1) {
      const f = segs[i] === 0 ? 0 : Math.min(1, want / segs[i])
      return {
        x: pts[i].x + (pts[i + 1].x - pts[i].x) * f,
        y: pts[i].y + (pts[i + 1].y - pts[i].y) * f,
      }
    }
    want -= segs[i]
  }
  return pts[pts.length - 1]
}


function roundRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const rad = Math.min(r, w / 2, h / 2)
  ctx.beginPath()
  ctx.moveTo(x + rad, y)
  ctx.arcTo(x + w, y, x + w, y + h, rad)
  ctx.arcTo(x + w, y + h, x, y + h, rad)
  ctx.arcTo(x, y + h, x, y, rad)
  ctx.arcTo(x, y, x + w, y, rad)
  ctx.closePath()
}

function hexToRgba(hex: string, alpha: number): string {
  if (hex.startsWith('hsl')) return hex.replace(')', ` / ${alpha})`).replace('hsl(', 'hsl(')
  const m = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex)
  if (!m) return hex
  const [r, g, b] = [m[1], m[2], m[3]].map((v) => parseInt(v, 16))
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}

/// Which edges and nodes light up for a selection.
///
/// Selecting a device lights every conversation it took part in, and for traffic that
/// left the network it lights the whole path including the router in the middle — which
/// is what answers "how did this get out".
export function computeLit(
  layout: Layout,
  selected: string | null,
): { litEdges: Set<string>; litNodes: Set<string> } {
  const litEdges = new Set<string>()
  const litNodes = new Set<string>()
  if (!selected) return { litEdges, litNodes }
  litNodes.add(selected)

  const edgeBetween = new Map<string, string>()
  for (const e of layout.edges) {
    const s = (e.source as Node).id
    const t = (e.target as Node).id
    edgeBetween.set(`${s}|${t}`, e.id)
    edgeBetween.set(`${t}|${s}`, e.id)
  }

  for (const e of layout.edges) {
    const s = (e.source as Node).id
    const t = (e.target as Node).id
    if (s !== selected && t !== selected) continue
    litEdges.add(e.id)
    litNodes.add(s)
    litNodes.add(t)
    // Walk the recorded path so every hop in between lights too.
    const path = e.link.path
    for (let i = 0; i + 1 < path.length; i++) {
      litNodes.add(path[i])
      litNodes.add(path[i + 1])
      const id = edgeBetween.get(`${path[i]}|${path[i + 1]}`)
      if (id) litEdges.add(id)
    }
  }
  return { litEdges, litNodes }
}
