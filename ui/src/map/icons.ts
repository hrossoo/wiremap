// Device icons, drawn as paths rather than loaded as images.
//
// Each icon is drawn inside a unit box centred on the origin, from -0.5 to 0.5, and
// scaled to the node. Drawing them keeps every icon crisp at any zoom, needs no font or
// sprite sheet to load, and lets the stroke width stay even as the map is scaled.

import type { DeviceType } from '../types'

type Ctx = CanvasRenderingContext2D

/// Rounded rectangle in unit coordinates.
function rect(ctx: Ctx, x: number, y: number, w: number, h: number, r = 0) {
  const rad = Math.min(r, w / 2, h / 2)
  ctx.beginPath()
  if (rad <= 0) {
    ctx.rect(x, y, w, h)
  } else {
    ctx.moveTo(x + rad, y)
    ctx.arcTo(x + w, y, x + w, y + h, rad)
    ctx.arcTo(x + w, y + h, x, y + h, rad)
    ctx.arcTo(x, y + h, x, y, rad)
    ctx.arcTo(x, y, x + w, y, rad)
    ctx.closePath()
  }
}

function line(ctx: Ctx, x1: number, y1: number, x2: number, y2: number) {
  ctx.beginPath()
  ctx.moveTo(x1, y1)
  ctx.lineTo(x2, y2)
  ctx.stroke()
}

/// Little squares in a row, which is what makes a switch read as a switch.
function ports(ctx: Ctx, y: number, count: number, w = 0.07) {
  const span = 0.62
  const gap = span / count
  for (let i = 0; i < count; i++) {
    const x = -span / 2 + gap * i + (gap - w) / 2
    rect(ctx, x, y, w, 0.08, 0.015)
    ctx.fill()
  }
}

/// Arcs radiating upward, for anything that broadcasts.
function waves(ctx: Ctx, cx: number, cy: number, count = 3) {
  for (let i = 1; i <= count; i++) {
    const r = 0.1 * i
    ctx.beginPath()
    ctx.arc(cx, cy, r, Math.PI * 1.25, Math.PI * 1.75)
    ctx.stroke()
  }
}

const DRAW: Record<DeviceType, (ctx: Ctx) => void> = {
  // A box with traffic crossing it in both directions.
  gateway: (ctx) => {
    rect(ctx, -0.42, -0.26, 0.84, 0.52, 0.1)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(-0.22, -0.08)
    ctx.lineTo(0.2, -0.08)
    ctx.moveTo(0.08, -0.2)
    ctx.lineTo(0.22, -0.08)
    ctx.lineTo(0.08, 0.04)
    ctx.moveTo(0.22, 0.1)
    ctx.lineTo(-0.2, 0.1)
    ctx.moveTo(-0.08, -0.02)
    ctx.lineTo(-0.22, 0.1)
    ctx.lineTo(-0.08, 0.22)
    ctx.stroke()
  },
  // A disc with paths leaving in several directions.
  router: (ctx) => {
    ctx.beginPath()
    ctx.ellipse(0, 0.1, 0.42, 0.2, 0, 0, Math.PI * 2)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(-0.18, 0.02)
    ctx.lineTo(-0.18, -0.3)
    ctx.moveTo(-0.26, -0.22)
    ctx.lineTo(-0.18, -0.32)
    ctx.lineTo(-0.1, -0.22)
    ctx.moveTo(0.18, -0.3)
    ctx.lineTo(0.18, 0.02)
    ctx.moveTo(0.1, -0.06)
    ctx.lineTo(0.18, 0.04)
    ctx.lineTo(0.26, -0.06)
    ctx.stroke()
  },
  // A flat chassis with a row of ports.
  switch: (ctx) => {
    rect(ctx, -0.44, -0.2, 0.88, 0.4, 0.07)
    ctx.stroke()
    ports(ctx, 0.0, 6, 0.08)
    ctx.beginPath()
    ctx.arc(-0.33, -0.09, 0.035, 0, Math.PI * 2)
    ctx.fill()
  },
  // A brick wall.
  firewall: (ctx) => {
    rect(ctx, -0.42, -0.32, 0.84, 0.64, 0.05)
    ctx.stroke()
    line(ctx, -0.42, -0.11, 0.42, -0.11)
    line(ctx, -0.42, 0.11, 0.42, 0.11)
    line(ctx, -0.14, -0.32, -0.14, -0.11)
    line(ctx, 0.14, -0.32, 0.14, -0.11)
    line(ctx, 0, -0.11, 0, 0.11)
    line(ctx, -0.28, -0.11, -0.28, 0.11)
    line(ctx, 0.28, -0.11, 0.28, 0.11)
    line(ctx, -0.14, 0.11, -0.14, 0.32)
    line(ctx, 0.14, 0.11, 0.14, 0.32)
  },
  // A puck with signal arcs above it.
  'access-point': (ctx) => {
    rect(ctx, -0.34, 0.1, 0.68, 0.22, 0.1)
    ctx.stroke()
    waves(ctx, 0, 0.08, 3)
  },
  // A rack of stacked units.
  server: (ctx) => {
    for (let i = 0; i < 3; i++) {
      const y = -0.36 + i * 0.26
      rect(ctx, -0.34, y, 0.68, 0.2, 0.04)
      ctx.stroke()
      ctx.beginPath()
      ctx.arc(-0.22, y + 0.1, 0.033, 0, Math.PI * 2)
      ctx.fill()
      line(ctx, 0.0, y + 0.1, 0.24, y + 0.1)
    }
  },
  // A drive bay: a short stack with a platter.
  nas: (ctx) => {
    rect(ctx, -0.32, -0.34, 0.64, 0.68, 0.07)
    ctx.stroke()
    for (let i = 0; i < 3; i++) {
      const y = -0.22 + i * 0.2
      line(ctx, -0.18, y, 0.18, y)
    }
    ctx.beginPath()
    ctx.arc(0.22, 0.26, 0.04, 0, Math.PI * 2)
    ctx.fill()
  },
  // Paper going in, paper coming out.
  printer: (ctx) => {
    rect(ctx, -0.4, -0.1, 0.8, 0.34, 0.06)
    ctx.stroke()
    rect(ctx, -0.26, -0.36, 0.52, 0.26, 0.03)
    ctx.stroke()
    rect(ctx, -0.26, 0.18, 0.52, 0.22, 0.03)
    ctx.stroke()
    ctx.beginPath()
    ctx.arc(0.28, 0.02, 0.035, 0, Math.PI * 2)
    ctx.fill()
  },
  // A body and a lens.
  camera: (ctx) => {
    rect(ctx, -0.42, -0.22, 0.6, 0.44, 0.08)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(0.18, -0.1)
    ctx.lineTo(0.42, -0.26)
    ctx.lineTo(0.42, 0.26)
    ctx.lineTo(0.18, 0.1)
    ctx.closePath()
    ctx.stroke()
    ctx.beginPath()
    ctx.arc(-0.12, 0, 0.1, 0, Math.PI * 2)
    ctx.stroke()
  },
  // A handset with a screen.
  phone: (ctx) => {
    rect(ctx, -0.22, -0.4, 0.44, 0.8, 0.08)
    ctx.stroke()
    line(ctx, -0.07, -0.3, 0.07, -0.3)
    ctx.beginPath()
    ctx.arc(0, 0.29, 0.045, 0, Math.PI * 2)
    ctx.stroke()
  },
  // A desk telephone.
  'voip-phone': (ctx) => {
    rect(ctx, -0.4, -0.06, 0.8, 0.4, 0.07)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(-0.36, -0.08)
    ctx.quadraticCurveTo(0, -0.46, 0.36, -0.08)
    ctx.stroke()
    ports(ctx, 0.08, 3, 0.08)
  },
  // A screen above a tapered base.
  laptop: (ctx) => {
    rect(ctx, -0.34, -0.34, 0.68, 0.46, 0.05)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(-0.46, 0.3)
    ctx.lineTo(-0.36, 0.14)
    ctx.lineTo(0.36, 0.14)
    ctx.lineTo(0.46, 0.3)
    ctx.closePath()
    ctx.stroke()
  },
  // A monitor on a stand.
  workstation: (ctx) => {
    rect(ctx, -0.42, -0.36, 0.84, 0.54, 0.06)
    ctx.stroke()
    line(ctx, 0, 0.18, 0, 0.32)
    line(ctx, -0.18, 0.34, 0.18, 0.34)
  },
  // A wide screen on a stand.
  'media-device': (ctx) => {
    rect(ctx, -0.46, -0.3, 0.92, 0.5, 0.05)
    ctx.stroke()
    ctx.beginPath()
    ctx.moveTo(-0.08, -0.14)
    ctx.lineTo(0.12, -0.05)
    ctx.lineTo(-0.08, 0.04)
    ctx.closePath()
    ctx.fill()
    line(ctx, -0.2, 0.32, 0.2, 0.32)
    line(ctx, 0, 0.2, 0, 0.32)
  },
  // A controller.
  'game-console': (ctx) => {
    ctx.beginPath()
    ctx.moveTo(-0.3, -0.18)
    ctx.quadraticCurveTo(0, -0.3, 0.3, -0.18)
    ctx.quadraticCurveTo(0.48, 0.02, 0.36, 0.24)
    ctx.quadraticCurveTo(0.22, 0.34, 0.12, 0.12)
    ctx.lineTo(-0.12, 0.12)
    ctx.quadraticCurveTo(-0.22, 0.34, -0.36, 0.24)
    ctx.quadraticCurveTo(-0.48, 0.02, -0.3, -0.18)
    ctx.closePath()
    ctx.stroke()
    line(ctx, -0.24, -0.02, -0.08, -0.02)
    line(ctx, -0.16, -0.1, -0.16, 0.06)
    ctx.beginPath()
    ctx.arc(0.18, -0.02, 0.035, 0, Math.PI * 2)
    ctx.fill()
  },
  // A small sensor emitting something.
  iot: (ctx) => {
    ctx.beginPath()
    ctx.arc(0, 0.12, 0.18, 0, Math.PI * 2)
    ctx.stroke()
    ctx.beginPath()
    ctx.arc(0, 0.12, 0.055, 0, Math.PI * 2)
    ctx.fill()
    waves(ctx, 0, 0.08, 2)
  },
  // Stacked panes, for something that is not a physical machine.
  'virtual-machine': (ctx) => {
    rect(ctx, -0.38, -0.3, 0.6, 0.44, 0.05)
    ctx.stroke()
    ctx.globalAlpha *= 0.55
    rect(ctx, -0.22, -0.14, 0.6, 0.44, 0.05)
    ctx.stroke()
    ctx.globalAlpha /= 0.55
  },
  // A cloud.
  internet: (ctx) => {
    ctx.beginPath()
    ctx.arc(-0.18, 0.06, 0.17, Math.PI * 0.6, Math.PI * 1.7)
    ctx.arc(0.02, -0.08, 0.21, Math.PI * 1.2, Math.PI * 1.9)
    ctx.arc(0.22, 0.06, 0.17, Math.PI * 1.5, Math.PI * 0.5)
    ctx.lineTo(-0.18, 0.23)
    ctx.closePath()
    ctx.stroke()
  },
  // A question that the capture could not answer.
  unknown: (ctx) => {
    ctx.beginPath()
    ctx.arc(0, 0, 0.3, 0, Math.PI * 2)
    ctx.stroke()
    ctx.beginPath()
    ctx.arc(0, 0, 0.07, 0, Math.PI * 2)
    ctx.fill()
  },
}

/// Draws a device icon centred at (x, y), `size` across, in `colour`.
///
/// `scale` is the camera's zoom, used to keep stroke weight even on screen.
export function drawDeviceIcon(
  ctx: Ctx,
  type: DeviceType,
  x: number,
  y: number,
  size: number,
  colour: string,
  scale: number,
) {
  const draw = DRAW[type] ?? DRAW.unknown
  ctx.save()
  ctx.translate(x, y)
  ctx.scale(size, size)
  ctx.strokeStyle = colour
  ctx.fillStyle = colour
  // Divided by both the icon size and the camera scale so the drawn weight is constant.
  ctx.lineWidth = 1.7 / (size * scale)
  ctx.lineJoin = 'round'
  ctx.lineCap = 'round'
  draw(ctx)
  ctx.restore()
}

/// Plain-language name for a kind of device.
export const DEVICE_LABEL: Record<DeviceType, string> = {
  gateway: 'Gateway',
  router: 'Router',
  switch: 'Switch',
  firewall: 'Firewall',
  'access-point': 'Access point',
  server: 'Server',
  nas: 'Network storage',
  printer: 'Printer',
  camera: 'Camera',
  phone: 'Phone',
  'voip-phone': 'Desk phone',
  laptop: 'Laptop',
  workstation: 'Computer',
  'media-device': 'Media device',
  'game-console': 'Games console',
  iot: 'Smart device',
  'virtual-machine': 'Virtual machine',
  internet: 'Internet host',
  unknown: 'Unidentified',
}

export const DEVICE_TYPES = Object.keys(DRAW) as DeviceType[]
