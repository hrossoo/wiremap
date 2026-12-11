import { cleanup, render } from '@testing-library/react'
import { act } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useStore } from '../store'
import type { Host, Model } from '../types'

/// The map is drawn on a canvas by a renderer that is built once, in an effect. Whether
/// that effect finds a canvas to build it on depends on what was on screen at the moment
/// the component mounted — and a session that has nothing in it yet shows a message. Two
/// people reported the same thing from different machines: start a capture and the map is
/// a black rectangle, until you reload the session and it works. This is that, pinned.

// vi.mock is hoisted above everything else in the file, so what it closes over has to
// be hoisted with it.
const { layoutApi, built } = vi.hoisted(() => ({
  layoutApi: vi.fn(async () => ({})),
  built: [] as { canvas: HTMLCanvasElement; resized: Array<[number, number, number]> }[],
}))

vi.mock('../api', async (importOriginal) => {
  const real = await importOriginal<typeof import('../api')>()
  return {
    ...real,
    api: { layout: layoutApi, saveLayout: vi.fn(async () => {}) },
  }
})

/// The real renderer wants a 2d context, which jsdom has none of; what is being asked
/// here is whether it was ever built, and given the right size.
vi.mock('./draw', async (importOriginal) => {
  const real = await importOriginal<typeof import('./draw')>()
  return {
    ...real,
    MapRenderer: class {
      resized: Array<[number, number, number]> = []
      constructor(canvas: HTMLCanvasElement) {
        built.push({ canvas, resized: this.resized })
      }
      resize(w: number, h: number, dpr: number) {
        this.resized.push([w, h, dpr])
      }
      seedParticles() {}
      frame() {}
      hitTest() {
        return null
      }
      screenToWorld() {
        return { x: 0, y: 0 }
      }
    },
  }
})

const WIDTH = 1200
const HEIGHT = 800

function host(id: string): Host {
  return {
    id,
    mac: null,
    vendor: null,
    device_type: 'unknown',
    device_type_reason: null,
    ips: ['10.0.0.5'],
    names: [],
    label: id,
    domain: null,
    roles: [],
    external: false,
    subnet: '10.0.0.0/24',
    zone: null,
    bytes: 1000,
    bytes_sent: 500,
    bytes_received: 500,
    packets: 10,
    listening_ports: [],
    first_seen: 0,
    last_seen: 1,
  } as unknown as Host
}

const emptyModel = (hosts: Host[] = []): Model =>
  ({
    hosts,
    links: [],
    zones: [],
    subnets: [],
    flags: [],
    credentials: [],
    timeline: { buckets: 0, by_app: [], by_link: [] },
    stats: { hosts: hosts.length, packets: 0, bytes: 0 },
  }) as unknown as Model

beforeEach(() => {
  built.length = 0
  layoutApi.mockClear()
  // jsdom has neither of these, and the component measures itself with both.
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue({
    width: WIDTH,
    height: HEIGHT,
    top: 0,
    left: 0,
    right: WIDTH,
    bottom: HEIGHT,
    x: 0,
    y: 0,
    toJSON: () => ({}),
  } as DOMRect)
  useStore.setState({
    session: { id: 's1', name: 'test' } as never,
    model: emptyModel(),
    liveModel: null,
    capture: null,
    loading: false,
    selected: null,
    hover: null,
    search: '',
    protocol: null,
    zone: null,
    window: null,
    expanded: [],
    detail: 'grouped',
    animate: true,
    showLabels: false,
  })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('a session that gains its first packets while open', () => {
  it('draws the map, instead of leaving a canvas nothing was ever drawn on', async () => {
    const { MapCanvas } = await import('./MapCanvas')
    render(<MapCanvas />)
    // Nothing to draw yet: the message is shown, and this is the moment the renderer's
    // effect runs. It has to find a canvas now, because it will not run again.
    await act(async () => {})

    // Packets arrive — a live capture, or a file added to a session that was empty. No
    // remount happens, so nothing sets the renderer up a second time.
    await act(async () => {
      useStore.setState({ model: emptyModel([host('ip:10.0.0.5'), host('ip:10.0.0.6')]) })
    })

    expect(built.length, 'a renderer was built for the canvas').toBe(1)
    expect(document.querySelector('canvas')).toBeTruthy()
    expect(built[0].canvas, 'and it was given the canvas that is on the page').toBe(
      document.querySelector('canvas'),
    )
  })

  it('gives that renderer the real size, not the canvas element default', async () => {
    // A renderer built before the size was measured drew at 300×150, the default size of
    // a canvas element, however large the window was.
    const { MapCanvas } = await import('./MapCanvas')
    render(<MapCanvas />)
    await act(async () => {})
    await act(async () => {
      useStore.setState({ model: emptyModel([host('ip:10.0.0.5'), host('ip:10.0.0.6')]) })
    })

    expect(built.length).toBe(1)
    const widths = built[0].resized.map(([w]) => w)
    expect(widths, 'resize was called with the measured width').toContain(WIDTH)
    expect(widths, 'never left at the element default').not.toContain(300)
  })
})
