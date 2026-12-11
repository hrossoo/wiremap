import { describe, expect, it } from 'vitest'
import { nodeAt } from './draw'
import { computeLayout, mapBudget, tierOf } from './layout'
import type { Host, Link, Model, Zone } from '../types'

/// The map is the one part of this interface with no visible right answer: a picture that
/// is merely wrong still looks like a picture. Every test here pins a specific way it was
/// wrong, found by reading the code against a capture it had never been run on.

function host(id: string, over: Partial<Host> = {}): Host {
  return {
    id,
    mac: null,
    vendor: null,
    device_type: 'unknown',
    device_type_reason: null,
    ips: ['10.0.0.1'],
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
    ...over,
  } as Host
}

function external(i: number, domain: string, over: Partial<Host> = {}): Host {
  const ip = `1.2.${Math.floor(i / 256)}.${i % 256}`
  return host(`ip:${ip}`, {
    external: true,
    subnet: null,
    ips: [ip],
    names: [{ name: `h.${domain}`, source: 'dns' }],
    bytes: 1000 + i,
    ...over,
  } as Partial<Host>)
}

function model(hosts: Host[], zones: Zone[] = [], links: Link[] = []): Model {
  return { hosts, links, zones, subnets: [], flags: [] } as unknown as Model
}

const SCREEN = { width: 1400, height: 800 }

describe('how many devices the map draws', () => {
  it('keeps to its budget even when every group holds one device', () => {
    // The budget used to be enforced only by folding a group's own tail, so a map made of
    // many one-device groups folded nothing. That is the ordinary case without the
    // optional geolocation database: with no country to sit under, every operator is its
    // own group. The map then drew 401 nodes while reporting a budget of 80.
    const hosts = [
      ...Array.from({ length: 3 }, (_, i) => host(`ip:10.0.0.${i + 10}`)),
      ...Array.from({ length: 400 }, (_, i) => external(i, `example${i}.com`)),
    ]
    const layout = computeLayout(model(hosts), { ...SCREEN, detail: 'grouped' })

    expect(layout.total).toBeGreaterThan(0)
    // The aggregates themselves are nodes, so a little over is expected; 5× is the bug.
    expect(layout.nodes.length).toBeLessThanOrEqual(layout.total + 8)
  })

  it('draws more on a bigger screen and fewer on a smaller one', () => {
    const hosts = Array.from({ length: 400 }, (_, i) => external(i, `example${i % 40}.com`))
    const small = computeLayout(model(hosts), { width: 700, height: 400, detail: 'grouped' })
    const large = computeLayout(model(hosts), { width: 2560, height: 1440, detail: 'grouped' })
    expect(large.total).toBeGreaterThan(small.total)
    expect(large.nodes.length).toBeGreaterThan(small.nodes.length)
  })

  it('draws everything when asked to, whatever the budget says', () => {
    const hosts = Array.from({ length: 120 }, (_, i) => external(i, `example${i % 6}.com`))
    const all = computeLayout(model(hosts), { ...SCREEN, detail: 'everything' })
    expect(all.nodes.filter((n) => !n.stands_for)).toHaveLength(120)
  })
})

describe('what the map stands for', () => {
  it('never loses a device: every host is drawn or stood for, exactly once', () => {
    const hosts = Array.from({ length: 600 }, (_, i) => external(i, `example${i % 30}.com`))
    const layout = computeLayout(model(hosts), { width: 900, height: 600, detail: 'grouped' })

    const drawn = layout.nodes.filter((n) => !n.stands_for).map((n) => n.id)
    const held = layout.nodes.flatMap((n) => n.held ?? [])
    const all = [...drawn, ...held]

    expect(new Set(all).size).toBe(all.length) // nothing counted twice
    expect(new Set(all)).toEqual(new Set(hosts.map((h) => h.id)))
  })

  it('reports the same number it hid', () => {
    const hosts = Array.from({ length: 600 }, (_, i) => external(i, `example${i % 30}.com`))
    const layout = computeLayout(model(hosts), { width: 900, height: 600, detail: 'grouped' })
    const stated = layout.collapsed.reduce((t, c) => t + c.hidden, 0)
    const actually = layout.nodes.reduce((t, n) => t + (n.held?.length ?? 0), 0)
    expect(stated).toBe(actually)
  })
})

describe('where the map puts each part of the network', () => {
  it('places the local network in the same column however the hosts are ordered', () => {
    // A gateway holding a private address is grouped with the plain hosts — that is what
    // makes a zone read as a home or small office — but it belongs to the routers tier.
    // The zone was filed under both tiers and the last one written won, so the whole
    // local network jumped into the narrow router column depending on nothing more than
    // where the gateway happened to sit in `model.hosts`, which nothing sorts.
    const zone: Zone = {
      id: 'zone:lan',
      kind: 'soho',
      label: '10.0.0.0/24 · SOHO',
      reason: '',
      parent: null,
      host_ids: [],
      subnets: ['10.0.0.0/24'],
      bytes: 0,
      packets: 0,
      country: null,
      country_code: null,
    } as unknown as Zone

    const plain = Array.from({ length: 8 }, (_, i) =>
      host(`ip:10.0.0.${i + 2}`, { zone: 'zone:lan' } as Partial<Host>),
    )
    const gateway = host('ip:10.0.0.1', {
      zone: 'zone:lan',
      roles: ['gateway', 'router'],
    } as Partial<Host>)
    expect(tierOf(gateway)).toBe(1)

    const spread = (hosts: Host[]) => {
      const l = computeLayout(model(hosts, [zone]), SCREEN)
      const xs = l.nodes.map((n) => n.x)
      return { min: Math.min(...xs), max: Math.max(...xs) }
    }
    const first = spread([gateway, ...plain])
    const last = spread([...plain, gateway])

    // Same model, same screen: the picture must not depend on host order.
    expect(Math.abs(first.min - last.min)).toBeLessThan(60)
    expect(Math.abs(first.max - last.max)).toBeLessThan(60)
  })

  it('does not draw one part of the network on top of another', () => {
    // The property worth testing is that the boxes are *separate*. Asserting that a node
    // sits inside its own box proves nothing: the boxes are measured from the final node
    // positions, so that holds however badly the layout went.
    //
    // This is the failure the rewritten layout actually had, on a capture of 5,200 hosts
    // it had never been run on: forces pulled each cluster towards its cell but nothing
    // held it there, so the local subnet was drawn straight through the internet.
    const hosts = [
      ...Array.from({ length: 120 }, (_, i) => host(`ip:10.0.${Math.floor(i / 256)}.${i % 256}`)),
      ...Array.from({ length: 300 }, (_, i) => external(i, `example${i % 12}.com`)),
    ]
    const layout = computeLayout(model(hosts), { ...SCREEN, detail: 'more' })

    const boxes = layout.groups.filter((g) => !g.isOuter)
    expect(boxes.length).toBeGreaterThan(2)

    const area = (a: (typeof boxes)[number], b: (typeof boxes)[number]) => {
      const w = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)
      const h = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y)
      return w > 0 && h > 0 ? w * h : 0
    }
    for (let i = 0; i < boxes.length; i++) {
      for (let j = i + 1; j < boxes.length; j++) {
        const overlap = area(boxes[i], boxes[j])
        const smaller = Math.min(boxes[i].w * boxes[i].h, boxes[j].w * boxes[j].h)
        expect(
          overlap / Math.max(1, smaller),
          `"${boxes[i].label}" and "${boxes[j].label}" overlap`,
        ).toBeLessThan(0.2)
      }
    }
  })

  it('never stacks two devices on the same point', () => {
    // A group whose cell is narrower than one node needs used to be clamped to the cell's
    // exact centre — every member of it, to the same pixel. They drew as one dot, and a
    // click there could only ever reach whichever was on top, so the devices underneath
    // could not be selected or inspected at all. A tall narrow window makes the cells
    // small enough for this to bite.
    const hosts = [
      ...Array.from({ length: 60 }, (_, i) => host(`ip:10.0.0.${i + 2}`)),
      ...Array.from({ length: 240 }, (_, i) => external(i, `example${i % 30}.com`)),
    ]
    const layout = computeLayout(model(hosts), { width: 380, height: 1600, detail: 'everything' })

    const seen = new Map<string, string>()
    for (const n of layout.nodes) {
      // Rounded to the pixel: two devices a hundredth of a pixel apart are one dot to
      // anybody trying to click them.
      const at = `${Math.round(n.x)},${Math.round(n.y)}`
      const other = seen.get(at)
      expect(other, `"${n.host.label}" is drawn on top of "${other}" at ${at}`).toBeUndefined()
      seen.set(at, n.host.label)
    }
  })
})

describe('drawing the map does not change the model', () => {
  it('leaves each link’s protocol list alone', () => {
    // An object spread is shallow, so the merged link shared the model's own array and
    // writing to it changed the model: a conversation then listed protocols it never
    // carried, and the inspector showed them.
    const local = host('ip:10.0.0.5')
    const externals = Array.from({ length: 30 }, (_, i) => external(i, 'example.com'))
    const links: Link[] = externals.map((e, i) => ({
      id: `l${i}`,
      a: local.id,
      b: e.id,
      bytes: 100,
      packets: 1,
      bytes_ab: 50,
      bytes_ba: 50,
      flow_count: 1,
      apps: [['TLS', 'QUIC', 'HTTP', 'DNS'][i % 4]],
      path: [local.id, e.id],
    })) as unknown as Link[]

    const m = model([local, ...externals], [], links)
    const before = m.links.map((l) => [...l.apps])
    computeLayout(m, { width: 900, height: 600, detail: 'grouped' })
    computeLayout(m, { width: 900, height: 600, detail: 'grouped' })

    expect(m.links.map((l) => l.apps)).toEqual(before)
  })
})

describe('odd shapes and empty models', () => {
  it.each([
    ['no canvas at all', { width: 0, height: 0 }],
    ['a sliver', { width: 1400, height: 1 }],
    ['one pixel', { width: 1, height: 1 }],
  ])('survives %s', (_name, size) => {
    const hosts = Array.from({ length: 20 }, (_, i) => external(i, `example${i % 3}.com`))
    const layout = computeLayout(model(hosts), { ...size, detail: 'grouped' })
    for (const n of layout.nodes) {
      expect(Number.isFinite(n.x)).toBe(true)
      expect(Number.isFinite(n.y)).toBe(true)
    }
  })

  it('handles an empty model and a single host', () => {
    expect(computeLayout(model([]), SCREEN).nodes).toHaveLength(0)
    expect(computeLayout(model([host('ip:10.0.0.2')]), SCREEN).nodes).toHaveLength(1)
  })

  it('handles one group holding everything', () => {
    const hosts = Array.from({ length: 200 }, (_, i) => external(i, 'one.example.com'))
    const layout = computeLayout(model(hosts), { ...SCREEN, detail: 'grouped' })
    expect(layout.nodes.length).toBeGreaterThan(0)
    expect(layout.nodes.every((n) => Number.isFinite(n.x))).toBe(true)
  })
})

describe('the budget itself', () => {
  it('grows with the area it is given', () => {
    const small = mapBudget(800, 600, 'grouped')
    const big = mapBudget(2560, 1440, 'grouped')
    expect(big.total).toBeGreaterThan(small.total)
    expect(big.perGroup).toBeGreaterThan(small.perGroup)
  })

  it('never returns a budget of zero, however small the window', () => {
    const tiny = mapBudget(1, 1, 'grouped')
    expect(tiny.total).toBeGreaterThan(0)
    expect(tiny.perGroup).toBeGreaterThan(0)
  })
})

describe('which device a click picks out', () => {
  const at = (id: string, x: number, y: number) =>
    ({ id, x, y, radius: 15, host: host(id) }) as unknown as Parameters<typeof nodeAt>[0][number]

  it('picks the one on top when two are in the same place', () => {
    // Two nodes can still end up coincident: a person can drag one onto another, and a
    // dragged node is never moved for them. Nodes are drawn in array order, so the later
    // one is the one visible — and a click has to return what the person can see. With a
    // strict `<` it returned the one hidden underneath, which cannot be selected at all.
    const under = at('a', 100, 100)
    const over = at('b', 100, 100)
    expect(nodeAt([under, over], 100, 100)?.id).toBe('b')
    // Order is the only thing that decides it, so reversing them reverses the answer.
    expect(nodeAt([over, under], 100, 100)?.id).toBe('a')
  })

  it('still picks the nearer of two that are merely close', () => {
    const near = at('a', 100, 100)
    const far = at('b', 118, 100)
    expect(nodeAt([near, far], 102, 100)?.id).toBe('a')
    expect(nodeAt([far, near], 102, 100)?.id).toBe('a')
  })

  it('picks nothing from empty space', () => {
    expect(nodeAt([at('a', 100, 100)], 400, 400)).toBeNull()
  })
})
