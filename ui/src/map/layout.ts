// Positions for the network map.
//
// The map reads left to right: devices on this network, then the routers traffic leaves
// through, then the internet. That ordering is the whole point of the view — it makes
// "where did this traffic come from and where did it go" answerable at a glance — so it
// is imposed as a constraint on the simulation rather than left to emerge from the
// forces.
//
// Within that, the picture is organised by zone. The engine works out what the parts of
// the network are — the edge, each subnet, a separate guest network, a tunnel, and out on
// the internet each operator grouped under the country it is in — and the map draws those
// as boxes, with the smaller ones nested inside the larger. Members of one zone stay
// together, so a box is a real boundary rather than a shape drawn around whatever
// happened to land near it.

import {
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
  type Simulation,
} from 'd3-force'
import type { Host, Link, Model, Zone } from '../types'

interface Rect {
  x: number
  y: number
  w: number
  h: number
}

export interface Node {
  id: string
  host: Host
  /// 0 = on this network, 1 = a router, 2 = out on the internet.
  tier: number
  /// Which cluster the node belongs to: a subnet, or one internet operator.
  group: string
  groupLabel: string
  /// The larger zone the cluster sits in, drawn as a box around it.
  outer: string
  outerLabel: string
  radius: number
  x: number
  y: number
  vx?: number
  vy?: number
  /// Set when the user has dragged this node, which pins it.
  fx?: number | null
  fy?: number | null
  /// How many hosts this node stands for, when it stands for more than itself.
  stands_for?: number
  /// The hosts it stands for, so a search or a filter can still light it.
  held?: string[]
}

export interface Edge {
  id: string
  source: string | Node
  target: string | Node
  link: Link
  weight: number
}

export interface GroupBox {
  key: string
  label: string
  /// A word for what kind of part of the network this is: LAN, WAN, SOHO, a country.
  kind: string
  /// Why the engine called it that, for the tooltip.
  reason: string
  tier: number
  x: number
  y: number
  w: number
  h: number
  count: number
  fromDhcp: boolean
  /// True for the larger box drawn around several clusters.
  isOuter: boolean
}

export interface Layout {
  nodes: Node[]
  edges: Edge[]
  groups: GroupBox[]
  byId: Map<string, Node>
  /// Groups that were collapsed, and by how much, so the view can say so.
  collapsed: { group: string; hidden: number }[]
  /// The per-cluster limit in force, for the density control's label.
  limit: number
  /// The limit on the map as a whole.
  total: number
}

/// The registrable-looking part of a hostname, for the fallback grouping used when a
/// model was built before zones existed.
function domainOf(name: string): string | null {
  const parts = name.toLowerCase().replace(/\.$/, '').split('.')
  if (parts.length < 2) return null
  const tail = parts.slice(-2).join('.')
  const twoPart = /^(co|com|net|org|ac|gov|edu)\.[a-z]{2}$/
  if (parts.length >= 3 && twoPart.test(tail)) return parts.slice(-3).join('.')
  return tail
}

function prefix16(ip: string): string {
  if (ip.includes(':')) {
    const segs = ip.split(':').filter(Boolean)
    return segs.length >= 2 ? `${segs[0]}:${segs[1]}::/32` : ip
  }
  const o = ip.split('.')
  return o.length === 4 ? `${o[0]}.${o[1]}.0.0/16` : ip
}

/// Nodes are sized by how much they carried, within a range that keeps every icon
/// legible: a silent device still has to be identifiable.
function nodeRadius(h: Host): number {
  const roles = new Set(h.roles)
  if (roles.has('gateway')) return 23
  if (roles.has('router') || h.device_type === 'switch' || h.device_type === 'firewall') return 20
  const scale = Math.log10(Math.max(h.bytes, 1)) // 0 at 1 byte, 7 at 10 MB
  return Math.max(13, Math.min(19, 13 + scale * 0.9))
}

export function tierOf(h: Host): number {
  if (h.roles.includes('gateway') || h.roles.includes('router')) return 1
  if (h.external) return 2
  return 0
}

/// A short word for a zone's kind, shown on its box.
export const ZONE_WORD: Record<string, string> = {
  wan: 'WAN',
  lan: 'LAN',
  soho: 'SOHO',
  guest: 'separated',
  'io-t': 'devices',
  dmz: 'DMZ',
  vpn: 'VPN',
  'link-local': 'self-assigned',
  internet: 'internet',
  region: 'location',
  multicast: 'group addresses',
}

/// Which cluster and which surrounding box a host belongs to.
///
/// The zones the engine worked out are used when they are there. The fallback exists so
/// a model stored by an older version still draws something sensible.
function placeOf(
  h: Host,
  zones: Map<string, Zone>,
): { key: string; label: string; outer: string; outerLabel: string } {
  const own = h.zone ? zones.get(h.zone) : undefined
  if (own) {
    const parent = own.parent ? zones.get(own.parent) : undefined
    return {
      key: own.id,
      label: own.label,
      outer: parent ? parent.id : own.id,
      outerLabel: parent ? parent.label : own.label,
    }
  }
  // --- fallback: group by subnet, then by name, then by address block
  let key: string
  let label: string
  if (!h.external && h.subnet) {
    key = h.subnet
    label = h.subnet
  } else if (tierOf(h) === 1) {
    key = '__routers'
    label = 'Routers'
  } else if (!h.external) {
    key = '__local'
    label = 'This network'
  } else {
    const named = h.names.find(
      (n) => n.source === 'dns' || n.source === 'tls' || n.source === 'http',
    )
    const dom = named ? domainOf(named.name) : null
    if (dom) {
      key = `d:${dom}`
      label = dom
    } else {
      const ip = h.ips[0]
      key = ip ? `n:${prefix16(ip)}` : '__internet'
      label = ip ? prefix16(ip) : 'Internet'
    }
  }
  return { key, label, outer: key, outerLabel: label }
}

/// How many nodes the map may draw: in one cluster, and in total.
///
/// Both follow the size of the map itself, so a larger window — or a wider one, after the
/// tables are hidden — really does show more of the network, which is the whole point of
/// zooming out. The density control multiplies both when somebody wants more regardless.
///
/// The total matters as much as the per-cluster limit: a capture of a busy machine
/// reaches a hundred internet addresses that share nothing, so a hundred clusters of one
/// slip under any per-cluster limit and still cover the map in unreadable confetti.
export function mapBudget(
  width: number,
  height: number,
  detail: string,
): { total: number; perGroup: number } {
  if (detail === 'everything') {
    return { total: Number.MAX_SAFE_INTEGER, perGroup: Number.MAX_SAFE_INTEGER }
  }
  const area = Math.max(width * height, 120_000)
  // A node with its label needs roughly 14,000 square pixels before the labels start
  // colliding; this was settled by looking at real captures rather than by arithmetic.
  const total = Math.max(24, Math.round(area / 14_000))
  const perGroup = Math.max(8, Math.round(total / 4))
  const times = detail === 'more' ? 3 : 1
  return { total: total * times, perGroup: perGroup * times }
}

/// Replaces the quiet members of a crowded cluster with a single node.
///
/// A capture of a busy network reaches thousands of internet addresses, and drawing all
/// of them produces confetti that says less than a few dozen well-placed nodes would. The
/// busiest are kept because those are what anybody looks at; the rest are summed into one
/// node that says how many it stands for, and clicking that opens the group out. The
/// tables still list every host.
function collapseCrowdedGroups(
  nodes: Node[],
  budget: { total: number; perGroup: number },
  expanded: Set<string>,
): { nodes: Node[]; merged: Map<string, string>; collapsed: { group: string; hidden: number }[] } {
  // Which node each hidden host is now represented by.
  const merged = new Map<string, string>()
  const collapsed: { group: string; hidden: number }[] = []

  /// One node standing for several, carrying their totals so the traffic still adds up.
  ///
  /// `as` renames the box it belongs to, for an aggregate that stands for hosts drawn from
  /// several zones at once and so belongs to none of them.
  const aggregateOf = (
    id: string,
    group: string,
    label: string,
    hide: Node[],
    as?: { outer: string; outerLabel: string; groupLabel: string },
  ): Node => {
    const first = hide[0]
    const bytes = hide.reduce((t, n) => t + n.host.bytes, 0)
    for (const n of hide) merged.set(n.id, id)
    return {
      id,
      tier: first.tier,
      group,
      groupLabel: as?.groupLabel ?? first.groupLabel,
      outer: as?.outer ?? first.outer,
      outerLabel: as?.outerLabel ?? first.outerLabel,
      radius: Math.max(18, Math.min(30, 18 + Math.log10(Math.max(bytes, 10)) * 1.4)),
      x: 0,
      y: 0,
      fx: null,
      fy: null,
      stands_for: hide.length,
      held: hide.map((n) => n.id),
      host: {
        // Every array this stands for is replaced rather than inherited: a shallow spread
        // would alias the first member's arrays into the aggregate, which is how the same
        // mistake in buildGraph came to write into the model.
        ...first.host,
        roles: [...first.host.roles],
        id,
        mac: null,
        ips: [],
        names: [],
        label,
        packets: hide.reduce((t, n) => t + n.host.packets, 0),
        bytes,
        bytes_sent: hide.reduce((t, n) => t + n.host.bytes_sent, 0),
        bytes_received: hide.reduce((t, n) => t + n.host.bytes_received, 0),
        listening_ports: [],
        device_type: first.host.external ? 'internet' : 'unknown',
        device_type_reason: `it stands for ${hide.length} devices grouped together to keep the map readable. Click to open the group out.`,
      },
    }
  }

  // --- first pass: a single crowded cluster keeps its busiest members.
  const byGroup = new Map<string, Node[]>()
  for (const n of nodes) {
    const list = byGroup.get(n.group) ?? []
    list.push(n)
    byGroup.set(n.group, list)
  }

  let kept: Node[] = []
  for (const [group, members] of byGroup) {
    if (members.length <= budget.perGroup || expanded.has(group)) {
      kept.push(...members)
      continue
    }
    const sorted = [...members].sort((a, b) => b.host.bytes - a.host.bytes)
    const show = sorted.slice(0, Math.max(1, budget.perGroup - 1))
    const hide = sorted.slice(Math.max(1, budget.perGroup - 1))
    kept.push(...show)
    kept.push(
      aggregateOf(
        `cluster:${group}`,
        group,
        `${hide.length} more in ${hide[0].groupLabel}`,
        hide,
      ),
    )
    collapsed.push({ group, hidden: hide.length })
  }

  // --- second pass: the map as a whole.
  //
  // Many small clusters pass the first pass untouched and still leave a map nobody can
  // read. The quietest of them are folded together by the part of the network they are
  // in, so what is left is the traffic that matters and a node saying how much else
  // there was — rather than an even spread of a hundred things at equal weight.
  if (kept.length > budget.total) {
    const sorted = [...kept].sort((a, b) => b.host.bytes - a.host.bytes)
    const show = sorted.slice(0, Math.max(1, budget.total))
    const tail = sorted
      .slice(Math.max(1, budget.total))
      // A group the person opened out stays open, whatever the budget says.
      .filter((n) => {
        if (expanded.has(n.group) || expanded.has(n.outer) || n.stands_for) {
          show.push(n)
          return false
        }
        return true
      })

    const byOuter = new Map<string, Node[]>()
    for (const n of tail) {
      const list = byOuter.get(n.outer) ?? []
      list.push(n)
      byOuter.set(n.outer, list)
    }
    kept = show
    // Zones holding a single node over budget cannot be folded into themselves, so they
    // are pooled by tier and folded together. Without this the whole pass did nothing in
    // the commonest case of all: a zone has a parent only when the offline geolocation
    // database resolved a country, so with no database installed every operator is its own
    // outer zone, every tail entry was a lone member, and a map budgeted for eighty nodes
    // drew four hundred — the exact confetti this pass exists to prevent.
    const lonely = new Map<number, Node[]>()
    for (const [outer, members] of byOuter) {
      if (members.length === 1) {
        const tier = members[0].tier
        lonely.set(tier, [...(lonely.get(tier) ?? []), members[0]])
        continue
      }
      kept.push(
        // Keyed by the part of the network, so clicking it opens all of them at once
        // rather than only whichever cluster the first of them came from.
        aggregateOf(
          `cluster:outer:${outer}`,
          outer,
          `${members.length} quieter in ${members[0].outerLabel}`,
          members,
        ),
      )
      collapsed.push({ group: members[0].outerLabel, hidden: members.length })
    }
    for (const [tier, members] of lonely) {
      // One left over is not worth a node that says so.
      if (members.length === 1) {
        kept.push(members[0])
        continue
      }
      const where = tier === 0 ? 'on this network' : tier === 1 ? 'among the routers' : 'elsewhere'
      const label = `${members.length} quieter ${where}`
      kept.push(
        aggregateOf(`cluster:tier:${tier}`, `cluster:tier:${tier}`, label, members, {
          outer: `cluster:tier:${tier}`,
          outerLabel: label,
          groupLabel: label,
        }),
      )
      collapsed.push({ group: label, hidden: members.length })
    }
  }

  return { nodes: kept, merged, collapsed }
}

export function buildGraph(
  model: Model,
  budget: { total: number; perGroup: number },
  expanded: Set<string>,
): { nodes: Node[]; edges: Edge[]; collapsed: { group: string; hidden: number }[] } {
  const zones = new Map((model.zones ?? []).map((z) => [z.id, z]))
  const nodes: Node[] = model.hosts.map((host) => {
    const place = placeOf(host, zones)
    return {
      id: host.id,
      host,
      tier: tierOf(host),
      group: place.key,
      groupLabel: place.label,
      outer: place.outer,
      outerLabel: place.outerLabel,
      radius: nodeRadius(host),
      x: 0,
      y: 0,
      fx: null,
      fy: null,
    }
  })
  const { nodes: shown, merged, collapsed } = collapseCrowdedGroups(nodes, budget, expanded)
  const present = new Set(shown.map((n) => n.id))
  const to = (id: string) => merged.get(id) ?? id

  // Links into a collapsed cluster are summed onto one link, so the aggregate node
  // still shows how much traffic the group it stands for actually carried.
  const combined = new Map<string, Link>()
  for (const l of model.links) {
    const a = to(l.a)
    const b = to(l.b)
    if (!present.has(a) || !present.has(b) || a === b) continue
    if (a === l.a && b === l.b) {
      combined.set(l.id, l)
      continue
    }
    const key = a <= b ? `${a}~${b}` : `${b}~${a}`
    const existing = combined.get(key)
    if (!existing) {
      // `apps` is copied, not shared. An object spread is shallow, so the merged link kept
      // a reference to the model's own array and the push below wrote protocols back into
      // it: drawing the map quietly changed the model, and the inspector then listed
      // protocols a conversation never carried.
      combined.set(key, { ...l, id: key, a, b, path: [a, b], apps: [...l.apps] })
    } else {
      existing.bytes += l.bytes
      existing.packets += l.packets
      existing.bytes_ab += l.bytes_ab
      existing.bytes_ba += l.bytes_ba
      existing.flow_count += l.flow_count
      for (const app of l.apps) if (!existing.apps.includes(app)) existing.apps.push(app)
    }
  }

  const edges: Edge[] = [...combined.values()].map((l) => ({
    id: l.id,
    source: l.a,
    target: l.b,
    link: l,
    weight: Math.log10(Math.max(l.bytes, 10)),
  }))
  return { nodes: shown, edges, collapsed }
}

export interface RunOptions {
  width: number
  height: number
  /// Positions the user has dragged, which are kept across rebuilds.
  pinned?: Record<string, { x: number; y: number }>
  /// Where nodes sat in the previous layout. Starting from these keeps a map that is
  /// being rebuilt — a live capture, say — stable rather than rearranging each time.
  previous?: Record<string, { x: number; y: number }>
  /// Map density: how much of a crowded group to draw.
  detail?: string
  /// Groups the person has opened out.
  expanded?: string[]
}

/// Runs the simulation to rest and returns the finished layout.
///
/// This runs synchronously: a few hundred ticks over a few hundred nodes is a few
/// milliseconds, and a settled layout avoids nodes drifting under the user's cursor.
export function computeLayout(model: Model, opts: RunOptions): Layout {
  const { width, height, pinned = {}, previous = {}, detail = 'grouped', expanded = [] } = opts
  const budget = mapBudget(width, height, detail)
  const { nodes, edges, collapsed } = buildGraph(model, budget, new Set(expanded))
  const zones = new Map((model.zones ?? []).map((z) => [z.id, z]))

  // --- where each cluster belongs on the canvas
  //
  // The map keeps its left-to-right reading — this network, the routers, the internet —
  // and inside each of those columns the parts of the network are laid out as a grid
  // rather than as one tall stack. A capture of a busy machine reaches twenty or thirty
  // operators in half a dozen countries, and a stack of thirty bands on a screen seven
  // hundred pixels tall gives each of them twenty pixels: the boxes then overlap, and a
  // box that overlaps another is worse than no box at all.
  // One outer zone belongs to exactly one tier: the lowest its members sit in.
  //
  // It used to be filed under every tier its members had, and each tier tiled its own
  // rectangle for it, so the last one written won. That is the ordinary case rather than a
  // corner: a gateway holding a private address is grouped into the same subnet zone as
  // the plain hosts — it is *why* that zone reads as a home or small office — and the
  // gateway sits in the routers tier. Whether the whole local network was drawn in its own
  // column or crushed into the narrow router column then depended on where the gateway
  // happened to fall in `model.hosts`, which nothing sorts.
  const tierOfOuter = new Map<string, number>()
  for (const n of nodes) {
    const held = tierOfOuter.get(n.outer)
    if (held === undefined || n.tier < held) tierOfOuter.set(n.outer, n.tier)
  }
  const tierOuters = new Map<number, string[]>()
  const outerGroups = new Map<string, string[]>()
  const outerOf = new Map<string, string>()
  const groupSize = new Map<string, number>()
  for (const n of nodes) {
    outerOf.set(n.group, n.outer)
    groupSize.set(n.group, (groupSize.get(n.group) ?? 0) + 1)
    const tier = tierOfOuter.get(n.outer) ?? n.tier
    const outers = tierOuters.get(tier) ?? []
    if (!outers.includes(n.outer)) outers.push(n.outer)
    tierOuters.set(tier, outers)
    const groups = outerGroups.get(n.outer) ?? []
    if (!groups.includes(n.group)) groups.push(n.group)
    outerGroups.set(n.outer, groups)
  }
  // Biggest first, so the part of the network carrying the most is at the top left where
  // the eye starts, and the long tail of one-host operators is below it.
  const bySize = (a: string, b: string) => {
    const sa = (outerGroups.get(a) ?? [a]).reduce((t, g) => t + (groupSize.get(g) ?? 0), 0)
    const sb = (outerGroups.get(b) ?? [b]).reduce((t, g) => t + (groupSize.get(g) ?? 0), 0)
    return sb - sa || a.localeCompare(b)
  }
  for (const list of tierOuters.values()) list.sort(bySize)
  for (const list of outerGroups.values()) {
    list.sort((a, b) => (groupSize.get(b) ?? 0) - (groupSize.get(a) ?? 0) || a.localeCompare(b))
  }

  const hasRouters = (tierOuters.get(1)?.length ?? 0) > 0
  /// The slice of the canvas a tier gets, as a fraction of the width.
  const slabOf = (tier: number): [number, number] => {
    if (!hasRouters) return tier === 2 ? [0.5, 0.99] : [0.02, 0.44]
    const slabs: [number, number][] = [
      [0.02, 0.3],
      [0.36, 0.52],
      [0.56, 0.99],
    ]
    return slabs[tier] ?? slabs[1]
  }

  /// Divides a rectangle between items in proportion to their weight.
  ///
  /// A plain grid gives a country holding thirty addresses the same cell as one holding
  /// two, so the big one piles up while the small one sits in white space. This splits
  /// the list in two at roughly half the weight, cuts the rectangle the same way along
  /// its longer side, and repeats — which keeps each piece close to square and gives
  /// every part of the network room in proportion to what is in it.
  const tile = (
    items: { key: string; weight: number }[],
    rect: Rect,
    into: Map<string, Rect>,
  ): void => {
    if (items.length === 0) return
    if (items.length === 1) {
      into.set(items[0].key, rect)
      return
    }
    const total = items.reduce((t, i) => t + i.weight, 0)
    let half = 0
    let cut = 0
    while (cut < items.length - 1 && half + items[cut].weight <= total / 2) {
      half += items[cut].weight
      cut++
    }
    // At least one item on each side. Without this, an item heavier than half the total
    // leaves the first side empty and the second side the whole list again, for ever.
    if (cut === 0) {
      cut = 1
      half = items[0].weight
    }
    const share = total > 0 ? Math.min(0.85, Math.max(0.15, half / total)) : 0.5
    const horizontal = rect.w >= rect.h
    const first = horizontal
      ? { x: rect.x, y: rect.y, w: rect.w * share, h: rect.h }
      : { x: rect.x, y: rect.y, w: rect.w, h: rect.h * share }
    const second = horizontal
      ? { x: rect.x + first.w, y: rect.y, w: rect.w - first.w, h: rect.h }
      : { x: rect.x, y: rect.y + first.h, w: rect.w, h: rect.h - first.h }
    tile(items.slice(0, cut), first, into)
    tile(items.slice(cut), second, into)
  }

  // Where each cluster is pulled to: its own piece of its tier, sized by how much is in
  // it, with the pieces of one part of the network cut out of that part's own piece.
  const target = new Map<string, { x: number; y: number }>()
  /// The rectangle each cluster must stay inside, kept alongside the point it is pulled to.
  const cell = new Map<string, Rect>()
  const sizeOfOuter = (outer: string) =>
    (outerGroups.get(outer) ?? [outer]).reduce((t, g) => t + (groupSize.get(g) ?? 0), 0)

  for (const [tier, outers] of tierOuters) {
    const [x0, x1] = slabOf(tier)
    const slab: Rect = {
      x: width * x0,
      y: height * 0.03,
      w: width * (x1 - x0),
      h: height * 0.94,
    }
    const outerRects = new Map<string, Rect>()
    tile(
      outers.map((o) => ({ key: o, weight: Math.max(1, sizeOfOuter(o)) })),
      slab,
      outerRects,
    )
    for (const [outer, rect] of outerRects) {
      const groups = outerGroups.get(outer) ?? [outer]
      // A little inset, so two neighbouring boxes do not share an edge.
      const inset = Math.min(16, rect.w * 0.1, rect.h * 0.1)
      const inner: Rect = {
        x: rect.x + inset,
        y: rect.y + inset,
        w: Math.max(10, rect.w - inset * 2),
        h: Math.max(10, rect.h - inset * 2),
      }
      const groupRects = new Map<string, Rect>()
      tile(
        groups.map((g) => ({ key: g, weight: Math.max(1, groupSize.get(g) ?? 1) })),
        inner,
        groupRects,
      )
      for (const [group, r] of groupRects) {
        target.set(group, { x: r.x + r.w / 2, y: r.y + r.h / 2 })
        cell.set(group, r)
      }
    }
  }

  const aim = (n: Node) => target.get(n.group) ?? { x: width / 2, y: height / 2 }

  /// The forces only *pull* a node towards its cell; this is what keeps it there. Without
  /// a hard bound, charge and collision push the busiest clusters straight through their
  /// neighbours, and on a capture with thousands of devices the nested boxes collapse back
  /// into one overlapping crowd — measured on the 5,200-host stress capture, where the
  /// local subnet and the internet boxes ended up drawn on top of each other.
  const hold = (n: Node) => {
    if (n.fx != null || n.fy != null) return // a pinned node is where the person put it
    const r = cell.get(n.group)
    if (!r) return
    const padX = Math.min(n.radius + 4, r.w / 2)
    const padY = Math.min(n.radius + 4, r.h / 2)
    n.x = Math.max(r.x + padX, Math.min(r.x + r.w - padX, n.x))
    n.y = Math.max(r.y + padY, Math.min(r.y + r.h - padY, n.y))
  }

  for (const n of nodes) {
    const p = pinned[n.id]
    if (p) {
      n.x = p.x
      n.y = p.y
      n.fx = p.x
      n.fy = p.y
    } else if (previous[n.id]) {
      n.x = previous[n.id].x
      n.y = previous[n.id].y
    } else {
      // Start near where the node belongs so the simulation settles quickly and the
      // result is the same every time for the same capture.
      const jitter = hash(n.id)
      const t = aim(n)
      n.x = t.x + (jitter % 50) - 25
      n.y = t.y + ((jitter >> 8) % 50) - 25
    }
  }

  const sim: Simulation<Node, Edge> = forceSimulation(nodes)
    .force(
      'link',
      forceLink<Node, Edge>(edges)
        .id((d) => d.id)
        .distance((e) => 80 + 60 / Math.max(1, e.weight))
        .strength((e) => Math.min(0.35, 0.05 * e.weight)),
    )
    .force('charge', forceManyBody<Node>().strength((d) => -190 - d.radius * 11))
    // Holding each cluster to its own cell is what keeps the boxes from overlapping.
    .force('x', forceX<Node>((d) => aim(d).x).strength(0.5))
    .force('y', forceY<Node>((d) => aim(d).y).strength(0.5))
    .force(
      'collide',
      forceCollide<Node>((d) => d.radius + 15).iterations(2),
    )
    .stop()

  const known = nodes.filter((n) => previous[n.id] || pinned[n.id]).length
  const settled = nodes.length > 0 && known / nodes.length > 0.8
  sim.alpha(settled ? 0.3 : 1).alphaDecay(0.045)
  const ticks = settled ? 60 : 320
  for (let i = 0; i < ticks && sim.alpha() > 0.005; i++) {
    sim.tick()
    for (const n of nodes) hold(n)
  }
  sim.stop()

  // Keep everything inside the canvas with a margin for labels, then inside its own cell:
  // the cell is the tighter of the two, and it is the one the boxes are drawn from.
  const margin = 46
  for (const n of nodes) {
    n.x = Math.max(margin, Math.min(width - margin, n.x))
    n.y = Math.max(margin, Math.min(height - margin, n.y))
    hold(n)
  }

  // Clamping is what stacks devices: two nodes pushed past the same corner of a cell, or
  // past the same edge of the canvas, both land on that exact point. They then draw as one
  // dot and only the one on top can be clicked, so the devices underneath cannot be
  // selected or inspected at all — they are on the map and unreachable. Nothing earlier
  // can prevent this, because it is the clamping itself that does it, so it is undone here:
  // each node that lands on a taken point is walked outwards until it finds one of its own.
  const APART = 5
  const taken = new Set<string>()
  const spot = (x: number, y: number) => `${Math.round(x / APART)},${Math.round(y / APART)}`
  // Dragged nodes are where the person put them and are never moved, so they claim their
  // spots before anything else is placed. Claiming them in document order instead would
  // let an ordinary node take a dragged node's spot and leave the dragged one stacked on
  // it — the one case where the person can see exactly where they expect a node to be.
  for (const n of nodes) if (n.fx != null || n.fy != null) taken.add(spot(n.x, n.y))
  for (const n of nodes) {
    if (n.fx != null || n.fy != null) continue
    if (!taken.has(spot(n.x, n.y))) {
      taken.add(spot(n.x, n.y))
      continue
    }
    const r = cell.get(n.group)
    const from = { x: n.x, y: n.y }
    for (let step = 1; step <= 64; step++) {
      // Golden angle again: successive steps face different ways, so a node wedged into a
      // corner escapes along whichever edge still has room, and the search widens.
      const angle = step * 2.39996323
      const reach = APART * Math.sqrt(step)
      let x = from.x + Math.cos(angle) * reach
      let y = from.y + Math.sin(angle) * reach
      // The cell is honoured first. Past half the search it is given up: a box drawn a
      // few pixels wider than planned is a smaller lie than a device nobody can click.
      if (r && step <= 32) {
        const padX = Math.min(n.radius + 4, r.w / 2)
        const padY = Math.min(n.radius + 4, r.h / 2)
        x = Math.max(r.x + padX, Math.min(r.x + r.w - padX, x))
        y = Math.max(r.y + padY, Math.min(r.y + r.h - padY, y))
      }
      x = Math.max(margin, Math.min(Math.max(margin, width - margin), x))
      y = Math.max(margin, Math.min(Math.max(margin, height - margin), y))
      if (!taken.has(spot(x, y))) {
        n.x = x
        n.y = y
        break
      }
    }
    taken.add(spot(n.x, n.y))
  }

  const byId = new Map(nodes.map((n) => [n.id, n]))
  for (const e of edges) {
    if (typeof e.source === 'string') e.source = byId.get(e.source)!
    if (typeof e.target === 'string') e.target = byId.get(e.target)!
  }

  return {
    nodes,
    edges,
    groups: boxesFor(nodes, model, zones),
    byId,
    collapsed,
    limit: budget.perGroup,
    total: budget.total,
  }
}

/// Bounding boxes for the clusters, and the larger boxes around them.
function boxesFor(nodes: Node[], model: Model, zones: Map<string, Zone>): GroupBox[] {
  const dhcpSubnets = new Set(model.subnets.filter((s) => s.from_dhcp).map((s) => s.cidr))
  const out: GroupBox[] = []

  const bounds = (members: Node[], pad: number) => {
    const xs = members.map((m) => m.x)
    const ys = members.map((m) => m.y)
    const rs = Math.max(...members.map((m) => m.radius))
    return {
      x: Math.min(...xs) - rs - pad,
      y: Math.min(...ys) - rs - pad,
      w: Math.max(...xs) - Math.min(...xs) + (rs + pad) * 2,
      h: Math.max(...ys) - Math.min(...ys) + (rs + pad) * 2,
    }
  }

  // --- the clusters themselves
  const groups = new Map<string, Node[]>()
  for (const n of nodes) {
    const list = groups.get(n.group) ?? []
    list.push(n)
    groups.set(n.group, list)
  }
  for (const [key, members] of groups) {
    const zone = zones.get(key)
    // A box around a single node is noise. A zone earns its box at two, because the
    // engine found evidence for it; a group the map invented from an address prefix has
    // to be bigger than that before it is worth the ink.
    if (members.length < (zone ? 2 : 3)) continue
    out.push({
      key,
      label: members[0].groupLabel,
      kind: zone ? (ZONE_WORD[zone.kind] ?? zone.kind) : '',
      reason: zone?.reason ?? '',
      tier: members[0].tier,
      ...bounds(members, 26),
      count: members.length,
      fromDhcp: dhcpSubnets.has(members[0].groupLabel),
      isOuter: false,
    })
  }

  // --- the larger boxes: only where one really holds several clusters, since a box
  //     drawn around a single box says nothing and costs room.
  const outers = new Map<string, Node[]>()
  for (const n of nodes) {
    if (n.outer === n.group) continue
    const list = outers.get(n.outer) ?? []
    list.push(n)
    outers.set(n.outer, list)
  }
  for (const [key, members] of outers) {
    const inner = new Set(members.map((m) => m.group))
    if (inner.size < 2) continue
    const zone = zones.get(key)
    out.push({
      key,
      label: members[0].outerLabel,
      kind: zone ? (ZONE_WORD[zone.kind] ?? zone.kind) : '',
      reason: zone?.reason ?? '',
      tier: members[0].tier,
      ...bounds(members, 48),
      count: members.length,
      fromDhcp: false,
      isOuter: true,
    })
  }

  // Draw the biggest boxes first so smaller ones stay readable on top.
  out.sort((a, b) => b.w * b.h - a.w * a.h)
  return out
}

/// A stable pseudo-random value from an id, so a capture always lays out the same way.
function hash(s: string): number {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return Math.abs(h)
}
