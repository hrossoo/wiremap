import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, humanCount, plural } from '../api'
import {
  activeModel,
  DETAIL_STEPS,
  filteredHosts,
  flaggedHosts,
  rateForWindow,
  useStore,
  type Detail,
} from '../store'
import type { Model } from '../types'
import { computeLit, MapRenderer, type Camera, type DrawState } from './draw'
import { computeLayout, type Layout, type Node } from './layout'

const MIN_SCALE = 0.15
const MAX_SCALE = 4

export function MapCanvas() {
  // These two are held as state, not refs, so that the effects below re-run if the
  // element they work on is ever replaced. They used to be refs read by effects with no
  // dependencies, which meant the effects ran once, at mount. A session with nothing in
  // it yet drew a message instead of a canvas, so at that moment there was no canvas to
  // find: the renderer was never built and the animation loop never started. When packets
  // then arrived — from a live capture, or from a file added to an empty session — the
  // canvas appeared with nothing behind it and stayed blank, a black rectangle where the
  // map should be, until the session was reloaded and the component mounted afresh.
  const [canvasEl, setCanvasEl] = useState<HTMLCanvasElement | null>(null)
  const [wrapEl, setWrapEl] = useState<HTMLDivElement | null>(null)
  const rendererRef = useRef<MapRenderer | null>(null)
  const stateRef = useRef<DrawState | null>(null)
  const rafRef = useRef<number | null>(null)
  const dragRef = useRef<{ node: Node | null; sx: number; sy: number; moved: boolean } | null>(null)
  const camRef = useRef<Camera>({ x: 0, y: 0, scale: 1 })

  const store = useStore()
  const model = activeModel(store)
  const [size, setSize] = useState({ w: 0, h: 0 })
  const [pinned, setPinned] = useState<Record<string, { x: number; y: number }>>({})
  const sessionId = store.session?.id ?? null

  // Pinned positions are per session, so a layout the user arranged survives a reload.
  useEffect(() => {
    if (!sessionId) return
    let live = true
    api
      .layout(sessionId)
      .then((l) => {
        if (live && l && typeof l === 'object' && 'pinned' in l) {
          setPinned((l as { pinned?: Record<string, { x: number; y: number }> }).pinned ?? {})
        } else if (live) {
          setPinned({})
        }
      })
      .catch(() => live && setPinned({}))
    return () => {
      live = false
    }
  }, [sessionId])

  const savePinned = useCallback(
    (next: Record<string, { x: number; y: number }>) => {
      setPinned(next)
      if (sessionId) void api.saveLayout(sessionId, { pinned: next }).catch(() => {})
    },
    [sessionId],
  )

  // Follow the container's size.
  useEffect(() => {
    if (!wrapEl) return
    const ro = new ResizeObserver(() => {
      const r = wrapEl.getBoundingClientRect()
      setSize({ w: Math.max(1, r.width), h: Math.max(1, r.height) })
    })
    ro.observe(wrapEl)
    const r = wrapEl.getBoundingClientRect()
    setSize({ w: Math.max(1, r.width), h: Math.max(1, r.height) })
    return () => ro.disconnect()
  }, [wrapEl])

  // The size the layout is built for, which follows the real size only once it has
  // stopped changing. Working out a layout costs tens of milliseconds on a small capture
  // and seconds on a large one at full detail, so doing it for every intermediate size
  // while a panel divider or a window edge is being dragged would lock the window up for
  // as long as the drag lasted. The canvas itself keeps following the real size, so the
  // picture stretches during a drag and is rebuilt once, when the dragging stops.
  const [settled, setSettled] = useState({ w: 0, h: 0 })
  useEffect(() => {
    // The first real measurement is taken at once: waiting would leave the map blank for
    // no reason, and there is nothing being dragged yet.
    if (settled.w < 10) {
      setSettled(size)
      return
    }
    if (settled.w === size.w && settled.h === size.h) return
    const t = window.setTimeout(() => setSettled(size), 140)
    return () => window.clearTimeout(t)
  }, [size, settled.w, settled.h])

  // Where each node sat last time, so a rebuilt layout starts from the picture already
  // on screen instead of rearranging itself under the cursor.
  const lastPositions = useRef<Record<string, { x: number; y: number }>>({})
  const layout: Layout | null = useMemo(() => {
    if (!model || settled.w < 10 || model.hosts.length === 0) return null
    const l = computeLayout(model, {
      width: settled.w,
      height: settled.h,
      pinned,
      previous: lastPositions.current,
      detail: store.detail,
      expanded: store.expanded,
    })
    const next: Record<string, { x: number; y: number }> = {}
    for (const n of l.nodes) next[n.id] = { x: n.x, y: n.y }
    lastPositions.current = next
    return l
  }, [model, settled.w, settled.h, pinned, store.detail, store.expanded])

  // The view is fitted once per session, never on every rebuild. A live capture replaces
  // the model about once a second, and refitting then would throw away the zoom and pan
  // the person had just set.
  //
  // Nor is it refitted when the window or a panel changes size. It used to be, and that
  // made every pixel of a divider drag throw away the view you had set up; making room to
  // look at something closely is a poor moment to be zoomed back out. `Fit` does it when
  // it is wanted.
  const fittedFor = useRef<string | null>(null)
  useEffect(() => {
    if (!layout || settled.w < 10) return
    // Changing the density is a request to see a different amount of the network, so the
    // view is refitted then too; a live capture rebuilding the model is not.
    const key = `${sessionId}|${store.detail}`
    if (fittedFor.current === key) return
    fittedFor.current = key
    camRef.current = fitCamera(layout, settled.w, settled.h)
  }, [layout, settled.w, settled.h, sessionId, store.detail])

  // What stays bright: the search, the chosen protocol and the chosen part of the
  // network together, so clicking a protocol chip lights the devices that used it.
  const matches = useMemo(
    () =>
      model
        ? filteredHosts(model, {
            search: store.search,
            protocol: store.protocol,
            zone: store.zone,
          })
        : null,
    [model, store.search, store.protocol, store.zone],
  )
  const flagged = useMemo(() => (model ? flaggedHosts(model.flags) : new Map()), [model])
  const rate = useMemo(() => (model ? rateForWindow(model, store.window) : null), [model, store.window])

  // A node standing for a group counts as a match when any host inside it matches, so a
  // filter does not make a whole collapsed group vanish into the background.
  const matchesWithClusters = useMemo(() => {
    if (!matches || !layout) return matches
    const out = new Set(matches)
    for (const n of layout.nodes) {
      if (n.held?.some((id) => matches.has(id))) out.add(n.id)
    }
    return out
  }, [matches, layout])

  // Build the draw state and keep it in a ref so the animation loop stays stable.
  useEffect(() => {
    if (!layout) {
      stateRef.current = null
      return
    }
    const { litEdges, litNodes } = computeLit(layout, store.selected)
    stateRef.current = {
      layout,
      camera: camRef.current,
      hover: store.hover,
      selected: store.selected,
      matches: matchesWithClusters,
      rate,
      litEdges,
      litNodes,
      flagged,
      animate: store.animate,
      showLabels: store.showLabels,
    }
    rendererRef.current?.seedParticles(stateRef.current)
  }, [
    layout,
    store.selected,
    store.hover,
    matchesWithClusters,
    rate,
    flagged,
    store.animate,
    store.showLabels,
  ])

  // One renderer, one animation loop.
  useEffect(() => {
    if (!canvasEl) return
    const renderer = new MapRenderer(canvasEl)
    rendererRef.current = renderer
    // A renderer built after the size and the draw state were already settled has missed
    // both, and the effects that set them will not run again on its account. So it takes
    // them now: without the resize it would draw at the canvas element's default 300×150
    // whatever the window's size, and without the seed there would be no traffic dots.
    // Measured here rather than read from `size`, so that this effect does not have to
    // depend on the size and rebuild the renderer every time the window changes.
    const r = wrapEl?.getBoundingClientRect()
    renderer.resize(Math.max(1, r?.width ?? 1), Math.max(1, r?.height ?? 1), window.devicePixelRatio || 1)
    if (stateRef.current) renderer.seedParticles(stateRef.current)
    let running = true
    const loop = (now: number) => {
      if (!running) return
      const st = stateRef.current
      if (st) {
        st.camera = camRef.current
        renderer.frame(st, now)
      }
      rafRef.current = requestAnimationFrame(loop)
    }
    rafRef.current = requestAnimationFrame(loop)
    return () => {
      running = false
      if (rafRef.current) cancelAnimationFrame(rafRef.current)
      rendererRef.current = null
    }
  }, [canvasEl, wrapEl])

  useEffect(() => {
    rendererRef.current?.resize(size.w, size.h, window.devicePixelRatio || 1)
  }, [size.w, size.h])

  // --- pointer handling

  const onPointerDown = (e: React.PointerEvent) => {
    const st = stateRef.current
    const r = rendererRef.current
    if (!st || !r) return
    const rect = e.currentTarget.getBoundingClientRect()
    const sx = e.clientX - rect.left
    const sy = e.clientY - rect.top
    const node = r.hitTest(st, sx, sy)
    dragRef.current = { node, sx, sy, moved: false }
    ;(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId)
  }

  const onPointerMove = (e: React.PointerEvent) => {
    const st = stateRef.current
    const r = rendererRef.current
    if (!st || !r) return
    const rect = e.currentTarget.getBoundingClientRect()
    const sx = e.clientX - rect.left
    const sy = e.clientY - rect.top
    const drag = dragRef.current

    if (!drag) {
      const node = r.hitTest(st, sx, sy)
      const id = node?.id ?? null
      if (id !== store.hover) store.setHover(id)
      ;(e.currentTarget as HTMLElement).style.cursor = node ? 'pointer' : 'grab'
      return
    }

    const dx = sx - drag.sx
    const dy = sy - drag.sy
    if (!drag.moved && Math.hypot(dx, dy) > 3) drag.moved = true
    if (!drag.moved) return

    if (drag.node) {
      // Dragging a device pins it where it is put.
      const w = r.screenToWorld(camRef.current, sx, sy)
      drag.node.x = w.x
      drag.node.y = w.y
      drag.node.fx = w.x
      drag.node.fy = w.y
    } else {
      camRef.current = { ...camRef.current, x: camRef.current.x + dx, y: camRef.current.y + dy }
      drag.sx = sx
      drag.sy = sy
    }
  }

  const onPointerUp = (e: React.PointerEvent) => {
    const drag = dragRef.current
    dragRef.current = null
    ;(e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId)
    if (!drag) return
    if (!drag.moved) {
      // Clicking a node that stands for a group opens the group out rather than
      // selecting a thing that is not a device.
      if (drag.node?.stands_for) {
        store.toggleExpanded(drag.node.group)
        return
      }
      store.select(drag.node ? drag.node.id : null)
      return
    }
    if (drag.node) {
      savePinned({ ...pinned, [drag.node.id]: { x: drag.node.x, y: drag.node.y } })
    }
  }

  const onWheel = (e: React.WheelEvent) => {
    e.preventDefault()
    const rect = e.currentTarget.getBoundingClientRect()
    const sx = e.clientX - rect.left
    const sy = e.clientY - rect.top
    const cam = camRef.current
    const factor = Math.exp(-e.deltaY * 0.0014)
    const scale = Math.max(MIN_SCALE, Math.min(MAX_SCALE, cam.scale * factor))
    // Keep the point under the cursor fixed while zooming.
    const wx = (sx - cam.x) / cam.scale
    const wy = (sy - cam.y) / cam.scale
    camRef.current = { x: sx - wx * scale, y: sy - wy * scale, scale }
  }

  const resetView = () => {
    if (layout) camRef.current = fitCamera(layout, size.w, size.h)
  }


  const clearPins = () => {
    savePinned({})
  }

  // One tree, whatever there is to draw. The canvas is always mounted — a session with
  // nothing in it yet shows the message over the top of it — so the renderer and the size
  // observer are set up once and are still the right ones when the first packets land.
  const nothingToDraw = !model || model.hosts.length === 0

  return (
    <div ref={setWrapEl} className="relative h-full w-full overflow-hidden">
      <canvas
        ref={setCanvasEl}
        className={`block h-full w-full touch-none ${nothingToDraw ? 'pointer-events-none' : ''}`}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        onWheel={onWheel}
        onPointerLeave={() => store.setHover(null)}
      />
      {/* Over the canvas rather than instead of it, so that the canvas the renderer was
          given is the same one the map is later drawn on. */}
      {nothingToDraw && (
        <div className="absolute inset-0">
          <EmptyMap model={model} />
        </div>
      )}
      {!nothingToDraw && (
        <>
          <MapLegend />
          <div className="pointer-events-none absolute right-3 top-3 flex max-w-[22rem] flex-col items-end gap-2">
            <div className="pointer-events-auto flex gap-1 rounded-lg border border-line bg-ink-800/90 p-1 backdrop-blur">
              <DensityControl layout={layout} />
              <span className="my-1 w-px bg-line" />
              <MapButton onClick={resetView} title="Fit the whole map in view">
                Fit
              </MapButton>
              <MapButton onClick={store.toggleLabels} active={store.showLabels} title="Show device names">
                Labels
              </MapButton>
              <MapButton
                onClick={store.toggleAnimate}
                active={store.animate}
                title="Animate traffic along each link"
              >
                Traffic
              </MapButton>
              {Object.keys(pinned).length > 0 && (
                <MapButton onClick={clearPins} title="Let the layout arrange itself again">
                  Unpin {Object.keys(pinned).length}
                </MapButton>
              )}
            </div>
          </div>
        </>
      )}
      {/* Bottom right, beside the key: the top of the map is where the zone names are
          written, and a panel there covers the thing it is talking about. */}
      {layout && (layout.collapsed.length > 0 || store.expanded.length > 0) && (
        <div className="absolute bottom-3 right-3 max-w-[20rem]">
          <CollapsedNote layout={layout} />
        </div>
      )}
      {store.hover && store.hover !== store.selected && layout && (
        <HoverCard layout={layout} id={store.hover} />
      )}
    </div>
  )
}

const DETAIL_LABEL: Record<Detail, string> = {
  grouped: 'Grouped',
  more: 'More',
  everything: 'Everything',
}

/// How much of a crowded network to draw.
///
/// The limit itself comes from the size of the window — a bigger screen draws more
/// devices at every setting, which is what makes zooming out on a large display worth
/// doing — and this control multiplies it when somebody would rather have all of it.
function DensityControl({ layout }: { layout: Layout | null }) {
  const store = useStore()
  const limit = layout?.limit ?? 0
  return (
    <div className="flex items-center gap-1">
      <span className="pl-1 text-[10px] uppercase tracking-wide text-text-dim/70">Show</span>
      {DETAIL_STEPS.map((d) => (
        <MapButton
          key={d}
          onClick={() => store.setDetail(d)}
          active={store.detail === d}
          title={
            d === 'everything'
              ? 'Draw every device, however crowded the result. On a capture with thousands of devices this costs about a second per key typed into search.'
              : `Up to ${
                  d === 'grouped' ? 'the window’s own limit' : 'three times that'
                } per group; the rest are grouped into one node you can click open`
          }
        >
          {DETAIL_LABEL[d]}
        </MapButton>
      ))}
      {store.detail !== 'everything' && limit > 0 && limit < 1e6 && (
        <span
          className="pr-1 text-[10px] tabular-nums text-text-dim/70"
          title="How many this window has room for: in total, and in any one group. Make the window bigger, or hide the tables, and both go up."
        >
          {humanCount(layout?.total ?? 0)} · {humanCount(limit)}/group
        </span>
      )}
    </div>
  )
}

/// Says plainly what the map is not drawing, and offers the two ways to see it — and the
/// way back from having opened a group out.
///
/// Exported so what it says can be tested without a canvas.
export function CollapsedNote({ layout }: { layout: Layout }) {
  const store = useStore()
  const hidden = layout.collapsed.reduce((t, c) => t + c.hidden, 0)
  const opened = store.expanded.length
  return (
    <div className="pointer-events-auto rounded-lg border border-line bg-ink-800/90 px-2.5 py-1.5 text-[11px] leading-relaxed text-text-dim backdrop-blur">
      {hidden > 0 && (
        <>
          {plural(hidden, 'quiet device is', 'quiet devices are')} grouped into{' '}
          {layout.collapsed.length === 1 ? 'one node' : `${layout.collapsed.length} nodes`} to
          keep this readable; the tables list all of them either way. Click one to open its
          group, or{' '}
          <button
            onClick={() => store.setDetail('everything')}
            className="cursor-pointer text-sky-300 hover:underline"
          >
            draw everything
          </button>
          .
        </>
      )}
      {opened > 0 && (
        // A group is opened by clicking the node that stands for it. That node is then
        // gone, so this is the only way back: without it the group stayed open for the
        // rest of the session, and the density control appeared to have stopped working.
        <p className={hidden > 0 ? 'mt-1.5 border-t border-line pt-1.5' : ''}>
          {opened === 1 ? 'One group is' : `${opened} groups are`} opened out.{' '}
          <button
            onClick={() => store.collapseGroups()}
            className="cursor-pointer text-sky-300 hover:underline"
          >
            {opened === 1 ? 'Close it again' : 'Close them again'}
          </button>
          .
        </p>
      )}
    </div>
  )
}

function MapButton({
  children,
  onClick,
  active,
  title,
}: {
  children: React.ReactNode
  onClick: () => void
  active?: boolean
  title?: string
}) {
  return (
    <button
      onClick={onClick}
      title={title}
      className={`cursor-pointer rounded px-2.5 py-1 text-xs font-medium transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-sky-400 ${
        active ? 'bg-sky-400/15 text-sky-200' : 'text-text-dim hover:bg-ink-600 hover:text-text'
      }`}
    >
      {children}
    </button>
  )
}

/// The key stays collapsed by default: expanded, it would cover part of the map, and
/// anything it hides is a device the person came here to see.
function MapLegend() {
  const [open, setOpen] = useState(false)
  return (
    <div className="absolute bottom-3 left-3 z-10">
      {open ? (
        <div className="flex w-56 flex-col gap-1.5 rounded-lg border border-line bg-ink-800/95 px-3 py-2 text-[11px] text-text-dim backdrop-blur">
          <div className="flex items-center justify-between">
            <span className="font-semibold uppercase tracking-wide">Key</span>
            <button
              onClick={() => setOpen(false)}
              className="cursor-pointer rounded px-1.5 hover:text-text"
              aria-label="Hide the key"
            >
              ×
            </button>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[#4dd4ff]" />
            On this network
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[#fbbf24]" />
            Router or gateway
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[#a78bfa]" />
            Out on the internet
          </div>
          <div className="mt-1 border-t border-line pt-1.5 leading-relaxed">
            The icon shows what each device appears to be; open one to see why.
            <br />
            Dots travel the way the data went.
            <br />
            Click a device to light its paths.
          </div>
        </div>
      ) : (
        <button
          onClick={() => setOpen(true)}
          className="cursor-pointer rounded-lg border border-line bg-ink-800/85 px-2.5 py-1.5 text-[11px]
            text-text-dim backdrop-blur transition hover:border-line-bright hover:text-text"
        >
          Key
        </button>
      )}
    </div>
  )
}

function HoverCard({ layout, id }: { layout: Layout; id: string }) {
  const node = layout.byId.get(id)
  if (!node) return null
  const host = node.host
  return (
    <div className="pointer-events-none absolute left-1/2 top-3 -translate-x-1/2 max-w-md rounded-lg border border-line bg-ink-800/95 px-3 py-2 text-xs shadow-xl backdrop-blur">
      <div className="font-medium text-text">{host.label}</div>
      <div className="mt-0.5 font-mono text-[11px] text-text-dim">
        {node.stands_for
          ? 'click to open this group out'
          : host.domain
            ? `${host.ips.join(', ') || host.mac || '—'} · ${host.domain}`
            : host.ips.join(', ') || host.mac || '—'}
      </div>
      <div className="mt-0.5 text-[11px] text-text-dim/80">{node.groupLabel}</div>
    </div>
  )
}

function EmptyMap({ model }: { model: Model | null }) {
  return (
    <div className="flex h-full w-full items-center justify-center p-8 text-center">
      <div className="max-w-sm">
        <div className="mx-auto mb-4 h-12 w-12 rounded-full border border-dashed border-line-bright" />
        <h3 className="text-sm font-medium text-text">
          {model ? 'Nothing to map yet' : 'No capture loaded'}
        </h3>
        <p className="mt-1.5 text-xs leading-relaxed text-text-dim">
          {model
            ? 'This session has no packets with addresses in them yet. Add a capture file, or start a live capture, and the map will build itself.'
            : 'Drop a .pcap or .pcapng file anywhere in this window, or start a live capture.'}
        </p>
      </div>
    </div>
  )
}

/// A camera that brings the whole layout into view with a little padding.
function fitCamera(layout: Layout, w: number, h: number): Camera {
  if (layout.nodes.length === 0) return { x: 0, y: 0, scale: 1 }
  // Group boxes and their labels sit outside the nodes themselves, so the bounds are
  // taken from the boxes too; fitting to the nodes alone clipped the labels off the top.
  const xs = layout.nodes.map((n) => n.x)
  const ys = layout.nodes.map((n) => n.y)
  for (const g of layout.groups) {
    xs.push(g.x, g.x + g.w)
    // Extra above the box for the label that is drawn there.
    ys.push(g.y - 22, g.y + g.h)
  }
  const pad = 56
  const minX = Math.min(...xs) - pad
  const maxX = Math.max(...xs) + pad
  const minY = Math.min(...ys) - pad
  const maxY = Math.max(...ys) + pad
  const scale = Math.max(
    MIN_SCALE,
    Math.min(MAX_SCALE, Math.min(w / (maxX - minX), h / (maxY - minY))),
  )
  return {
    scale,
    x: w / 2 - ((minX + maxX) / 2) * scale,
    y: h / 2 - ((minY + maxY) / 2) * scale,
  }
}
