import { useEffect, useMemo, useRef, useState } from 'react'
import { humanBytes, humanDuration } from '../api'
import { appColour } from '../map/draw'
import { activeModel, useStore } from '../store'
import type { Model } from '../types'
import { Divider } from './Divider'

/// How tall the lanes are when nobody has said otherwise.
const HEIGHT = 92
const LANE_LIMIT = 7

/// The timeline: protocol swimlanes over the capture, a window you can brush, and a
/// playhead that walks the map through the capture.
/// Only mounts the real timeline when there is something to draw. The measurement and
/// the drawing live inside, so the element being measured always exists while they run.
export function Timeline() {
  const store = useStore()
  const model = activeModel(store)
  if (!model || model.stats.packets === 0 || model.timeline.buckets <= 1) return null
  return <TimelineStrip model={model} />
}

function TimelineStrip({ model }: { model: Model }) {
  const store = useStore()
  // The strip is as tall as it has been dragged to be. This is the height of the lanes
  // themselves, not of the whole section, so the row of controls above them is not part
  // of what a drag is adjusting.
  const height = store.panes.timeline ?? HEIGHT
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const [width, setWidth] = useState(0)
  const dragRef = useRef<{ from: number } | null>(null)

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const ro = new ResizeObserver(() => setWidth(el.getBoundingClientRect().width))
    ro.observe(el)
    setWidth(el.getBoundingClientRect().width)
    return () => ro.disconnect()
  }, [])

  const lanes = useMemo(() => model.timeline.by_app.slice(0, LANE_LIMIT), [model])

  // Playback walks a window forward through the capture. The interval reads and writes
  // the store directly rather than closing over it, so it is created once per run
  // instead of being torn down and rebuilt on every tick.
  const playing = store.playing
  useEffect(() => {
    if (!playing) return
    const total = model.timeline.buckets
    const span = Math.max(1, Math.round(total / 24))
    const step = Math.max(1, Math.round(total / 240))
    let head = useStore.getState().playhead ?? 0
    const id = window.setInterval(() => {
      head += step
      if (head >= total) head = 0
      const s = useStore.getState()
      s.setPlayhead(head)
      s.setWindow([Math.max(0, head - span), head])
    }, 90)
    return () => window.clearInterval(id)
  }, [playing, model])

  const buckets = model.timeline.buckets
  const toX = (b: number) => (b / buckets) * width
  const fromX = (x: number) => Math.max(0, Math.min(buckets - 1, Math.round((x / width) * buckets)))

  const onPointerDown = (e: React.PointerEvent) => {
    const rect = e.currentTarget.getBoundingClientRect()
    const b = fromX(e.clientX - rect.left)
    dragRef.current = { from: b }
    store.setPlaying(false)
    store.setWindow([b, b])
    ;(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId)
  }
  const onPointerMove = (e: React.PointerEvent) => {
    if (!dragRef.current) return
    const rect = e.currentTarget.getBoundingClientRect()
    const b = fromX(e.clientX - rect.left)
    const from = dragRef.current.from
    store.setWindow([Math.min(from, b), Math.max(from, b)])
  }
  const onPointerUp = (e: React.PointerEvent) => {
    const drag = dragRef.current
    dragRef.current = null
    ;(e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId)
    // A click rather than a drag clears the window instead of selecting one bucket.
    if (drag && store.window && store.window[0] === store.window[1]) store.setWindow(null)
  }

  const win = store.window
  const windowLabel = win
    ? `${humanDuration(win[0] * model.timeline.bucket_secs)} – ${humanDuration(
        (win[1] + 1) * model.timeline.bucket_secs,
      )}`
    : `whole capture · ${humanDuration(model.stats.duration_secs)}`

  return (
    <>
    <Divider pane="timeline" side="above" label="the traffic strip" />
    <section className="min-h-0 shrink overflow-hidden bg-ink-800" aria-label="Traffic over time">
      <div className="flex items-center gap-3 px-4 pb-1 pt-2">
        <h2 className="text-[11px] font-semibold uppercase tracking-wide text-text-dim">Timeline</h2>
        <span className="text-[11px] text-text-dim">{windowLabel}</span>
        <div className="ml-auto flex items-center gap-1.5">
          <button
            className="btn-ghost !px-2.5 !py-1 !text-xs"
            onClick={() => {
              if (store.playing) {
                store.setPlaying(false)
              } else {
                store.setPlayhead(win ? win[1] : 0)
                store.setPlaying(true)
              }
            }}
            title="Walk the map through the capture"
          >
            {store.playing ? '❙❙ Pause' : '▶ Replay'}
          </button>
          {win && (
            <button
              className="btn-ghost !px-2.5 !py-1 !text-xs"
              onClick={() => {
                store.setPlaying(false)
                store.setWindow(null)
              }}
            >
              Whole capture
            </button>
          )}
        </div>
      </div>

      <div ref={wrapRef} className="relative px-4 pb-2">
        <TimelineCanvas model={model} lanes={lanes} width={width} window={win} height={height} />
        <div
          className="absolute inset-x-4 top-0 cursor-crosshair"
          style={{ height }}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
          role="slider"
          aria-label="Select a time window"
          aria-valuemin={0}
          aria-valuemax={buckets - 1}
          aria-valuenow={win ? win[1] : buckets - 1}
          tabIndex={0}
          onKeyDown={(e) => {
            const step = Math.max(1, Math.round(buckets / 60))
            if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
              e.preventDefault()
              const dir = e.key === 'ArrowLeft' ? -1 : 1
              const cur = win ?? [0, buckets - 1]
              const lo = Math.max(0, Math.min(buckets - 1, cur[0] + dir * step))
              const hi = Math.max(lo, Math.min(buckets - 1, cur[1] + dir * step))
              store.setWindow([lo, hi])
            } else if (e.key === 'Escape') {
              store.setWindow(null)
            }
          }}
        >
          {win && (
            <div
              className="pointer-events-none absolute top-0 border-x border-sky-400/70 bg-sky-400/10"
              style={{ left: toX(win[0]), width: Math.max(2, toX(win[1] + 1) - toX(win[0])), height }}
            />
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 pb-2 text-[11px]">
        {lanes.map((l) => {
          const total = l.points.reduce((a, [, v]) => a + v, 0)
          // The lane is one protocol-column value; the group it belongs to is what the
          // rest of the view calls it, and what can be clicked to see its packets.
          const group = model.protocols?.find((g) => g.apps.includes(l.key))
          // Several lanes can belong to one group — TLS 1.2 and TLS 1.3 are two rows and
          // one protocol — so the lane says which it is rather than repeating the group's
          // name twice with no way to tell the rows apart.
          const sharing =
            group && lanes.filter((o) => group.apps.includes(o.key)).length > 1
          const on = group && store.protocol === group.id
          return (
            <button
              key={l.key}
              onClick={() => {
                if (!group) return
                store.setProtocol(on ? null : group.id)
                if (!on) {
                  store.setTab('packets')
                  store.selectPacket(null)
                }
              }}
              disabled={!group}
              title={group ? `${group.note}\nClick to see these packets` : undefined}
              className={`inline-flex items-center gap-1.5 rounded px-1 py-0.5 ${
                group ? 'cursor-pointer hover:bg-ink-600' : ''
              } ${on ? 'bg-sky-400/15 text-sky-100' : 'text-text-dim'}`}
            >
              <span
                className="inline-block h-2 w-2 rounded-sm"
                style={{ background: appColour(l.key) }}
              />
              {sharing ? `${group!.label} · ${l.key}` : (group?.label ?? l.key)}
              <span className="opacity-60">{humanBytes(total)}</span>
            </button>
          )
        })}
        {model.timeline.by_app.length > LANE_LIMIT && (
          <span className="text-text-dim opacity-60">
            +{model.timeline.by_app.length - LANE_LIMIT} more protocols
          </span>
        )}
      </div>
    </section>
    </>
  )
}

/// Draws the swimlanes. Each protocol gets its own strip, scaled to its own peak so a
/// quiet protocol is still legible next to a loud one.
const TimelineCanvas = ({
  model,
  lanes,
  width,
  window: win,
  height,
}: {
  model: Model
  lanes: Model['timeline']['by_app']
  width: number
  window: [number, number] | null
  height: number
}) => {
  const ref = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = ref.current
    if (!canvas || width < 10) return
    const dpr = window.devicePixelRatio || 1
    canvas.width = Math.floor(width * dpr)
    canvas.height = Math.floor(height * dpr)
    canvas.style.width = `${width}px`
    canvas.style.height = `${height}px`
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    ctx.save()
    ctx.scale(dpr, dpr)
    ctx.clearRect(0, 0, width, height)

    const buckets = model.timeline.buckets
    const laneH = lanes.length ? height / lanes.length : height
    const colW = Math.max(1, width / buckets)

    lanes.forEach((lane, i) => {
      const peak = lane.points.reduce((m, [, v]) => Math.max(m, v), 1)
      const base = (i + 1) * laneH - 1
      const colour = appColour(lane.key)
      ctx.fillStyle = colour
      for (const [b, v] of lane.points) {
        const inWindow = !win || (b >= win[0] && b <= win[1])
        ctx.globalAlpha = inWindow ? 0.85 : 0.22
        const h = Math.max(1, (v / peak) * (laneH - 3))
        ctx.fillRect((b / buckets) * width, base - h, colW, h)
      }
      ctx.globalAlpha = 1
      // A hairline baseline keeps empty lanes visible.
      ctx.fillStyle = 'rgba(146,160,190,0.14)'
      ctx.fillRect(0, base, width, 1)
    })
    ctx.restore()
  }, [model, lanes, width, win, height])

  return <canvas ref={ref} className="block" style={{ height }} />
}
