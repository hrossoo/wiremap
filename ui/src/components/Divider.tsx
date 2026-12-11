import { useCallback, useEffect, useState } from 'react'
import { clampPane, PANE_LIMITS, useStore, type Panes } from '../store'

/// The draggable edge between two areas of the window.
///
/// A divider is a line, and a line is a hard thing to hit with a mouse, so the part that
/// takes the pointer is several pixels wider than the part you can see and reaches past
/// the edge on both sides. It is also a real control rather than a decoration: it can be
/// focused, moved with the arrow keys, and put back to its built-in size with Enter or a
/// double-click, so arranging the window does not require a pointer at all.
///
/// Which way it works is decided by `side`: the inspector's divider is dragged left to
/// make the inspector wider, while the timeline and tables grow as it is dragged up.

type Side = 'left-of' | 'above'

export function Divider({
  pane,
  side,
  label,
  /// How much room the area on the other side needs. The map going below this is what
  /// made the map stop drawing itself altogether, so it is the real limit on how far
  /// these can go.
  keepFree = 220,
}: {
  pane: keyof Panes
  side: Side
  label: string
  keepFree?: number
}) {
  const current = useStore((s) => s.panes[pane])
  const setPane = useStore((s) => s.setPane)
  const vertical = side === 'left-of'
  const [dragging, setDragging] = useState(false)

  const size = current ?? PANE_LIMITS[pane].fallback

  /// The largest this area may be: its own limit, or whatever leaves the rest of the
  /// window usable, whichever is smaller.
  const roomFor = useCallback(() => {
    const whole = vertical ? window.innerWidth : window.innerHeight
    return Math.max(PANE_LIMITS[pane].min, Math.min(PANE_LIMITS[pane].max, whole - keepFree))
  }, [pane, vertical, keepFree])

  const apply = useCallback(
    (px: number, commit: boolean) => {
      setPane(pane, Math.min(clampPane(pane, px), roomFor()), commit)
    },
    [pane, setPane, roomFor],
  )

  const onPointerDown = (e: React.PointerEvent) => {
    e.preventDefault()
    const start = vertical ? e.clientX : e.clientY
    const from = size
    const node = e.currentTarget as HTMLElement
    node.setPointerCapture(e.pointerId)
    setDragging(true)

    const move = (ev: PointerEvent) => {
      const now = vertical ? ev.clientX : ev.clientY
      // Both of these grow as the pointer moves towards the top left, because both areas
      // sit on the far side of their divider.
      apply(from + (start - now), false)
    }
    const up = (ev: PointerEvent) => {
      node.releasePointerCapture?.(ev.pointerId)
      node.removeEventListener('pointermove', move)
      node.removeEventListener('pointerup', up)
      node.removeEventListener('pointercancel', up)
      setDragging(false)
      // One write for the whole drag, at the end of it.
      apply(useStore.getState().panes[pane] ?? from, true)
    }
    node.addEventListener('pointermove', move)
    node.addEventListener('pointerup', up)
    node.addEventListener('pointercancel', up)
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = e.shiftKey ? 48 : 12
    const grow = vertical ? 'ArrowLeft' : 'ArrowUp'
    const shrink = vertical ? 'ArrowRight' : 'ArrowDown'
    if (e.key === grow) {
      e.preventDefault()
      apply(size + step, true)
    } else if (e.key === shrink) {
      e.preventDefault()
      apply(size - step, true)
    } else if (e.key === 'Enter' || e.key === 'Home') {
      e.preventDefault()
      setPane(pane, null, true)
    }
  }

  // A drag that leaves the window still ends the drag.
  useEffect(() => {
    if (!dragging) return
    const stop = () => setDragging(false)
    window.addEventListener('blur', stop)
    return () => window.removeEventListener('blur', stop)
  }, [dragging])

  return (
    <div
      role="separator"
      aria-label={label}
      aria-orientation={vertical ? 'vertical' : 'horizontal'}
      aria-valuenow={size}
      aria-valuemin={PANE_LIMITS[pane].min}
      aria-valuemax={PANE_LIMITS[pane].max}
      tabIndex={0}
      title={`Drag to resize ${label}. Arrow keys adjust it, Enter puts it back.`}
      onPointerDown={onPointerDown}
      onKeyDown={onKeyDown}
      onDoubleClick={() => setPane(pane, null, true)}
      className={`group relative z-20 shrink-0 touch-none focus-visible:outline focus-visible:outline-2
        focus-visible:outline-offset-0 focus-visible:outline-sky-400 ${
          vertical
            ? 'w-px cursor-col-resize bg-line hover:bg-sky-400/60'
            : 'h-px cursor-row-resize bg-line hover:bg-sky-400/60'
        } ${dragging ? '!bg-sky-400' : ''}`}
    >
      {/* The part that actually catches the pointer: wider than the line, and reaching
          past it on both sides, so the divider can be grabbed without aiming. */}
      <span
        aria-hidden
        className={
          vertical
            ? 'absolute inset-y-0 -left-[5px] -right-[5px] block'
            : 'absolute inset-x-0 -top-[5px] -bottom-[5px] block'
        }
      />
    </div>
  )
}
