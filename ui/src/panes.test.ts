// @vitest-environment jsdom

import { describe, expect, it } from 'vitest'
import { moved } from './components/Sessions'
import { clampPane, PANE_LIMITS, readPanes } from './store'

/// The two rules behind dragging things about. Both are read from a file on disk that an
/// older version wrote, or that somebody edited, so neither may trust what it is given.

describe('how big an area may be made', () => {
  it('keeps a size within what the area can usefully be', () => {
    expect(clampPane('inspector', 50)).toBe(PANE_LIMITS.inspector.min)
    expect(clampPane('inspector', 5000)).toBe(PANE_LIMITS.inspector.max)
    expect(clampPane('tables', 400)).toBe(400)
  })

  it('reads back sizes that were saved', () => {
    const panes = readPanes({ panes: { inspector: 420, timeline: 140, tables: 500 } })
    expect(panes).toEqual({ inspector: 420, timeline: 140, tables: 500 })
  })

  it('clamps a size saved by a much larger window', () => {
    // Otherwise a layout saved on a big screen, opened on a small one, could leave the
    // map with no room at all — which is the state in which it stops drawing itself.
    const panes = readPanes({ panes: { inspector: 4000, timeline: 1, tables: -20 } })
    expect(panes?.inspector).toBe(PANE_LIMITS.inspector.max)
    expect(panes?.timeline).toBe(PANE_LIMITS.timeline.min)
    expect(panes?.tables).toBe(PANE_LIMITS.tables.min)
  })

  it('treats anything it does not recognise as "no preference"', () => {
    expect(readPanes(null)).toBeNull()
    expect(readPanes('nonsense')).toBeNull()
    expect(readPanes({})).toBeNull()
    expect(readPanes({ panes: 'nonsense' })).toBeNull()
    expect(readPanes({ panes: { inspector: 'wide' } })).toEqual({
      inspector: null,
      timeline: null,
      tables: null,
    })
    expect(readPanes({ panes: { inspector: Number.NaN } })?.inspector).toBeNull()
    // A layout that holds only pinned devices says nothing about sizes.
    expect(readPanes({ pinned: { a: { x: 1, y: 2 } } })).toBeNull()
  })
})

describe('moving a session to another place in the list', () => {
  const list = ['a', 'b', 'c', 'd']

  it('moves it there, keeping everything else in order', () => {
    expect(moved(list, 'a', 3)).toEqual(['b', 'c', 'd', 'a'])
    expect(moved(list, 'd', 0)).toEqual(['d', 'a', 'b', 'c'])
    expect(moved(list, 'b', 2)).toEqual(['a', 'c', 'b', 'd'])
  })

  it('hands back the very same list when there is nothing to do', () => {
    // The caller tells "no change" from this, and only sends the order to the engine when
    // something really moved.
    expect(moved(list, 'b', 1)).toBe(list)
    expect(moved(list, 'a', -1)).toBe(list)
    expect(moved(list, 'a', 4)).toBe(list)
    expect(moved(list, 'nobody', 2)).toBe(list)
  })

  it('never loses or repeats a session', () => {
    for (let to = 0; to < list.length; to++) {
      for (const id of list) {
        const out = moved(list, id, to)
        expect([...out].sort()).toEqual([...list].sort())
      }
    }
  })
})
