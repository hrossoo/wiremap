import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Layout } from './layout'

/// What the map says about the devices it is not drawing, and about the groups that have
/// been opened out. Both are claims about the picture, and the second one had no way back:
/// a group is opened by clicking the node that stands for it, that node then disappears,
/// and nothing on screen could close the group again for the rest of the session.

vi.mock('../api', () => ({
  humanCount: (n: number) => String(n),
  humanBytes: (n: number) => `${n} B`,
  humanDuration: (n: number) => `${n}s`,
  plural: (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`,
}))

const { CollapsedNote } = await import('./MapCanvas')
const { useStore } = await import('../store')

const layout = (collapsed: { group: string; hidden: number }[] = []) =>
  ({ nodes: [], edges: [], groups: [], byId: new Map(), collapsed, limit: 40, total: 80 }) as
    unknown as Layout

beforeEach(() => {
  useStore.setState({ expanded: [], detail: 'grouped' })
})
afterEach(cleanup)

describe('what the map says it is leaving out', () => {
  it('reports the devices it grouped away', () => {
    render(<CollapsedNote layout={layout([{ group: 'example.com', hidden: 12 }])} />)
    expect(screen.getByText(/12 quiet devices are/)).toBeTruthy()
    expect(screen.getByRole('button', { name: /draw everything/i })).toBeTruthy()
  })

  it('offers a way to close a group that was opened out', async () => {
    useStore.setState({ expanded: ['d:example.com'] })
    render(<CollapsedNote layout={layout()} />)

    expect(screen.getByText(/one group is opened out/i)).toBeTruthy()
    await userEvent.click(screen.getByRole('button', { name: /close it again/i }))
    expect(useStore.getState().expanded).toEqual([])
  })

  it('says how many are open when there is more than one', () => {
    useStore.setState({ expanded: ['a', 'b', 'c'] })
    render(<CollapsedNote layout={layout()} />)
    expect(screen.getByText(/3 groups are opened out/i)).toBeTruthy()
  })

  it('says nothing about opened groups when none are', () => {
    render(<CollapsedNote layout={layout([{ group: 'example.com', hidden: 3 }])} />)
    expect(screen.queryByText(/opened out/i)).toBeNull()
  })
})
