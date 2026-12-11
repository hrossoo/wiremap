import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Model, PacketDetail, PacketRow, SessionMeta, Source } from '../types'

/// A frame number is only meaningful together with the capture it was counted in: every
/// capture has a frame 1. The list and the detail pane each had their own idea of which
/// capture that was, so following "frame 412" from a carved file, or switching capture
/// with a packet open, read that number out of the wrong file and showed a different
/// packet under the same heading — with nothing on screen to say so.

const packets = vi.fn()
const packetDetail = vi.fn()
vi.mock('../api', () => ({
  api: {
    packets: (...a: unknown[]) => packets(...a),
    packetDetail: (...a: unknown[]) => packetDetail(...a),
  },
  humanCount: (n: number) => String(n),
  humanBytes: (n: number) => `${n} B`,
  humanDuration: (n: number) => `${n}s`,
  plural: (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`,
}))

const { PacketInspector } = await import('./PacketInspector')
const { useStore } = await import('../store')

const MODEL = {
  hosts: [],
  links: [],
  flags: [],
  credentials: [],
  start: 0,
} as unknown as Model

const source = (id: string, file: string): Source =>
  ({ id, kind: 'capture', file, error: null }) as unknown as Source

const row = (frame: number): PacketRow =>
  ({
    frame,
    time: frame / 10,
    source: '10.0.0.5',
    destination: '10.0.0.1',
    protocol: 'TCP',
    length: 74,
    info: `packet ${frame}`,
  }) as PacketRow

const detail = (frame: number): PacketDetail =>
  ({
    frame,
    protocols: ['eth', 'ip', 'tcp'],
    tree: [{ text: `Frame ${frame}`, redacted: false, children: [] }],
    bytes: null,
    bytes_withheld: false,
    redactions: 0,
  }) as unknown as PacketDetail

/// What each capture holds. Keyed by source id.
let holds: Record<string, number[]> = {}

beforeEach(() => {
  holds = { a: [1, 2], b: [77] }
  packets.mockReset()
  packetDetail.mockReset()
  packets.mockImplementation(async (_id: unknown, opts: unknown) => {
    const o = (opts ?? {}) as { source?: string; offset?: number }
    const frames = holds[o.source ?? ''] ?? []
    return { packets: frames.map(row), filter: 'frame', source: o.source, offset: o.offset ?? 0 }
  })
  packetDetail.mockImplementation(async (_id: unknown, frame: unknown) => detail(frame as number))
  useStore.setState({
    session: {
      id: 's1',
      name: 'case',
      sources: [source('a', 'monday.pcapng'), source('b', 'tuesday.pcapng')],
    } as unknown as SessionMeta,
    model: MODEL,
    capture: null,
    selected: null,
    protocol: null,
    packet: null,
    packetSource: null,
    tab: 'packets',
  })
})
afterEach(cleanup)

/// Which capture the open packet was actually read out of.
const detailAsked = () =>
  packetDetail.mock.calls.map((c) => ({
    frame: c[1] as number,
    source: (c[2] as { source?: string }).source,
  }))

describe('the capture a frame number belongs to', () => {
  it('reads a frame sent from elsewhere out of its own capture', async () => {
    render(<PacketInspector />)
    await waitFor(() => expect(screen.getByText('packet 1')).toBeTruthy())

    // What following a carved file or a finding does: frame 77, counted in capture b,
    // while the list is showing capture a.
    useStore.getState().selectPacket(77, 'b')

    await waitFor(() => expect(detailAsked().length).toBeGreaterThan(0))
    expect(detailAsked().every((c) => c.source === 'b' && c.frame === 77)).toBe(true)
    // And the pane says which capture, because the number alone does not identify it.
    // Scoped to the pane: the dropdown names every capture whatever is open.
    const pane = (await screen.findByRole('heading', { name: /packet 77/i })).parentElement!
      .parentElement!
    expect(within(pane).getByText(/tuesday\.pcapng/)).toBeTruthy()
  })

  it('keeps reading it there after the list is moved to another capture', async () => {
    render(<PacketInspector />)
    await waitFor(() => expect(screen.getByText('packet 1')).toBeTruthy())
    useStore.getState().selectPacket(77, 'b')
    await waitFor(() => expect(detailAsked().length).toBeGreaterThan(0))

    // The person now browses the other capture with that packet still open. The list
    // moving is not a reason to reinterpret the open packet's number.
    await userEvent.selectOptions(
      screen.getByLabelText(/which capture to read packets from/i),
      'a',
    )
    await waitFor(() => expect(screen.getByText('packet 1')).toBeTruthy())

    expect(detailAsked().every((c) => c.source === 'b')).toBe(true)
  })

  it('reads a packet picked out of the list from the capture the list is showing', async () => {
    holds = { a: [412], b: [412] }
    render(<PacketInspector />)
    await userEvent.selectOptions(
      screen.getByLabelText(/which capture to read packets from/i),
      'b',
    )
    await waitFor(() => expect(screen.getByText('packet 412')).toBeTruthy())

    await userEvent.click(screen.getByText('packet 412'))

    await waitFor(() => expect(detailAsked().length).toBeGreaterThan(0))
    // Both captures hold a frame 412. The one on screen is the one that was clicked.
    expect(detailAsked().every((c) => c.source === 'b')).toBe(true)
    expect(useStore.getState().packetSource).toBe('b')
  })
})

describe('paging past the end of the matches', () => {
  it('does not claim nothing matched when the last page was simply full', async () => {
    // A filter matching an exact multiple of the page size fills the last page, so
    // "there may be more" is offered and the page after it comes back empty. Saying
    // "no packets match" there contradicts the 300 rows just read.
    holds = { a: Array.from({ length: 300 }, (_, i) => i + 1), b: [] }
    render(<PacketInspector />)
    await waitFor(() => expect(screen.getByText('packet 1')).toBeTruthy())

    holds.a = []
    await userEvent.click(screen.getByRole('button', { name: /next/i }))

    const empty = await screen.findByText(/past the end of the matches/i)
    expect(empty).toBeTruthy()
    expect(screen.queryByText(/No packets in this capture match/i)).toBeNull()
    // And there is a way back, rather than a dead end.
    holds.a = Array.from({ length: 300 }, (_, i) => i + 1)
    await userEvent.click(screen.getByRole('button', { name: /go back to packets 1–300/i }))
    await waitFor(() => expect(screen.getByText('packet 1')).toBeTruthy())
    expect(screen.queryByText(/past the end of the matches/i)).toBeNull()
  })
})
