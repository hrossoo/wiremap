import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Model, ObjectReport, SessionMeta, Source, Transfer } from '../types'

/// What this view claims is the part worth testing. In a forensics tool the difference
/// between "nothing was found" and "nothing could be read" is the whole answer: the first
/// says the network was clean, the second says nothing at all. Shipped code showed the
/// second as the first, and showed a list carved from one capture out of two as if it were
/// the session.

const objects = vi.fn()
vi.mock('../api', () => ({
  api: {
    objects: (...a: unknown[]) => objects(...a),
    objectFileUrl: () => '/api/file',
  },
  humanBytes: (n: number) => `${n} B`,
  humanDuration: (n: number) => `${n}s`,
  plural: (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`,
}))

const { Objects } = await import('./Objects')
const { useStore } = await import('../store')

const MODEL = {
  hosts: [
    { id: 'h1', label: 'laptop', roles: [], ips: [], names: [] },
    { id: 'h2', label: 'files.example', roles: [], ips: [], names: [] },
  ],
  links: [],
  flags: [],
  credentials: [],
  start: 100,
} as unknown as Model

const source = (id: string, file: string): Source =>
  ({ id, kind: 'capture', file, error: null }) as unknown as Source

const transfer = (over: Partial<Transfer> = {}): Transfer =>
  ({
    id: 't1',
    protocol: 'HTTP',
    operation: 'POST',
    direction: 'out',
    name: 'payroll.xlsx',
    detail: '',
    content_type: null,
    bytes: 2048,
    size_from_header: false,
    frame: 412,
    at: 130,
    stream: 3,
    from: '10.0.0.5',
    to: '93.184.216.34',
    from_host: 'h1',
    to_host: 'h2',
    source: 'a',
    file: null,
    sha256: null,
    sniffed: null,
    notable: null,
    ...over,
  }) as Transfer

const report = (over: Partial<ObjectReport> = {}): ObjectReport => ({
  transfers: [transfer()],
  extracted: 1,
  bytes_extracted: 2048,
  unmatched: 0,
  extraction_skipped: false,
  note: '',
  truncated: false,
  ...over,
})

/// What each capture answers when it is asked for its objects. An `Error` stands for a
/// capture the engine could not read; it is built only once the view has asked, so the
/// rejection never exists without a catch waiting for it.
let answers: Record<string, () => ObjectReport | Error> = {}

/// Seeds the store as if a session with these captures were open.
const open = (sources: Source[]) => {
  useStore.setState({
    session: { id: 's1', name: 'case', sources } as unknown as SessionMeta,
    model: MODEL,
    capture: null,
    packet: null,
    packetSource: null,
    tab: 'objects',
  })
}

beforeEach(() => {
  answers = {}
  objects.mockReset()
  objects.mockImplementation(async (_id: unknown, opts: unknown) => {
    const id = (opts as { source?: string } | undefined)?.source ?? ''
    const got = answers[id]?.() ?? report()
    if (got instanceof Error) throw got
    return got
  })
})
afterEach(cleanup)

/// The bar across the top of the view, so a word there is not confused with the same
/// word in the list below it.
const header = () =>
  screen.getByRole('button', { name: /re-extract/i }).parentElement!.parentElement!

describe('Objects', () => {
  it('does not report a capture it could not read as a capture with nothing in it', async () => {
    open([source('a', 'monday.pcapng')])
    answers.a = () => new Error('tshark could not read those packets: truncated file')

    render(<Objects />)

    await waitFor(() =>
      expect(screen.getByText(/none of these captures could be read/i)).toBeTruthy(),
    )
    expect(screen.queryByText(/no file transfers were found/i)).toBeNull()
    // The reason has to travel with the failure, or there is nothing to act on.
    expect(screen.getByText(/truncated file/)).toBeTruthy()
    expect(screen.getByText(/monday\.pcapng/)).toBeTruthy()
  })

  it('names the captures missing from a partial result', async () => {
    open([source('a', 'monday.pcapng'), source('b', 'tuesday.pcapng')])
    answers.a = () => report()
    answers.b = () => new Error('capture file is cut short')

    render(<Objects />)

    // The half that worked is still shown...
    await waitFor(() => expect(screen.getByText('payroll.xlsx')).toBeTruthy())
    // ...but it is not offered as the whole session.
    const warning = screen.getByText(/part of this session could not be read/i).parentElement!
    expect(within(warning).getByText(/tuesday\.pcapng/)).toBeTruthy()
    expect(within(warning).getByText(/cut short/)).toBeTruthy()
    expect(within(header()).getByText(/1 of 2 captures could not be read/i)).toBeTruthy()
    expect(within(header()).getByText(/in the captures that could be read/i)).toBeTruthy()
  })

  it('does not invent a packet or a time for a file that matched no request', async () => {
    open([source('a', 'monday.pcapng')])
    // This is what the engine emits for a reassembled file it could not join back onto
    // a request: frame 0, time 0, no ends.
    answers.a = () =>
      report({
        transfers: [
          transfer({
            id: 'u1',
            direction: 'unknown',
            operation: 'reassembled',
            frame: 0,
            at: 0,
            from: '',
            to: '',
            from_host: null,
            to_host: null,
          }),
        ],
        unmatched: 1,
      })

    render(<Objects />)

    await waitFor(() => expect(screen.getByText('payroll.xlsx')).toBeTruthy())
    expect(screen.queryByRole('button', { name: /frame 0/ })).toBeNull()
    expect(screen.getByText(/no packet matched/i)).toBeTruthy()
    // Frame 0 at time 0 would otherwise read as "the very start of the capture".
    expect(screen.queryByText(/\d+s in/)).toBeNull()
    expect(screen.getByText(/neither end known/i)).toBeTruthy()
    // And the footnote has to agree with the list it describes: these files ARE listed.
    expect(screen.queryByText(/not listed above/i)).toBeNull()
    expect(screen.getByText(/could not be matched back to the request/i)).toBeTruthy()
  })

  it('opens a carved file in the capture it was carved from', async () => {
    open([source('a', 'monday.pcapng'), source('b', 'tuesday.pcapng')])
    answers.a = () => report({ transfers: [] })
    answers.b = () => report({ transfers: [transfer({ id: 't2', source: 'b', frame: 77 })] })

    render(<Objects />)

    const link = await waitFor(() => screen.getByRole('button', { name: /frame 77/ }))
    await userEvent.click(link)

    // A frame number on its own names a different packet in every capture, so the
    // inspector has to be told which one this came from.
    expect(useStore.getState().packet).toBe(77)
    expect(useStore.getState().packetSource).toBe('b')
  })

  it('keeps every reason the captures gave, not just the first', async () => {
    open([source('a', 'monday.pcapng'), source('b', 'tuesday.pcapng')])
    const skipped = (why: string) =>
      report({ transfers: [], extracted: 0, extraction_skipped: true, note: why })
    answers.a = () => skipped('Bodies were not reassembled: no disk space.')
    answers.b = () => skipped('Bodies were not reassembled: the capture holds none.')

    render(<Objects />)

    await waitFor(() => expect(screen.getByText(/no disk space/)).toBeTruthy())
    expect(screen.getByText(/the capture holds none/)).toBeTruthy()
    // "no bodies could be reassembled" would be a claim; not trying is not a result.
    expect(within(header()).getByText(/file bodies were not reassembled/i)).toBeTruthy()
  })

  it('falls back to every capture when the chosen one is taken away', async () => {
    open([source('a', 'monday.pcapng'), source('b', 'tuesday.pcapng')])
    const { rerender } = render(<Objects />)
    const picker = () => screen.getByLabelText(/which capture to carve/i) as HTMLSelectElement

    await waitFor(() => expect(screen.getAllByText('payroll.xlsx').length).toBeGreaterThan(0))
    await userEvent.selectOptions(picker(), 'b')
    expect(picker().value).toBe('b')

    // The session is reopened without that capture.
    open([source('a', 'monday.pcapng')])
    rerender(<Objects />)

    // The picker is gone with only one capture left; what matters is that the view still
    // reports on the capture that is there rather than going silent.
    await waitFor(() => expect(screen.getByText('payroll.xlsx')).toBeTruthy())
    expect(screen.queryByText(/could not be read/i)).toBeNull()
    expect(screen.queryByText(/this session holds no capture file/i)).toBeNull()
  })
})
