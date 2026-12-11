import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Model, SessionMeta } from '../types'

/// A filter the person cannot see and cannot lift is the worst kind: the view shows part
/// of the network and says nothing about why. Both of these shipped — a zone filter with
/// no control able to clear it, and counts of the whole capture that opened a list already
/// cut down by something written further up the screen.

vi.mock('../api', () => ({
  api: {},
  humanCount: (n: number) => String(n),
  humanBytes: (n: number) => `${n} B`,
  humanDuration: (n: number) => `${n}s`,
  plural: (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`,
}))

const { FilterBar } = await import('./FilterBar')
const { TopBar } = await import('./TopBar')
const { useStore } = await import('../store')

/// A session of configuration files alone: devices and zones, and not one packet.
const CONFIG_ONLY = {
  hosts: [
    { id: 'h1', label: 'sw1', ips: [], names: [], roles: [], zone: 'z1', external: false },
  ],
  links: [],
  flags: [],
  credentials: [],
  zones: [
    {
      id: 'z1',
      label: 'office',
      kind: 'subnet',
      reason: 'one subnet',
      parent: null,
      host_ids: ['h1'],
      subnets: ['10.0.0.0/24'],
      bytes: 0,
      packets: 0,
      country: null,
      country_code: null,
    },
  ],
  protocols: [],
  subnets: [],
  stats: { packets: 0, hosts: 1, local_hosts: 1, external_hosts: 0, flows: 0, bytes: 0, duration_secs: 0 },
  timeline: { buckets: 0 },
  start: 0,
} as unknown as Model

const WITH_TRAFFIC = {
  ...CONFIG_ONLY,
  stats: {
    packets: 4120,
    hosts: 42,
    local_hosts: 12,
    external_hosts: 30,
    flows: 311,
    bytes: 900,
    duration_secs: 60,
  },
} as unknown as Model

const open = (model: Model) =>
  useStore.setState({
    session: { id: 's1', name: 'case', sources: [] } as unknown as SessionMeta,
    model,
    capture: null,
    zone: null,
    protocol: null,
    search: '',
    window: null,
    tab: 'inventory',
  })

beforeEach(() => open(CONFIG_ONLY))
afterEach(cleanup)

describe('a filter set in a session with no packets', () => {
  it('can still be cleared', async () => {
    useStore.setState({ zone: 'z1' })
    render(<FilterBar />)

    // The bar used to bow out of a capture-less session entirely, leaving the zone set
    // with nothing on screen able to lift it.
    const clear = screen.getByRole('button', { name: /clear/i })
    await userEvent.click(clear)
    expect(useStore.getState().zone).toBeNull()
  })

  it('stays out of the way when there is nothing to clear', () => {
    const { container } = render(<FilterBar />)
    expect(container.textContent).toBe('')
  })
})

describe('the counts along the top', () => {
  it('opens the list of every device with nothing narrowing it', async () => {
    open(WITH_TRAFFIC)
    useStore.setState({ zone: 'z1', protocol: 'tls', search: 'printer', window: [1, 2] })
    render(<TopBar />)

    await userEvent.click(screen.getByTitle(/List every device found/i))

    // The tile counts the whole capture. Landing on a list cut down by a protocol chip
    // or a search shows fewer rows than the number just clicked, and the reason for it
    // is written further up the screen than the list.
    const s = useStore.getState()
    expect(s.tab).toBe('inventory')
    expect([s.zone, s.protocol, s.search, s.window]).toEqual([null, null, '', null])
  })

  it('does the same for the conversations count', async () => {
    open(WITH_TRAFFIC)
    useStore.setState({ protocol: 'tls', search: 'printer' })
    render(<TopBar />)

    await userEvent.click(screen.getByTitle(/List every conversation/i))

    const s = useStore.getState()
    expect(s.tab).toBe('flows')
    expect([s.protocol, s.search]).toEqual([null, ''])
  })

  it('leaves the packet inspector’s own narrowing alone', async () => {
    open(WITH_TRAFFIC)
    useStore.setState({ protocol: 'tls' })
    render(<TopBar />)

    await userEvent.click(screen.getByTitle(/Open the packet inspector/i))

    // The inspector shows what it is reading with, and offers its own controls for it,
    // so clearing the protocol here would undo a choice the person can see and change.
    expect(useStore.getState().tab).toBe('packets')
    expect(useStore.getState().protocol).toBe('tls')
  })
})

describe('what a finding cites as its evidence', () => {
  it('names the file the numbers count in, by its name', async () => {
    const { FlagCard } = await import('./Inspector')
    useStore.setState({
      session: {
        id: 's1',
        name: 'case',
        sources: [
          { id: 'src-a', kind: 'capture', file: 'monday.pcapng', error: null },
          { id: 'src-b', kind: 'config', file: 'sw1.cfg', error: null },
        ],
      } as unknown as SessionMeta,
    })

    const { rerender } = render(
      <FlagCard
        flag={
          {
            id: 'f1',
            rule: 'cleartext-credential',
            title: 'A password in the clear',
            severity: 'high',
            detail: '',
            hosts: [],
            evidence: 'frames',
            frames: [{ source: 'src-a', number: 15 }],
            source: 'src-a',
          } as never
        }
      />,
    )
    // "frame 15" on its own names a packet in every capture at once.
    expect(screen.getByText(/frame 15 of monday\.pcapng/)).toBeTruthy()

    rerender(
      <FlagCard
        flag={
          {
            id: 'f2',
            rule: 'config-telnet-enabled',
            title: 'Telnet is enabled',
            severity: 'high',
            detail: '',
            hosts: [],
            evidence: 'config_lines',
            frames: [{ source: 'src-b', number: 42 }],
            source: 'src-b',
          } as never
        }
      />,
    )
    // And a config rule counts lines in a text file, not packets.
    expect(screen.getByText(/lines? 42 of sw1\.cfg/)).toBeTruthy()
    expect(screen.queryByText(/frame 42/)).toBeNull()
  })

  it('splits evidence drawn from two captures by the file each number is in', async () => {
    const { FlagCard } = await import('./Inspector')
    useStore.setState({
      session: {
        id: 's1',
        name: 'case',
        sources: [
          { id: 'src-a', kind: 'capture', file: 'monday.pcapng', error: null },
          { id: 'src-b', kind: 'capture', file: 'tuesday.pcapng', error: null },
        ],
      } as unknown as SessionMeta,
    })

    render(
      <FlagCard
        flag={
          {
            id: 'f3',
            rule: 'cleartext-admin',
            title: 'FTP is in use',
            severity: 'medium',
            detail: '',
            hosts: [],
            evidence: 'frames',
            // The same protocol seen on both days. Listing "frames 12, 15" under one
            // heading would be four wrong claims and no right ones.
            frames: [
              { source: 'src-a', number: 12 },
              { source: 'src-b', number: 15 },
            ],
            source: null,
          } as never
        }
      />,
    )
    expect(screen.getByText(/frame 12 of monday\.pcapng/)).toBeTruthy()
    expect(screen.getByText(/frame 15 of tuesday\.pcapng/)).toBeTruthy()
    expect(screen.queryByText(/frames 12, 15/)).toBeNull()
  })
})
