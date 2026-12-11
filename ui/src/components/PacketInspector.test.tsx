import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Model, PacketDetail } from '../types'

/// What the inspector refuses to show is the part worth testing. A credential that is
/// masked in one pane and printed in the pane below it is not masked, and that is exactly
/// how this shipped: the field tree hid the password and the hex dump underneath carried
/// it in full, ASCII column and all.

const packetDetail = vi.fn()
vi.mock('../api', () => ({
  api: {
    packetDetail: (...a: unknown[]) => packetDetail(...a),
  },
  humanCount: (n: number) => String(n),
  humanBytes: (n: number) => `${n} B`,
  humanDuration: (n: number) => `${n}s`,
  plural: (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`,
}))

const { PacketDetailPane } = await import('./PacketInspector')

const MODEL = { hosts: [], links: [], flags: [], credentials: [], start: 0 } as unknown as Model

/// A packet carrying a credential: the tree hides it and reports that it did.
const withSecret = (over: Partial<PacketDetail> = {}): PacketDetail =>
  ({
    frame: 22,
    protocols: ['eth', 'ip', 'tcp', 'ftp'],
    tree: [
      {
        text: 'File Transfer Protocol (FTP)',
        redacted: false,
        children: [
          { text: 'Request command: PASS', redacted: false, children: [] },
          { text: 'Request arg: •••', redacted: true, children: [] },
        ],
      },
    ],
    bytes: null,
    bytes_withheld: false,
    redactions: 1,
    ...over,
  }) as unknown as PacketDetail

function show() {
  return render(
    <PacketDetailPane sessionId="s-1" sourceId="src-1" frame={22} model={MODEL} />,
  )
}

beforeEach(() => {
  packetDetail.mockReset()
})

// Without this each test inherits the last one's DOM, and a query then matches a pane that
// is no longer on screen.
afterEach(cleanup)

const checkbox = (name: RegExp) => screen.getByRole('checkbox', { name })

describe('a packet that carries a credential', () => {
  it('does not print the secret it says it is hiding', async () => {
    packetDetail.mockResolvedValue(withSecret())
    show()
    await screen.findByText(/Request arg/)
    expect(document.body.textContent).not.toContain('hunter2')
    expect(screen.getByText(/Request arg/).textContent).toContain('•••')
  })

  it('withholds the bytes too, and says why, instead of dumping them', async () => {
    packetDetail.mockResolvedValue(
      withSecret({ bytes: null, bytes_withheld: true, redactions: 1 }),
    )
    show()
    await screen.findByText(/Request arg/)
    await userEvent.click(checkbox(/show bytes/i))

    // The engine withheld them; the pane has to explain that rather than say the packet
    // simply had none, which would read as "there is nothing here".
    expect(await screen.findByText(/held back/i)).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/No bytes came back/i)
    expect(document.querySelector('pre')).toBeNull()
  })

  it('offers the reveal control while something is still hidden', async () => {
    packetDetail.mockResolvedValue(withSecret())
    show()
    await screen.findByText(/Request arg/)
    expect(checkbox(/reveal/i)).toBeInTheDocument()
  })

  it('asks the engine to reveal only once that is chosen', async () => {
    packetDetail.mockResolvedValue(withSecret())
    show()
    await screen.findByText(/Request arg/)

    // Nothing so far may have asked for the secret.
    for (const call of packetDetail.mock.calls) {
      expect((call[2] as { reveal?: boolean }).reveal).toBeFalsy()
    }

    packetDetail.mockResolvedValue(
      withSecret({
        tree: [
          {
            text: 'File Transfer Protocol (FTP)',
            redacted: false,
            children: [{ text: 'Request arg: hunter2', redacted: false, children: [] }],
          },
        ],
        redactions: 0,
      } as Partial<PacketDetail>),
    )
    await userEvent.click(checkbox(/reveal/i))

    await waitFor(() =>
      expect(
        packetDetail.mock.calls.some((c) => (c[2] as { reveal?: boolean }).reveal === true),
      ).toBe(true),
    )
  })
})

describe('the findings a packet is evidence for', () => {
  /// A flag carries numbers and a note saying what they count. Config rules count lines
  /// in a text file; traffic rules count packets. Both are small integers, so with the
  /// note missing the pane matched line 22 of a switch config against frame 22 of the
  /// capture and told the reader that this packet proved it.
  const flag = (over: Record<string, unknown>) => ({
    id: 'f1',
    rule: 'config-telnet-enabled',
    title: 'Telnet is enabled on sw1',
    severity: 'high',
    detail: '',
    hosts: [],
    evidence: 'config_lines',
    frames: [{ source: 'src-1', number: 22 }],
    source: 'src-1',
    ...over,
  })

  const withFlags = (flags: unknown[]) =>
    ({ ...MODEL, flags, credentials: [] }) as unknown as Model

  it('does not claim a packet as evidence for a line in a config file', async () => {
    packetDetail.mockResolvedValue(withSecret())
    render(
      <PacketDetailPane
        sessionId="s-1"
        sourceId="src-1"
        frame={22}
        model={withFlags([flag({})])}
      />,
    )
    await screen.findByText(/Request arg/)
    expect(screen.queryByText(/evidence for/i)).toBeNull()
  })

  it('does not claim a packet as evidence for a finding in another capture', async () => {
    // Frame numbers start again at 1 in every capture. Matching on the number alone put
    // every finding in the session onto whatever packet happened to share its number:
    // frame 15 of a capture of printer traffic was shown as the evidence for an HTTP
    // password found in frame 15 of a different file, and for an FTP finding from a
    // third. Seen in the running app, not in a test.
    packetDetail.mockResolvedValue(withSecret())
    render(
      <PacketDetailPane
        sessionId="s-1"
        sourceId="src-1"
        frame={22}
        model={withFlags([
          flag({
            evidence: 'frames',
            source: 'src-OTHER',
            frames: [{ source: 'src-OTHER', number: 22 }],
            rule: 'cleartext-credential',
            title: 'HTTP Basic credential sent in the clear',
          }),
        ])}
      />,
    )
    await screen.findByText(/Request arg/)
    expect(screen.queryByText(/evidence for/i)).toBeNull()
  })

  it('does not claim a credential found in another capture', async () => {
    packetDetail.mockResolvedValue(withSecret())
    const cred = { id: 'c1', frame: 22, source: 'src-OTHER', protocol: 'ftp', username: 'u' }
    render(
      <PacketDetailPane
        sessionId="s-1"
        sourceId="src-1"
        frame={22}
        model={{ ...MODEL, flags: [], credentials: [cred] } as unknown as Model}
      />,
    )
    await screen.findByText(/Request arg/)
    expect(screen.queryByText(/A credential was found in this packet/i)).toBeNull()
  })

  it('still names a finding whose numbers really are frames', async () => {
    packetDetail.mockResolvedValue(withSecret())
    render(
      <PacketDetailPane
        sessionId="s-1"
        sourceId="src-1"
        frame={22}
        model={withFlags([
          flag({
            evidence: 'frames',
            source: 'src-1',
            frames: [{ source: 'src-1', number: 22 }],
            rule: 'cleartext-credential',
            title: 'FTP password in the clear',
          }),
        ])}
      />,
    )
    await screen.findByText(/Request arg/)
    expect(screen.getByText(/FTP password in the clear/)).toBeInTheDocument()
  })
})

describe('an ordinary packet', () => {
  it('shows its bytes when they are asked for', async () => {
    packetDetail.mockResolvedValue({
      frame: 1,
      protocols: ['eth', 'ip'],
      tree: [{ text: 'Frame 1', redacted: false, children: [] }],
      bytes: [{ label: 'Frame', lines: ['0000  02 00 00 00  ....'] }],
      bytes_withheld: false,
      redactions: 0,
    } as unknown as PacketDetail)
    show()
    await screen.findByText(/Frame 1/)
    await userEvent.click(checkbox(/show bytes/i))
    await waitFor(() => expect(document.querySelector('pre')).not.toBeNull())
    expect(document.querySelector('pre')?.textContent).toContain('0000')
  })
})

describe('moving from one packet to the next', () => {
  /// Each packet's field tree is its own. React keeps one component per list position
  /// unless the key says otherwise, and with a bare index the open-or-closed state
  /// followed the position rather than the field: collapsing a section on one packet
  /// left the section in that position on the next packet collapsed too, under a name
  /// that had never been collapsed, and with no way to tell why.
  const treeOf = (frame: number, names: string[]) =>
    ({
      frame,
      protocols: ['eth', 'ip'],
      tree: names.map((text) => ({
        text,
        redacted: false,
        children: [{ text: `${text} field`, redacted: false, children: [] }],
      })),
      bytes: null,
      bytes_withheld: false,
      redactions: 0,
    }) as unknown as PacketDetail

  it('does not carry one packet’s collapsed sections onto another', async () => {
    packetDetail.mockResolvedValue(treeOf(1, ['Ethernet II', 'Internet Protocol']))
    const { rerender } = render(
      <PacketDetailPane sessionId="s-1" sourceId="src-1" frame={1} model={MODEL} />,
    )
    await screen.findByText('Ethernet II')
    expect(screen.getByText('Ethernet II field')).toBeInTheDocument()

    // Collapse the first section on this packet.
    await userEvent.click(screen.getAllByRole('button', { name: '▾' })[0])
    expect(screen.queryByText('Ethernet II field')).toBeNull()

    // A different packet, whose first section is a different protocol.
    packetDetail.mockResolvedValue(treeOf(2, ['802.11 radio information', 'Logical-Link Control']))
    rerender(<PacketDetailPane sessionId="s-1" sourceId="src-1" frame={2} model={MODEL} />)

    await screen.findByText('802.11 radio information')
    expect(screen.getByText('802.11 radio information field')).toBeInTheDocument()
  })
})
