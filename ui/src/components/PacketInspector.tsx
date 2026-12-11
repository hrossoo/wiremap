import { useEffect, useMemo, useRef, useState } from 'react'
import { api, humanCount } from '../api'
import { activeModel, useStore } from '../store'
import type { DetailNode, Model, PacketDetail, PacketRow } from '../types'

const PAGE = 300

/// The packet inspector: a list of packets matching whatever the view is narrowed to, and
/// one packet in full beside it.
///
/// Packets are never held in the model. Every list here is a fresh read of the capture
/// file through tshark, which is what lets a multi-gigabyte capture be browsed at all, and
/// it means what is shown is what is in the file rather than a summary of it.
export function PacketInspector() {
  const store = useStore()
  const model = activeModel(store)
  const sessionId = store.session?.id ?? null
  const sources = useMemo(
    () => (store.session?.sources ?? []).filter((s) => s.kind !== 'config' && !s.error),
    [store.session],
  )

  const [sourceId, setSourceId] = useState<string | null>(null)
  /// Whether the person chose the capture themselves, which stops it being changed for
  /// them when their question is better answered by another one.
  const [picked, setPicked] = useState(false)
  const [movedTo, setMovedTo] = useState<string | null>(null)
  const [elsewhere, setElsewhere] = useState<{ id: string; file: string }[]>([])
  const [draft, setDraft] = useState('')
  const [filter, setFilter] = useState('')
  const [onlySelection, setOnlySelection] = useState(true)
  const [rows, setRows] = useState<PacketRow[] | null>(null)
  const [effective, setEffective] = useState<string>('')
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Default to the first capture, and follow the session if it changes.
  useEffect(() => {
    if (sources.length === 0) {
      setSourceId(null)
    } else if (!sourceId || !sources.some((s) => s.id === sourceId)) {
      setSourceId(sources[0].id)
    }
  }, [sources, sourceId])

  // A frame number sent here from elsewhere — a carved file, a finding — carries the
  // capture it was counted in. Without honouring it the inspector reads that number out of
  // whichever capture it was already showing, which is a different packet under the same
  // heading.
  const wantedSource = store.packetSource
  const wantedFrame = store.packet
  useEffect(() => {
    if (wantedFrame === null) return
    if (wantedSource && sources.some((s) => s.id === wantedSource)) {
      setSourceId(wantedSource)
      setPicked(true)
      setMovedTo(null)
    }
    // Keyed on the frame as well as the capture: two clicks on "frame 412" of the same
    // capture, with a manual switch in between, have to move the list back both times.
  }, [wantedFrame, wantedSource, sources])

  // Which capture the open packet belongs to. The list's own capture is a fallback for a
  // packet picked out of the list itself; it is not the answer when the number came from
  // somewhere else, because the list can be moved afterwards — by the dropdown, or by the
  // search below that walks to a capture that can answer. The pane would then read that
  // number out of the wrong file and show a different packet under the same heading.
  const detailSource =
    store.packetSource && sources.some((s) => s.id === store.packetSource)
      ? store.packetSource
      : sourceId

  // The address of the selected device, so "only the selection" can be asked for by
  // address: tshark filters on what is in the packets, not on our own host ids.
  const selectedHost = model?.hosts.find((h) => h.id === store.selected) ?? null
  const address = selectedHost ? (selectedHost.ips[0] ?? selectedHost.mac ?? null) : null
  const narrowToHost = onlySelection ? address : null

  // Go back to the first page whenever the question changes.
  useEffect(() => {
    setOffset(0)
  }, [filter, store.protocol, narrowToHost, sourceId])

  // A new question forgets what the last one found elsewhere. The capture is deliberately
  // not in these dependencies: moving to another capture is itself one of those findings,
  // and clearing the note here would wipe it out in the same breath.
  useEffect(() => {
    setMovedTo(null)
    setElsewhere([])
  }, [filter, store.protocol, narrowToHost])

  const request = useRef(0)
  useEffect(() => {
    if (!sessionId || !sourceId) {
      setRows(null)
      return
    }
    const token = ++request.current
    setLoading(true)
    setError(null)
    api
      .packets(sessionId, {
        source: sourceId,
        protocol: store.protocol ?? undefined,
        address: narrowToHost ?? undefined,
        filter: filter || undefined,
        limit: PAGE,
        offset,
      })
      .then((r) => {
        if (token !== request.current) return
        setRows(r.packets)
        setEffective(r.filter)
      })
      .catch((e) => {
        if (token !== request.current) return
        setRows(null)
        setError(e instanceof Error ? e.message : String(e))
      })
      .finally(() => {
        if (token === request.current) setLoading(false)
      })
  }, [sessionId, sourceId, store.protocol, narrowToHost, filter, offset])

  // A session can hold several captures, and a protocol chip counts them all together.
  // Asking for FTP and being told "none" because the capture that happens to be first
  // has no FTP in it would be a wrong answer, so when the current capture has nothing
  // the others are asked too. If the person has not chosen a capture themselves, the
  // view moves to the one that can answer and says that it did.
  useEffect(() => {
    if (!sessionId || !sourceId) return
    if (rows === null || rows.length > 0 || offset > 0 || sources.length < 2 || loading) return
    let live = true
    const others = sources.filter((s) => s.id !== sourceId)
    void Promise.all(
      others.map((s) =>
        api
          .packets(sessionId, {
            source: s.id,
            protocol: store.protocol ?? undefined,
            address: narrowToHost ?? undefined,
            filter: filter || undefined,
            limit: 1,
          })
          .then((r) => (r.packets.length > 0 ? { id: s.id, file: s.file } : null))
          .catch(() => null),
      ),
    ).then((found) => {
      if (!live) return
      const hits = found.filter((f): f is { id: string; file: string } => f !== null)
      if (hits.length === 0) {
        setElsewhere([])
      } else if (!picked) {
        setMovedTo(hits[0].file)
        setSourceId(hits[0].id)
      } else {
        setElsewhere(hits)
      }
    })
    return () => {
      live = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, loading, sessionId, sourceId, store.protocol, narrowToHost, filter, offset, picked])

  if (!model) return null
  if (sources.length === 0) {
    return (
      <Empty>
        This session holds no capture file, so there are no packets to read. Device
        configuration files describe a network but contain no traffic.
      </Empty>
    )
  }

  const label = (ipOrName: string) => {
    const host = model.hosts.find((h) => h.ips.includes(ipOrName) || h.mac === ipOrName)
    return host && host.label !== ipOrName ? host.label : null
  }

  return (
    <div className="flex h-full min-h-0">
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b border-line bg-ink-800 px-3 py-2">
          {sources.length > 1 && (
            <select
              value={sourceId ?? ''}
              onChange={(e) => {
                setSourceId(e.target.value)
                setPicked(true)
                setMovedTo(null)
              }}
              aria-label="Which capture to read packets from"
              className="cursor-pointer rounded border border-line bg-ink-700 px-1.5 py-1 text-[11px]"
            >
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.file}
                </option>
              ))}
            </select>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault()
              setFilter(draft.trim())
            }}
            className="flex min-w-0 flex-1 items-center gap-1.5"
          >
            <input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Wireshark display filter, e.g. http.request || dns.qry.name contains &quot;example&quot;"
              aria-label="Wireshark display filter"
              className="min-w-0 flex-1 rounded border border-line bg-ink-700 px-2 py-1 font-mono text-[11px]
                placeholder:text-text-dim/50"
            />
            <button
              type="submit"
              className="cursor-pointer rounded border border-line bg-ink-700 px-2 py-1 text-[11px]
                text-text-dim transition hover:text-text"
            >
              Apply
            </button>
            {filter && (
              <button
                type="button"
                onClick={() => {
                  setDraft('')
                  setFilter('')
                }}
                className="cursor-pointer rounded px-1.5 py-1 text-[11px] text-text-dim hover:text-text"
              >
                clear
              </button>
            )}
          </form>

          {selectedHost && (
            <label className="flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-[11px] text-text-dim">
              <input
                type="checkbox"
                checked={onlySelection}
                onChange={(e) => setOnlySelection(e.target.checked)}
                className="cursor-pointer accent-sky-500"
              />
              Only {selectedHost.label}
              {!address && <span className="text-amber-300"> (no address to filter on)</span>}
            </label>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line bg-ink-800/60 px-3 py-1.5 text-[11px] text-text-dim">
          <span>
            Reading with{' '}
            <code className="rounded bg-ink-900/60 px-1 font-mono text-[10.5px]">
              {effective || 'frame'}
            </code>
          </span>
          {loading && <span className="text-sky-300">reading the capture…</span>}
          {error && <span className="text-rose-300">{error}</span>}
          {rows && rows.length > 0 && (
            <span className="ml-auto">
              packets {offset + 1}–{offset + rows.length}
              {/* A full page means the capture was not exhausted, not that more matched:
                  a count that is an exact multiple of the page size fills the last page. */}
              {rows.length === PAGE ? ' (there may be more)' : ''}
            </span>
          )}
        </div>

        {movedTo && (
          <p className="border-b border-line bg-sky-400/5 px-3 py-1.5 text-[11px] text-sky-100">
            Nothing matched in the first capture, so this is {movedTo}, which does hold these
            packets. Pick a capture above to stay in one.
          </p>
        )}
        {elsewhere.length > 0 && (
          <p className="flex flex-wrap items-center gap-2 border-b border-line bg-ink-700/40 px-3 py-1.5 text-[11px] text-text-dim">
            <span>Nothing here, but these captures match:</span>
            {elsewhere.map((s) => (
              <button
                key={s.id}
                onClick={() => {
                  setSourceId(s.id)
                  setMovedTo(null)
                }}
                className="cursor-pointer text-sky-300 hover:underline"
              >
                {s.file}
              </button>
            ))}
          </p>
        )}

        <div className="min-h-0 flex-1 overflow-auto">
          {rows && rows.length > 0 ? (
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="th">#</th>
                  <th className="th">Time</th>
                  <th className="th">From</th>
                  <th className="th">To</th>
                  <th className="th">Protocol</th>
                  <th className="th">Bytes</th>
                  <th className="th">Summary</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr
                    key={p.frame}
                    // The capture travels with the frame number here too: these rows were
                    // read from `sourceId`, which is not always the capture the inspector
                    // was last pointed at.
                    onClick={() => store.selectPacket(p.frame, sourceId)}
                    className={`row-hover ${store.packet === p.frame ? 'bg-sky-400/10' : ''}`}
                  >
                    <td className="td tabular-nums text-text-dim">{p.frame}</td>
                    <td className="td tabular-nums text-text-dim">{p.time.toFixed(3)}s</td>
                    <td className="td font-mono text-[11.5px]" title={label(p.source) ?? undefined}>
                      {label(p.source) ?? p.source}
                    </td>
                    <td
                      className="td font-mono text-[11.5px]"
                      title={label(p.destination) ?? undefined}
                    >
                      {label(p.destination) ?? p.destination}
                    </td>
                    <td className="td">{p.protocol}</td>
                    <td className="td text-right tabular-nums text-text-dim">{p.length}</td>
                    <td className="td max-w-xl truncate font-mono text-[11.5px] text-text-dim">
                      {p.info}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            !loading && (
              <Empty>
                {error ? (
                  'The filter was not accepted, so nothing was read. Wireshark display filter syntax applies here exactly as it does in Wireshark itself.'
                ) : offset > 0 ? (
                  // A filter matching an exact multiple of the page size fills the last
                  // page, so "more below" is offered and the page after it is empty.
                  // Saying "nothing matches" here would contradict the 300 rows just read.
                  <>
                    This page is past the end of the matches — the previous page was the last
                    one.{' '}
                    <button
                      onClick={() => setOffset(Math.max(0, offset - PAGE))}
                      className="cursor-pointer text-sky-300 hover:underline"
                    >
                      Go back to packets {Math.max(0, offset - PAGE) + 1}–{offset}
                    </button>
                    .
                  </>
                ) : (
                  'No packets in this capture match. Widen the filter, or clear the protocol and device narrowing above.'
                )}
              </Empty>
            )
          )}
        </div>

        {(offset > 0 || (rows && rows.length === PAGE)) && (
          <div className="flex items-center gap-3 border-t border-line bg-ink-800/60 px-3 py-1.5 text-[11px]">
            <button
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE))}
              className="cursor-pointer text-sky-300 hover:underline disabled:cursor-default disabled:text-text-dim/50 disabled:no-underline"
            >
              ← previous {humanCount(PAGE)}
            </button>
            <button
              disabled={!rows || rows.length < PAGE}
              onClick={() => setOffset(offset + PAGE)}
              className="cursor-pointer text-sky-300 hover:underline disabled:cursor-default disabled:text-text-dim/50 disabled:no-underline"
            >
              next {humanCount(PAGE)} →
            </button>
            <span className="text-text-dim">
              Paging reads the capture again from the start each time, so a deep page on a very
              large file takes a moment.
            </span>
          </div>
        )}
      </div>

      {store.packet !== null && detailSource && (
        <PacketDetailPane
          sessionId={sessionId!}
          sourceId={detailSource}
          frame={store.packet}
          model={model}
          capture={
            sources.length > 1 ? (sources.find((s) => s.id === detailSource)?.file ?? null) : null
          }
        />
      )}
    </div>
  )
}

/// One packet in full: the same field tree Wireshark shows, and its bytes on request.
///
/// Exported so the rules about what it will and will not show can be tested directly.
export function PacketDetailPane({
  sessionId,
  sourceId,
  frame,
  model,
  capture = null,
}: {
  sessionId: string
  sourceId: string
  frame: number
  model: Model
  /// Which capture this frame number was counted in, named when the session holds more
  /// than one. A frame number means nothing without it: every capture has a frame 1.
  capture?: string | null
}) {
  const store = useStore()
  const [detail, setDetail] = useState<PacketDetail | null>(null)
  const [wantBytes, setWantBytes] = useState(false)
  const [reveal, setReveal] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Asking for a different packet resets the two deliberate switches: revealing a
  // credential is a decision about one packet, not a mode the view stays in.
  useEffect(() => {
    setReveal(false)
    setWantBytes(false)
  }, [frame, sourceId])

  useEffect(() => {
    let live = true
    setLoading(true)
    setError(null)
    api
      .packetDetail(sessionId, frame, { source: sourceId, bytes: wantBytes, reveal })
      .then((d) => live && setDetail(d))
      .catch((e) => live && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => live && setLoading(false))
    return () => {
      live = false
    }
  }, [sessionId, sourceId, frame, wantBytes, reveal])

  return (
    <aside className="flex w-[27rem] shrink-0 flex-col overflow-hidden border-l border-line bg-ink-800">
      <div className="flex items-center justify-between gap-2 border-b border-line px-3 py-2">
        <div className="min-w-0">
          <h3 className="text-xs font-semibold">Packet {frame}</h3>
          <p className="mt-0.5 truncate text-[11px] text-text-dim">
            {capture && <span title="The capture this frame number is counted in">{capture} · </span>}
            {detail ? detail.protocols.join(' · ') : loading ? 'reading…' : '—'}
          </p>
        </div>
        <button
          onClick={() => store.selectPacket(null)}
          aria-label="Close this packet"
          className="shrink-0 cursor-pointer rounded px-1.5 text-text-dim hover:text-text"
        >
          ×
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-1.5 text-[11px]">
        <label className="flex cursor-pointer items-center gap-1.5 text-text-dim">
          <input
            type="checkbox"
            checked={wantBytes}
            onChange={(e) => setWantBytes(e.target.checked)}
            className="cursor-pointer accent-sky-500"
          />
          Show bytes
        </label>
        {detail && detail.redactions > 0 && (
          <label className="flex cursor-pointer items-center gap-1.5 text-amber-200">
            <input
              type="checkbox"
              checked={reveal}
              onChange={(e) => setReveal(e.target.checked)}
              className="cursor-pointer accent-amber-500"
            />
            Reveal {detail.redactions} hidden value{detail.redactions === 1 ? '' : 's'}
          </label>
        )}
        {error && <span className="text-rose-300">{error}</span>}
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-2 py-2">
        {detail && detail.redactions > 0 && !reveal && (
          <p className="mb-2 rounded border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-[11px] leading-relaxed text-amber-100">
            {detail.redactions} value{detail.redactions === 1 ? '' : 's'} in this packet look like
            a password, key or token and are hidden. They are read from the capture only when you
            ask, and never written to Wiremap&rsquo;s own files.
          </p>
        )}
        {/* Keyed on the packet and the field's own name, not just its position. With a
            bare index React keeps one component per position across packets, and its open
            or closed state with it: collapsing "Transmission Control Protocol" on one
            packet left whatever sat in that position on the next one collapsed too, under
            a different name, and `defaultOpen` was ignored because the state had already
            been initialised. */}
        {detail?.tree.map((n, i) => (
          <TreeNode
            key={`${sourceId}:${detail.frame}:${i}:${n.text}`}
            node={n}
            depth={0}
            defaultOpen={i < 4}
          />
        ))}
        {wantBytes && detail?.bytes && (
          <div className="mt-3 border-t border-line pt-2">
            {detail.bytes.map((block) => (
              <div key={block.label} className="mb-2">
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-text-dim">
                  {block.label}
                </div>
                <pre className="overflow-x-auto whitespace-pre rounded bg-ink-900/60 p-2 font-mono text-[10.5px] leading-[1.45] text-text-dim">
                  {block.lines.join('\n')}
                </pre>
              </div>
            ))}
          </div>
        )}
        {wantBytes && detail?.bytes_withheld && (
          <p className="mt-2 rounded border border-amber-500/30 bg-amber-500/5 px-2 py-1.5 text-[11px] leading-relaxed text-amber-200/90">
            The bytes of this packet are held back, because the credential hidden above is
            written in them in clear text. Reveal it to see them.
          </p>
        )}
        {wantBytes && detail && !detail.bytes && !detail.bytes_withheld && (
          <p className="mt-2 text-[11px] text-text-dim">
            No bytes came back for this packet.
          </p>
        )}
      </div>

      <PacketFooter frame={frame} source={sourceId} model={model} />
    </aside>
  )
}

/// One field and the fields under it. Wireshark's own wording is kept: a renamed field is
/// a field you can no longer look up anywhere else.
function TreeNode({
  node,
  depth,
  defaultOpen,
}: {
  node: DetailNode
  depth: number
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen ?? depth > 0)
  const hasChildren = node.children.length > 0
  return (
    <div className={depth === 0 ? 'mb-1' : ''}>
      <div
        className={`flex items-start gap-1 ${depth === 0 ? 'font-medium text-text' : 'text-text-dim'}`}
        style={{ paddingLeft: `${depth * 10}px` }}
      >
        {hasChildren ? (
          <button
            onClick={() => setOpen(!open)}
            aria-expanded={open}
            className="mt-[1px] shrink-0 cursor-pointer select-none px-0.5 text-[10px] text-text-dim hover:text-text"
          >
            {open ? '▾' : '▸'}
          </button>
        ) : (
          <span className="w-[13px] shrink-0" />
        )}
        <span
          className={`break-all font-mono text-[11px] leading-[1.5] ${
            node.redacted ? 'rounded bg-amber-500/10 px-1 text-amber-200' : ''
          }`}
        >
          {node.text}
        </span>
      </div>
      {open &&
        node.children.map((c, i) => (
          <TreeNode key={`${i}:${c.text}`} node={c} depth={depth + 1} />
        ))}
    </div>
  )
}

/// Which devices this packet was between, as devices rather than addresses, so the packet
/// list and the map talk about the same things.
function PacketFooter({
  frame,
  source,
  model,
}: {
  frame: number
  /// Which capture this frame number was counted in. Required, because a frame number
  /// on its own belongs to every capture at once.
  source: string
  model: Model
}) {
  const store = useStore()
  // Two things have to match, not one: the number and the capture it was counted in.
  // Matching the number alone put every finding in the session onto whatever packet
  // happened to share its number — frame 15 of a capture of printer traffic was shown
  // as the evidence for an HTTP password found in frame 15 of a different file.
  // A config rule's numbers are lines, not frames, and never match a packet at all.
  const flagged = model.flags.filter(
    (f) =>
      f.evidence === 'frames' &&
      f.frames.some((r) => r.source === source && r.number === frame),
  )
  const creds = model.credentials.filter((c) => c.frame === frame && c.source === source)
  if (flagged.length === 0 && creds.length === 0) return null
  return (
    <div className="border-t border-line px-3 py-2 text-[11px]">
      {flagged.map((f) => (
        <button
          key={f.id}
          onClick={() => {
            store.setTab('flags')
            if (f.hosts[0]) store.select(f.hosts[0])
          }}
          className="block w-full cursor-pointer text-left text-amber-200 hover:underline"
        >
          This packet is evidence for: {f.title}
        </button>
      ))}
      {creds.length > 0 && (
        <p className="mt-1 text-text-dim">
          A credential was found in this packet; the Credentials tab shows it with a reveal of
          its own.
        </p>
      )}
    </div>
  )
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="max-w-2xl p-4 text-xs leading-relaxed text-text-dim">{children}</p>
}
