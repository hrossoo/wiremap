import { useEffect, useMemo, useState } from 'react'
import { api, humanBytes, humanDuration, plural } from '../api'
import { activeModel, useStore } from '../store'
import type { Direction, Model, ObjectReport, Transfer } from '../types'

/// Files and other objects that crossed the network, in the order a person cares about:
/// what left first.
///
/// "Left the network" is the direction that matters in an exfiltration question, so it is
/// the first group and it says so in plain words. The direction is worked out from who
/// asked and who answered, not from which way the request went: a download is bytes
/// coming in even though the request went out.
export function Objects() {
  const store = useStore()
  const model = activeModel(store)
  const sessionId = store.session?.id ?? null
  const sources = useMemo(
    () => (store.session?.sources ?? []).filter((s) => s.kind !== 'config' && !s.error),
    [store.session],
  )
  /// Which capture to carve, or `all` — the default, because a session's captures are
  /// one investigation and a file that left the network did not care which file it was
  /// recorded in.
  const [sourceId, setSourceId] = useState<string>('all')
  const [report, setReport] = useState<ObjectReport | null>(null)
  const [loading, setLoading] = useState(false)
  /// Which captures could not be carved, by name. A count is not enough: a partial
  /// failure has to name what is missing, or the list that comes back reads as the
  /// whole answer when it is only the part that worked.
  const [failed, setFailed] = useState<{ file: string; message: string }[]>([])
  const [reloads, setReloads] = useState(0)

  /// A capture can go away under us — the session is reopened, or a source is removed.
  /// Left alone, the picker keeps a dead id and the view shows nothing with no reason
  /// given, so fall back to every capture.
  useEffect(() => {
    if (sourceId !== 'all' && !sources.some((s) => s.id === sourceId)) setSourceId('all')
  }, [sources, sourceId])

  const wanted = useMemo(
    () => (sourceId === 'all' ? sources : sources.filter((s) => s.id === sourceId)),
    [sources, sourceId],
  )
  const wantedIds = wanted.map((s) => s.id).join(',')

  useEffect(() => {
    if (!sessionId || wanted.length === 0) {
      setReport(null)
      return
    }
    let live = true
    setLoading(true)
    setFailed([])
    Promise.all(
      wanted.map((s) =>
        api
          .objects(sessionId, { source: s.id, force: reloads > 0 })
          .catch((e) => (e instanceof Error ? e : new Error(String(e)))),
      ),
    )
      .then((results) => {
        if (!live) return
        const good = results.filter((r): r is ObjectReport => !(r instanceof Error))
        setFailed(
          results.flatMap((r, i) =>
            r instanceof Error ? [{ file: wanted[i].file, message: r.message }] : [],
          ),
        )
        if (good.length === 0) {
          setReport(null)
          return
        }
        // Merged, with the largest transfer first, so the whole session reads as one
        // list rather than as one list per file.
        setReport({
          transfers: good
            .flatMap((r) => r.transfers)
            .sort((a, b) => (b.bytes ?? 0) - (a.bytes ?? 0)),
          extracted: good.reduce((t, r) => t + r.extracted, 0),
          bytes_extracted: good.reduce((t, r) => t + r.bytes_extracted, 0),
          unmatched: good.reduce((t, r) => t + r.unmatched, 0),
          extraction_skipped: good.some((r) => r.extraction_skipped),
          // Every distinct reason, not just the first: two captures can be skipped for
          // two different reasons, and showing one of them hides the other.
          note: [...new Set(good.map((r) => r.note).filter((n) => n))].join(' '),
          truncated: good.some((r) => r.truncated),
        })
      })
      .finally(() => live && setLoading(false))
    return () => {
      live = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, wantedIds, reloads])

  if (!model) return null
  if (sources.length === 0) {
    return (
      <Note>
        This session holds no capture file. Objects are carved out of captured packets, so there
        is nothing to carve here.
      </Note>
    )
  }

  const groups: { dir: Direction; title: string; blurb: string }[] = [
    {
      dir: 'out',
      title: 'Left the network',
      blurb:
        'Uploaded or written from a device on this network to one outside it. This is the direction to read first in a data-loss question.',
    },
    {
      dir: 'in',
      title: 'Came into the network',
      blurb: 'Downloaded or read from outside onto a device on this network.',
    },
    {
      dir: 'internal',
      title: 'Stayed inside the network',
      blurb: 'Moved between two devices that are both on this network.',
    },
    {
      dir: 'unknown',
      title: 'Direction not established',
      blurb:
        'One end could not be matched to a device, so which way these went is not claimed here.',
    },
  ]

  const transfers = report?.transfers ?? []

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="sticky top-0 z-10 flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-line bg-ink-800 px-3 py-2 text-[11px]">
        {sources.length > 1 && (
          <select
            value={sourceId}
            onChange={(e) => setSourceId(e.target.value)}
            aria-label="Which capture to carve objects from"
            className="cursor-pointer rounded border border-line bg-ink-700 px-1.5 py-1 text-[11px]"
          >
            <option value="all">every capture ({sources.length})</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.file}
              </option>
            ))}
          </select>
        )}
        {loading && <span className="text-sky-300">carving objects out of the capture…</span>}
        {failed.length > 0 && (
          <span className="text-rose-300">
            {failed.length} of {wanted.length} capture{wanted.length === 1 ? '' : 's'} could not
            be read
          </span>
        )}
        {report && (
          <>
            <span className="text-text-dim">
              {plural(transfers.length, 'transfer', 'transfers')} seen
              {failed.length > 0 && ' in the captures that could be read'} ·{' '}
              {report.extracted > 0
                ? `${report.extracted} file${report.extracted === 1 ? '' : 's'} saved (${humanBytes(
                    report.bytes_extracted,
                  )})`
                : report.extraction_skipped
                  ? 'file bodies were not reassembled'
                  : 'no file bodies could be reassembled'}
            </span>
            <button
              onClick={() => setReloads(reloads + 1)}
              className="cursor-pointer text-sky-300 hover:underline"
              title="Read the capture again and carve the files afresh"
            >
              Re-extract
            </button>
          </>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-auto">
        {report?.note && (
          <p className="border-b border-line bg-ink-700/40 px-3 py-2 text-[11.5px] leading-relaxed text-text-dim">
            {report.note}
          </p>
        )}

        {/* "Nothing was found" and "nothing could be read" are different answers, and in a
            forensics tool the second must never be shown as the first. Each capture that
            failed is named with its reason, whether or not any other one worked. */}
        {!loading && failed.length > 0 && (
          <div className="border-b border-line bg-rose-500/5 px-3 py-2 text-[11.5px] leading-relaxed">
            <p className="text-rose-200">
              {failed.length === wanted.length
                ? 'None of these captures could be read, so nothing below is known about what crossed the network.'
                : 'Part of this session could not be read. Anything carried by the captures named here is missing from the list below.'}
            </p>
            <ul className="mt-1 space-y-0.5 text-text-dim">
              {failed.map((f) => (
                <li key={f.file} className="break-all">
                  <span className="font-mono">{f.file}</span> — {f.message}
                </li>
              ))}
            </ul>
          </div>
        )}
        {!loading && transfers.length === 0 && report && failed.length === 0 && (
          <Note>
            No file transfers were found. Wiremap carves objects out of the protocols that carry
            them in the clear — HTTP, FTP, TFTP, SMB and email bodies. A file sent inside TLS,
            SSH or any other encrypted channel is invisible here by design, and this result says
            nothing about whether one was sent.
          </Note>
        )}

        {groups.map((g) => {
          const rows = transfers.filter((t) => t.direction === g.dir)
          if (rows.length === 0) return null
          return (
            <section key={g.dir}>
              <div
                className={`flex flex-wrap items-baseline gap-x-3 border-y border-line px-3 py-1.5 ${
                  g.dir === 'out' ? 'bg-amber-500/5' : 'bg-ink-700/30'
                }`}
              >
                <h4
                  className={`text-xs font-semibold ${
                    g.dir === 'out' ? 'text-amber-200' : 'text-text'
                  }`}
                >
                  {g.title}
                </h4>
                <span className="text-[11px] text-text-dim">{rows.length}</span>
                <span className="text-[11px] text-text-dim">{g.blurb}</span>
              </div>
              <div className="divide-y divide-line/60">
                {rows.map((t) => (
                  <TransferRow
                    key={t.id}
                    transfer={t}
                    model={model}
                    capture={
                      sources.length > 1
                        ? (sources.find((s) => s.id === t.source)?.file ?? null)
                        : null
                    }
                  />
                ))}
              </div>
            </section>
          )
        })}

        {report && report.unmatched > 0 && (
          <p className="border-t border-line px-3 py-2 text-[11px] leading-relaxed text-text-dim">
            {report.unmatched} saved file{report.unmatched === 1 ? '' : 's'} could not be matched
            back to the request that carried {report.unmatched === 1 ? 'it' : 'them'}, so{' '}
            {report.unmatched === 1 ? 'it appears' : 'they appear'} under “Direction not
            established” with no sender, receiver or time. This usually means the capture starts
            mid-conversation.
          </p>
        )}
        {report?.truncated && (
          <p className="border-t border-line px-3 py-2 text-[11px] text-text-dim">
            This capture holds more transfers than are listed; the list was cut to keep the view
            responsive.
          </p>
        )}
      </div>
    </div>
  )
}

function TransferRow({
  transfer: t,
  model,
  capture,
}: {
  transfer: Transfer
  model: Model
  /// Which capture this was carved out of, when the session holds more than one.
  capture: string | null
}) {
  const store = useStore()
  const sessionId = store.session?.id
  const label = (id: string | null, fallback: string) =>
    (id ? model.hosts.find((h) => h.id === id)?.label : null) ?? fallback

  return (
    <div className="px-3 py-2">
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        <span className="chip !py-0">{t.protocol}</span>
        <span className="text-[11px] uppercase tracking-wide text-text-dim">{t.operation}</span>
        <span className="min-w-0 break-all text-xs font-medium text-text">{t.name}</span>
        {t.notable && (
          <span
            className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10.5px] text-amber-200"
            title="What this file looks like from its first bytes, which is worth a second look"
          >
            {t.notable}
          </span>
        )}
      </div>

      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-text-dim">
        {/* An unmatched file has no ends. An empty name either side of an arrow reads as
            a device whose name is missing, so say which it is. */}
        {t.from || t.to ? (
          <>
            <button
              onClick={() => t.from_host && store.select(t.from_host)}
              className={t.from_host ? 'cursor-pointer hover:text-text hover:underline' : ''}
              title={t.from}
            >
              {label(t.from_host, t.from)}
            </button>
            <span aria-hidden>→</span>
            <button
              onClick={() => t.to_host && store.select(t.to_host)}
              className={t.to_host ? 'cursor-pointer hover:text-text hover:underline' : ''}
              title={t.to}
            >
              {label(t.to_host, t.to)}
            </button>
          </>
        ) : (
          <span>neither end known</span>
        )}
        <span>·</span>
        <span>
          {t.bytes !== null
            ? `${humanBytes(t.bytes)}${t.size_from_header ? ' (as declared)' : ''}`
            : 'size not stated'}
        </span>
        {t.content_type && <span>· {t.content_type}</span>}
        {t.sniffed && t.sniffed !== 'data' && <span>· looks like {t.sniffed}</span>}
        {/* A reassembled file that no request could be matched to has no frame and no
            time. Frame numbers start at 1, so 0 means "not known": printing it as a
            link and as "0s in" would invent a packet and a timestamp. */}
        {t.frame > 0 ? (
          <>
            <span>· {humanDuration(Math.max(0, t.at - model.start))} in</span>
            {capture && <span>· {capture}</span>}
            <button
              onClick={() => {
                store.setTab('packets')
                // The capture goes with the frame number: this transfer may have been
                // carved out of a different one than the inspector is currently reading.
                store.selectPacket(t.frame, t.source)
              }}
              className="cursor-pointer text-sky-300 hover:underline"
              title="Open this packet in the inspector"
            >
              frame {t.frame}
            </button>
          </>
        ) : (
          <>
            {capture && <span>· {capture}</span>}
            <span title="No request in the capture could be matched to this file">
              · no packet matched
            </span>
          </>
        )}
        {t.file && sessionId && (
          <a
            href={api.objectFileUrl(sessionId, t.source, t.file)}
            download
            className="cursor-pointer text-sky-300 hover:underline"
            title="Download the reassembled file as it crossed the network"
          >
            download
          </a>
        )}
      </div>

      {t.detail && (
        <p className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-text-dim/80">
          {t.detail}
        </p>
      )}
      {t.sha256 && (
        <p
          className="mt-0.5 font-mono text-[10.5px] text-text-dim/70"
          title="SHA-256 of the reassembled bytes, for checking this file against anything else"
        >
          sha256 {t.sha256}
        </p>
      )}
    </div>
  )
}

function Note({ children }: { children: React.ReactNode }) {
  return <p className="max-w-3xl p-4 text-xs leading-relaxed text-text-dim">{children}</p>
}
