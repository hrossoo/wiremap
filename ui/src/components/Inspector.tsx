import { useMemo, useState } from 'react'
import { api, humanBytes, humanCount, humanDuration } from '../api'
import { appColour } from '../map/draw'
import { DEVICE_LABEL } from '../map/icons'
import { activeModel, hostsInZone, PANE_LIMITS, useStore } from '../store'
import type { Credential, Flag, Host, Link, Model } from '../types'
import { Divider } from './Divider'

/// Detail for whatever is selected. Everything here is traceable: a claim about a device
/// says which protocol said so, and a flag says which packets show it.
export function Inspector() {
  const store = useStore()
  const model = activeModel(store)
  if (!store.inspectorOpen) return null

  return (
    <>
      <Divider pane="inspector" side="left-of" label="the details panel" keepFree={320} />
      <aside
        className="flex min-w-0 shrink flex-col overflow-hidden bg-ink-800"
        style={{ width: store.panes.inspector ?? PANE_LIMITS.inspector.fallback }}
      >
        {!model || !store.selected ? (
          <Overview model={model} />
        ) : (
          <HostDetail model={model} id={store.selected} />
        )}
      </aside>
    </>
  )
}

function Overview({ model }: { model: Model | null }) {
  const store = useStore()
  if (!model || model.stats.packets === 0) {
    return (
      <div className="p-4 text-xs leading-relaxed text-text-dim">
        Select a device on the map to see what it is, who it talked to and how its traffic left
        the network.
      </div>
    )
  }
  const high = model.flags.filter((f) => f.severity === 'high')
  return (
    <div className="flex min-h-0 flex-col">
      <Header title="This network" subtitle={`${humanCount(model.stats.hosts)} assets found`} />
      <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-4">
        {high.length > 0 && (
          <Section title={`${high.length} serious finding${high.length === 1 ? '' : 's'}`}>
            <div className="space-y-2">
              {high.slice(0, 4).map((f) => (
                <button
                  key={f.id}
                  onClick={() => {
                    store.setTab('flags')
                    if (f.hosts[0]) store.select(f.hosts[0])
                  }}
                  className="w-full cursor-pointer rounded-lg border border-rose-500/30 bg-rose-500/5 p-2.5 text-left
                    transition hover:border-rose-500/60"
                >
                  <div className="text-xs font-medium text-rose-200">{f.title}</div>
                </button>
              ))}
            </div>
          </Section>
        )}

        <Section title="Subnets">
          {model.subnets.length === 0 ? (
            <Empty>Nothing in the capture told us the subnet layout.</Empty>
          ) : (
            <ul className="space-y-1.5">
              {model.subnets.map((s) => (
                <li key={s.id} className="flex items-baseline justify-between gap-2 text-xs">
                  <span className="font-mono text-text">{s.cidr}</span>
                  <span className="text-text-dim">
                    {s.host_ids.length} host{s.host_ids.length === 1 ? '' : 's'}
                    {s.from_dhcp ? ' · from DHCP' : ' · inferred'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Section>

        {model.zones && model.zones.length > 0 && (
          <Section title="Parts of the network">
            <ul className="space-y-1">
              {model.zones
                .filter((z) => !z.parent)
                .map((z) => (
                  <li key={z.id}>
                    <button
                      onClick={() => store.setZone(store.zone === z.id ? null : z.id)}
                      title={z.reason}
                      className={`w-full cursor-pointer rounded border px-2 py-1.5 text-left text-xs transition ${
                        store.zone === z.id
                          ? 'border-emerald-400/60 bg-emerald-400/10'
                          : 'border-line bg-ink-700/40 hover:border-line-bright'
                      }`}
                    >
                      <span className="flex items-baseline justify-between gap-2">
                        <span className="truncate text-text">{z.label}</span>
                        <span className="shrink-0 text-[11px] text-text-dim">
                          {/* Counted through the zones inside it: a country holds its
                              networks, and they hold the devices. */}
                          {hostsInZone(model, z.id).size} · {humanBytes(z.bytes)}
                        </span>
                      </span>
                      <span className="mt-0.5 block text-[11px] leading-relaxed text-text-dim">
                        {z.reason}
                      </span>
                    </button>
                  </li>
                ))}
            </ul>
          </Section>
        )}

        <Section title="Protocols by volume">
          {model.protocols && model.protocols.length > 0 ? (
            <div className="space-y-1.5">
              {model.protocols.slice(0, 12).map((g) => {
                const max = model.protocols[0]?.bytes || 1
                const colour = appColour(g.apps[0] ?? g.label)
                return (
                  <button
                    key={g.id}
                    onClick={() => {
                      const on = store.protocol === g.id
                      store.setProtocol(on ? null : g.id)
                      if (!on) {
                        store.setTab('packets')
                        store.selectPacket(null)
                      }
                    }}
                    title={`${g.note}\n${g.apps.join(', ')}`}
                    className="w-full cursor-pointer text-left text-xs"
                  >
                    <span className="mb-0.5 flex justify-between gap-2">
                      <span className={store.protocol === g.id ? 'text-sky-200' : 'text-text'}>
                        {g.label}
                        {g.encrypted && <span className="ml-1 text-text-dim">🔒</span>}
                      </span>
                      <span className="text-text-dim">{humanBytes(g.bytes)}</span>
                    </span>
                    <span className="block h-1 overflow-hidden rounded-full bg-ink-600">
                      <span
                        className="block h-full rounded-full"
                        style={{ width: `${(g.bytes / max) * 100}%`, background: colour }}
                      />
                    </span>
                  </button>
                )
              })}
              <p className="pt-1 text-[11px] leading-relaxed text-text-dim">
                Click one to see its packets. Each group carries the display filter the engine
                used, so the list and this bar are the same question.
              </p>
            </div>
          ) : (
            <div className="space-y-1.5">
              {model.stats.by_app.slice(0, 10).map(([app, bytes]) => {
                const max = model.stats.by_app[0]?.[1] ?? 1
                return (
                  <div key={app} className="text-xs">
                    <div className="mb-0.5 flex justify-between gap-2">
                      <span className="text-text">{app}</span>
                      <span className="text-text-dim">{humanBytes(bytes)}</span>
                    </div>
                    <div className="h-1 overflow-hidden rounded-full bg-ink-600">
                      <div
                        className="h-full rounded-full"
                        style={{ width: `${(bytes / max) * 100}%`, background: appColour(app) }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Section>

        {model.stats.dns_queries > 0 && (
          <Section title="DNS">
            <Row label="Lookups seen" value={humanCount(model.stats.dns_queries)} />
            <Row
              label="Failed"
              value={`${humanCount(model.stats.dns_failures)} (${Math.round(
                (model.stats.dns_failures / Math.max(1, model.stats.dns_queries)) * 100,
              )}%)`}
            />
          </Section>
        )}

        <GeoAttribution />

        <Section title="What this view can and cannot see">
          <p className="text-[11.5px] leading-relaxed text-text-dim">
            A map is only as complete as its capture point. Recorded on this Mac&rsquo;s Wi-Fi, you
            see this machine&rsquo;s own traffic plus whatever is broadcast. To map the whole
            network, capture at a mirror port or on the router and drop that file in.
          </p>
        </Section>
      </div>
    </div>
  )
}

function HostDetail({ model, id }: { model: Model; id: string }) {
  const store = useStore()
  const host = model.hosts.find((h) => h.id === id)
  const links = useMemo(
    () => model.links.filter((l) => l.a === id || l.b === id).sort((a, b) => b.bytes - a.bytes),
    [model, id],
  )
  const flags = useMemo(() => model.flags.filter((f) => f.hosts.includes(id)), [model, id])
  const creds = useMemo(
    () => model.credentials.filter((c) => c.from === id || c.to === id),
    [model, id],
  )
  const zone = host?.zone ? model.zones?.find((z) => z.id === host.zone) : null
  if (!host) return null

  const label = (hid: string) => model.hosts.find((h) => h.id === hid)?.label ?? hid

  return (
    <div className="flex min-h-0 flex-col">
      <Header
        title={host.label}
        subtitle={`${DEVICE_LABEL[host.device_type]} · ${
          host.external ? 'out on the internet' : 'on this network'
        }`}
        onClose={() => store.select(null)}
      />
      <div className="flex flex-wrap gap-1.5 border-b border-line px-4 py-2">
        <button
          onClick={() => {
            store.setTab('packets')
            store.selectPacket(null)
          }}
          className="cursor-pointer rounded border border-line bg-ink-700/60 px-2 py-1 text-[11px]
            text-text-dim transition hover:border-line-bright hover:text-text"
          title="Read this device’s packets straight out of the capture"
        >
          Its packets
        </button>
        <button
          onClick={() => store.setTab('objects')}
          className="cursor-pointer rounded border border-line bg-ink-700/60 px-2 py-1 text-[11px]
            text-text-dim transition hover:border-line-bright hover:text-text"
          title="Files that crossed the network"
        >
          Objects
        </button>
        <button
          onClick={() => store.setTab('flows')}
          className="cursor-pointer rounded border border-line bg-ink-700/60 px-2 py-1 text-[11px]
            text-text-dim transition hover:border-line-bright hover:text-text"
        >
          Its conversations
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-4">
        <Section title="Identity">
          <Row label="Looks like" value={DEVICE_LABEL[host.device_type]} />
          {host.device_type_reason && (
            <p className="mb-1.5 mt-0.5 text-[11px] leading-relaxed text-text-dim">
              Because {host.device_type_reason}.
            </p>
          )}
          {host.mac && <Row label="MAC" value={host.mac} mono />}
          {host.vendor && <Row label="Vendor" value={host.vendor} />}
          {host.ips.map((ip) => (
            <Row key={ip} label="Address" value={ip} mono />
          ))}
          {host.domain && <Row label="Domain" value={host.domain} />}
          {host.subnet && <Row label="Subnet" value={host.subnet} mono />}
          {host.vlans.length > 0 && <Row label="VLAN" value={host.vlans.join(', ')} />}
          {zone && (
            <>
              <div className="flex items-baseline justify-between gap-3 py-0.5 text-xs">
                <span className="shrink-0 text-text-dim">Part of</span>
                <button
                  onClick={() => store.setZone(zone.id)}
                  className="cursor-pointer break-all text-right text-sky-300 hover:underline"
                  title="Narrow the whole view to this part of the network"
                >
                  {zone.label}
                </button>
              </div>
              <p className="mb-1.5 mt-0.5 text-[11px] leading-relaxed text-text-dim">
                Because {zone.reason}.
              </p>
            </>
          )}
          {host.roles.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {host.roles.map((r) => (
                <span key={r} className="chip">
                  {r.replace('-', ' ')}
                </span>
              ))}
            </div>
          )}
        </Section>

        {host.names.length > 0 && (
          <Section title="Names, and what said so">
            <ul className="space-y-1">
              {host.names.map((n) => (
                <li key={`${n.name}-${n.source}`} className="flex items-baseline justify-between gap-2 text-xs">
                  <span className="break-all text-text">{n.name}</span>
                  <span className="shrink-0 uppercase text-text-dim">{n.source}</span>
                </li>
              ))}
            </ul>
          </Section>
        )}

        <Section title="Traffic">
          <Row label="Packets" value={humanCount(host.packets)} />
          <Row label="Sent" value={humanBytes(host.bytes_sent)} />
          <Row label="Received" value={humanBytes(host.bytes_received)} />
          <Row
            label="First seen"
            value={`${humanDuration(host.first_seen - model.start)} into the capture`}
          />
          <Row label="Active for" value={humanDuration(host.last_seen - host.first_seen)} />
          {host.listening_ports.length > 0 && (
            <Row label="Answering on" value={host.listening_ports.join(', ')} mono />
          )}
          {host.hops !== null && (
            <Row
              label="Distance"
              value={host.hops === 0 ? 'same segment' : `about ${host.hops} router${host.hops === 1 ? '' : 's'} away`}
            />
          )}
          {host.os_hint && <Row label="Operating system" value={host.os_hint} />}
          {host.place?.country && (
            <Row
              label="Located in"
              value={[host.place.city, host.place.country].filter(Boolean).join(', ')}
            />
          )}
          {host.place?.organisation && (
            <Row
              label="Network"
              value={`${host.place.organisation}${host.place.asn ? ` (AS${host.place.asn})` : ''}`}
            />
          )}
          {host.user_agents.length > 0 && (
            <div className="mt-1.5 text-[11px] leading-relaxed text-text-dim">
              <span className="text-text-dim">Software seen: </span>
              {host.user_agents.slice(0, 3).join(' · ')}
            </div>
          )}
        </Section>

        {flags.length > 0 && (
          <Section title={`Findings (${flags.length})`}>
            <div className="space-y-2">
              {flags.map((f) => (
                <FlagCard key={f.id} flag={f} />
              ))}
            </div>
          </Section>
        )}

        {creds.length > 0 && (
          <Section title="Credentials seen in the clear">
            <div className="space-y-2">
              {creds.map((c) => (
                <CredentialCard key={c.id} cred={c} model={model} />
              ))}
            </div>
          </Section>
        )}

        <Section title={`Conversations (${links.length})`}>
          {links.length === 0 ? (
            <Empty>This device sent and received nothing in the capture.</Empty>
          ) : (
            <div className="space-y-1.5">
              {links.slice(0, 24).map((l) => (
                <LinkRow key={l.id} link={l} self={id} label={label} onPick={store.select} />
              ))}
            </div>
          )}
        </Section>
      </div>
    </div>
  )
}

function LinkRow({
  link,
  self,
  label,
  onPick,
}: {
  link: Link
  self: string
  label: (id: string) => string
  onPick: (id: string) => void
}) {
  const other = link.a === self ? link.b : link.a
  const sent = link.a === self ? link.bytes_ab : link.bytes_ba
  const received = link.a === self ? link.bytes_ba : link.bytes_ab
  const hops = link.path.length > 2 ? link.path.slice(1, -1) : []
  return (
    <button
      onClick={() => onPick(other)}
      className="w-full cursor-pointer rounded-lg border border-line bg-ink-700/50 p-2 text-left
        transition hover:border-line-bright"
    >
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-xs font-medium text-text">{label(other)}</span>
        <span className="shrink-0 text-[11px] text-text-dim">{humanBytes(link.bytes)}</span>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-text-dim">
        <span>↑ {humanBytes(sent)}</span>
        <span>↓ {humanBytes(received)}</span>
        {link.apps.slice(0, 3).map((a) => (
          <span key={a} className="inline-flex items-center gap-1">
            <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: appColour(a) }} />
            {a}
          </span>
        ))}
      </div>
      {hops.length > 0 && (
        <div className="mt-1 text-[11px] text-amber-300/80">
          via {hops.map(label).join(' → ')}
        </div>
      )}
    </button>
  )
}

export function FlagCard({ flag }: { flag: Flag }) {
  const store = useStore()
  // The file these numbers count in, by its name rather than its internal id. A session
  // can hold several captures and several configuration files, and "frame 15" or
  // "line 42" means a different thing in each of them.
  const fileOf = (id: string) =>
    (store.session?.sources ?? []).find((s) => s.id === id)?.file ?? id
  // Grouped by file, because a finding can draw on more than one and "frames 12, 15" with
  // no file named points at a different packet in each capture the session holds.
  const byFile = new Map<string, number[]>()
  for (const r of flag.frames) byFile.set(r.source, [...(byFile.get(r.source) ?? []), r.number])
  const word = flag.evidence === 'config_lines' ? 'line' : 'frame'
  const tone = {
    high: 'border-rose-500/40 bg-rose-500/5',
    medium: 'border-orange-500/40 bg-orange-500/5',
    low: 'border-amber-500/40 bg-amber-500/5',
    info: 'border-sky-500/30 bg-sky-500/5',
  }[flag.severity]
  const text = {
    high: 'text-rose-200',
    medium: 'text-orange-200',
    low: 'text-amber-200',
    info: 'text-sky-200',
  }[flag.severity]
  return (
    <div className={`rounded-lg border p-2.5 ${tone}`}>
      <div className="flex items-start justify-between gap-2">
        <h4 className={`text-xs font-medium ${text}`}>{flag.title}</h4>
        <span className="shrink-0 text-[10px] uppercase tracking-wide text-text-dim">
          {flag.severity}
        </span>
      </div>
      <p className="mt-1.5 text-[11.5px] leading-relaxed text-text-dim">{flag.detail}</p>
      {byFile.size > 0 && (
        <div className="mt-1.5 font-mono text-[10.5px] text-text-dim/70">
          {[...byFile].map(([src, numbers]) => (
            <p key={src}>
              evidence: {word}
              {numbers.length === 1 ? '' : 's'} {numbers.slice(0, 8).join(', ')}
              {numbers.length > 8 ? '…' : ''} of {fileOf(src)}
            </p>
          ))}
        </div>
      )}
    </div>
  )
}

/// A credential's value is never stored by Wiremap; revealing one reads it back out of
/// the capture file on request, which is why this needs a round trip.
export function CredentialCard({ cred, model }: { cred: Credential; model: Model }) {
  const sessionId = useStore((s) => s.session?.id)
  const [shown, setShown] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const label = (id: string) => model.hosts.find((h) => h.id === id)?.label ?? id

  const reveal = async () => {
    if (!sessionId) return
    setBusy(true)
    setError(null)
    try {
      const secret = await api.reveal(sessionId, cred.source, cred.frame)
      setShown(secret ?? '(not found in that frame)')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="rounded-lg border border-line bg-ink-700/50 p-2.5">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs font-medium text-text">{cred.protocol}</span>
        <span className="text-[10.5px] text-text-dim">frame {cred.frame}</span>
      </div>
      <div className="mt-1 text-[11.5px] text-text-dim">
        {label(cred.from)} → {label(cred.to)}
      </div>
      <dl className="mt-1.5 space-y-0.5 text-[11.5px]">
        {cred.username && (
          <div className="flex gap-2">
            <dt className="text-text-dim">account</dt>
            <dd className="font-mono text-text">{cred.username}</dd>
          </div>
        )}
        <div className="flex items-center gap-2">
          <dt className="text-text-dim">secret</dt>
          <dd className="font-mono text-text">
            {shown ?? cred.secret_masked}
            <span className="ml-1.5 text-text-dim">({cred.secret_len} chars)</span>
          </dd>
        </div>
      </dl>
      {error && <p className="mt-1 text-[11px] text-rose-300">{error}</p>}
      {!shown && (
        <button
          onClick={reveal}
          disabled={busy}
          className="mt-2 cursor-pointer text-[11px] text-sky-300 underline-offset-2 hover:underline
            disabled:opacity-50"
        >
          {busy ? 'Reading the capture…' : 'Reveal from the capture'}
        </button>
      )}
    </div>
  )
}

/// DB-IP Lite is CC BY 4.0, so wherever its data is shown the attribution must be too.
function GeoAttribution() {
  const geo = useStore((s) => s.geo)
  const model = activeModel(useStore())
  const used = model?.hosts.some((h) => h.place) ?? false
  if (!geo) return null
  if (!geo.available) {
    return (
      <Section title="Country and network owner">
        <p className="text-[11.5px] leading-relaxed text-text-dim">
          Not installed. Run <code className="font-mono">scripts/fetch-geo-db.sh</code> to add
          the offline databases and internet hosts will show their country and network
          operator. Lookups stay on this machine either way: Wiremap never sends a captured
          address anywhere.
        </p>
      </Section>
    )
  }
  if (!used) return null
  return (
    <Section title="Country and network owner">
      <p className="text-[11.5px] leading-relaxed text-text-dim">{geo.attribution}</p>
    </Section>
  )
}

// ---------------------------------------------------------------- small pieces

function Header({
  title,
  subtitle,
  onClose,
}: {
  title: string
  subtitle?: string
  onClose?: () => void
}) {
  return (
    <div className="flex items-start justify-between gap-2 border-b border-line px-4 py-3">
      <div className="min-w-0">
        <h2 className="truncate text-sm font-semibold">{title}</h2>
        {subtitle && <p className="mt-0.5 text-[11px] text-text-dim">{subtitle}</p>}
      </div>
      {onClose && (
        <button
          onClick={onClose}
          className="shrink-0 cursor-pointer rounded px-1.5 text-text-dim hover:text-text"
          aria-label="Clear selection"
        >
          ×
        </button>
      )}
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-4">
      <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-text-dim">
        {title}
      </h3>
      {children}
    </section>
  )
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-0.5 text-xs">
      <span className="shrink-0 text-text-dim">{label}</span>
      <span className={`break-all text-right text-text ${mono ? 'font-mono text-[11.5px]' : ''}`}>
        {value}
      </span>
    </div>
  )
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-[11.5px] leading-relaxed text-text-dim">{children}</p>
}

export type { Host }
