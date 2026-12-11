// Getting things out of Wiremap: tables as CSV, the model as JSON, the map as a picture,
// and the packets behind a selection as a smaller capture file.

import type { Model } from './types'

function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  // Give the browser a moment to start the download before the blob goes away.
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/// Quotes a CSV field. A leading =, +, - or @ is prefixed with a quote so a spreadsheet
/// treats it as text: a device description is data, never a formula to evaluate.
function csvField(value: unknown): string {
  let s = value === null || value === undefined ? '' : String(value)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  if (/[",\n\r]/.test(s)) s = `"${s.replace(/"/g, '""')}"`
  return s
}

export function toCsv(rows: Record<string, unknown>[], columns?: string[]): string {
  if (rows.length === 0) return ''
  const cols = columns ?? Object.keys(rows[0])
  const head = cols.map(csvField).join(',')
  const body = rows.map((r) => cols.map((c) => csvField(r[c])).join(',')).join('\n')
  // A BOM so spreadsheets open non-ASCII names correctly.
  return `﻿${head}\n${body}\n`
}

function slug(s: string): string {
  return (
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'wiremap'
  )
}

export function exportInventory(model: Model, sessionName: string, external: boolean) {
  const rows = model.hosts
    .filter((h) => h.external === external)
    .map((h) => ({
      label: h.label,
      addresses: h.ips.join(' '),
      mac: h.mac ?? '',
      vendor: h.vendor ?? '',
      names: h.names.map((n) => `${n.name} (${n.source})`).join('; '),
      roles: h.roles.join(' '),
      subnet: h.subnet ?? '',
      vlans: h.vlans.join(' '),
      listening_ports: h.listening_ports.join(' '),
      packets: h.packets,
      bytes: h.bytes,
      bytes_sent: h.bytes_sent,
      bytes_received: h.bytes_received,
      hops: h.hops ?? '',
      os_hint: h.os_hint ?? '',
      first_seen_offset_s: (h.first_seen - model.start).toFixed(3),
      last_seen_offset_s: (h.last_seen - model.start).toFixed(3),
    }))
  download(
    new Blob([toCsv(rows)], { type: 'text/csv;charset=utf-8' }),
    `${slug(sessionName)}-${external ? 'internet-hosts' : 'inventory'}.csv`,
  )
}

export function exportFlows(model: Model, sessionName: string) {
  const label = (id: string) => model.hosts.find((h) => h.id === id)?.label ?? id
  const rows = model.flows.map((f) => ({
    protocol: f.app,
    transport: f.transport,
    from: label(f.a),
    from_address: f.a_ip ?? '',
    from_port: f.a_port ?? '',
    to: label(f.b),
    to_address: f.b_ip ?? '',
    to_port: f.b_port ?? '',
    packets: f.packets_ab + f.packets_ba,
    bytes: f.bytes_ab + f.bytes_ba,
    bytes_forward: f.bytes_ab,
    bytes_back: f.bytes_ba,
    handshake: !f.syn ? '' : f.reset && !f.syn_ack ? 'refused' : f.syn_ack ? 'completed' : 'unanswered',
    retransmissions: f.retransmissions,
    tcp_stream: f.tcp_stream ?? '',
    first_seen_offset_s: (f.first_seen - model.start).toFixed(3),
    last_seen_offset_s: (f.last_seen - model.start).toFixed(3),
  }))
  download(
    new Blob([toCsv(rows)], { type: 'text/csv;charset=utf-8' }),
    `${slug(sessionName)}-flows.csv`,
  )
}

export function exportFindings(
  model: Model,
  sessionName: string,
  /// The session's files, so evidence reads as "monday.pcapng:15" rather than as an
  /// internal id nobody outside Wiremap can resolve.
  sources: { id: string; file: string }[] = [],
) {
  const label = (id: string) => model.hosts.find((h) => h.id === id)?.label ?? id
  const fileOf = (id: string) => sources.find((s) => s.id === id)?.file ?? id
  const rows = model.flags.map((f) => ({
    severity: f.severity,
    rule: f.rule,
    title: f.title,
    detail: f.detail,
    devices: f.hosts.map(label).join('; '),
    evidence_kind: f.evidence === 'config_lines' ? 'config lines' : 'packet frames',
    // Each number with the file it counts in, because neither means anything alone.
    evidence: f.frames.map((r) => `${fileOf(r.source)}:${r.number}`).join(' '),
  }))
  download(
    new Blob([toCsv(rows)], { type: 'text/csv;charset=utf-8' }),
    `${slug(sessionName)}-findings.csv`,
  )
}

/// The whole model, for anything Wiremap does not do itself.
///
/// Credentials are included as they are stored — protocol, account, length, frame — which
/// means no captured secret is in the file.
export function exportModel(model: Model, sessionName: string) {
  download(
    new Blob([JSON.stringify(model, null, 2)], { type: 'application/json' }),
    `${slug(sessionName)}-model.json`,
  )
}

/// The map exactly as it is on screen.
export function exportMapImage(sessionName: string) {
  const canvas = document.querySelector<HTMLCanvasElement>('main canvas')
  if (!canvas) return Promise.reject(new Error('The map is not on screen.'))
  return new Promise<void>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (!blob) {
        reject(new Error('The map could not be turned into an image.'))
        return
      }
      download(blob, `${slug(sessionName)}-map.png`)
      resolve()
    }, 'image/png')
  })
}

/// Asks the engine for the packets behind a selection, as a capture file.
export async function carveSelection(
  sessionId: string,
  sessionName: string,
  addresses: string[],
  token: string,
): Promise<number> {
  const res = await fetch(`/api/sessions/${sessionId}/carve`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-wiremap-token': token },
    body: JSON.stringify({ addresses }),
  })
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) message = body.error
    } catch {
      /* keep the status line */
    }
    throw new Error(message)
  }
  const packets = Number(res.headers.get('x-wiremap-packets') ?? '0')
  download(await res.blob(), `${slug(sessionName)}-selection.pcapng`)
  return packets
}
