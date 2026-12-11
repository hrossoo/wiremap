// Shapes returned by the engine. These mirror engine/src/model.rs.

export type Role =
  | 'gateway'
  | 'router'
  | 'dns-server'
  | 'dhcp-server'
  | 'server'
  | 'client'
  | 'switch'
  | 'external'
  | 'broadcast'

export type NameSource =
  | 'dns'
  | 'dhcp'
  | 'mdns'
  | 'nbns'
  | 'lldp'
  | 'cdp'
  | 'tls'
  | 'http'
  | 'config'

export type DeviceType =
  | 'gateway'
  | 'router'
  | 'switch'
  | 'firewall'
  | 'access-point'
  | 'server'
  | 'nas'
  | 'printer'
  | 'camera'
  | 'phone'
  | 'voip-phone'
  | 'laptop'
  | 'workstation'
  | 'media-device'
  | 'game-console'
  | 'iot'
  | 'virtual-machine'
  | 'internet'
  | 'unknown'

export type Severity = 'info' | 'low' | 'medium' | 'high'

export interface HostName {
  name: string
  source: NameSource
}

export interface Place {
  country: string | null
  country_code: string | null
  city: string | null
  latitude: number | null
  longitude: number | null
  asn: number | null
  organisation: string | null
}

export interface GeoStatus {
  available: boolean
  city: boolean
  asn: boolean
  attribution: string
  directory: string | null
}

export interface ConfigFormat {
  format: string
  label: string
}

export type ZoneKind =
  | 'wan'
  | 'lan'
  | 'soho'
  | 'guest'
  | 'io-t'
  | 'dmz'
  | 'vpn'
  | 'link-local'
  | 'internet'
  | 'region'
  | 'multicast'

export interface Zone {
  id: string
  kind: ZoneKind
  label: string
  reason: string
  parent: string | null
  host_ids: string[]
  subnets: string[]
  bytes: number
  packets: number
  country: string | null
  country_code: string | null
}

export interface ProtocolGroup {
  id: string
  label: string
  note: string
  filter: string
  apps: string[]
  bytes: number
  packets: number
  flows: number
  encrypted: boolean
}

export interface Host {
  id: string
  mac: string | null
  vendor: string | null
  ips: string[]
  names: HostName[]
  label: string
  roles: Role[]
  vlans: number[]
  subnet: string | null
  domain?: string | null
  zone?: string | null
  on_link: boolean
  external: boolean
  first_seen: number
  last_seen: number
  packets: number
  bytes: number
  bytes_sent: number
  bytes_received: number
  listening_ports: number[]
  ttl_hint: number | null
  hops: number | null
  os_hint: string | null
  dhcp_vendor?: string | null
  device_type: DeviceType
  device_type_reason?: string | null
  user_agents: string[]
  place?: Place | null
  sources: string[]
}

export interface Subnet {
  id: string
  cidr: string
  vlan: number | null
  host_ids: string[]
  from_dhcp: boolean
}

export interface Flow {
  id: string
  a: string
  b: string
  a_ip: string | null
  b_ip: string | null
  a_port: number | null
  b_port: number | null
  transport: string
  app: string
  packets_ab: number
  packets_ba: number
  bytes_ab: number
  bytes_ba: number
  first_seen: number
  last_seen: number
  tcp_stream: number | null
  syn: boolean
  syn_ack: boolean
  reset: boolean
  retransmissions: number
  sources: string[]
}

export interface Link {
  id: string
  a: string
  b: string
  packets: number
  bytes: number
  bytes_ab: number
  bytes_ba: number
  apps: string[]
  first_seen: number
  last_seen: number
  flow_count: number
  path: string[]
}

export interface Series {
  key: string
  points: [number, number][]
}

export interface Timeline {
  start: number
  bucket_secs: number
  buckets: number
  by_app: Series[]
  by_link: Series[]
  total: [number, number][]
}

export interface Credential {
  id: string
  protocol: string
  from: string
  to: string
  username: string | null
  secret_len: number
  secret_masked: string
  frame: number
  source: string
  at: number
}

export interface Flag {
  id: string
  rule: string
  title: string
  severity: Severity
  detail: string
  hosts: string[]
  /// Whether `frames` holds packet frame numbers or lines in a config file. Both are
  /// small integers, so without this a config rule citing line 42 was shown as evidence
  /// on packet 42.
  evidence: 'frames' | 'config_lines'
  /// Each number with the file it counts in. Frame numbers start again at 1 in every
  /// capture, so a number alone names a different packet in each.
  frames: FrameRef[]
  /// The one file this finding is about, or null when it draws on more than one.
  source: string | null
}

export interface FrameRef {
  source: string
  number: number
}

export interface Stats {
  packets: number
  bytes: number
  hosts: number
  local_hosts: number
  external_hosts: number
  flows: number
  links: number
  duration_secs: number
  by_app: [string, number][]
  /// Packets per protocol, in the same order. Absent in a model stored by an older
  /// version of the engine.
  by_app_packets?: [string, number][]
  dns_queries: number
  dns_failures: number
}

export interface Truncation {
  flows_shown: number
  flows_total: number
  link_series_shown: number
  link_series_total: number
}

export interface Model {
  hosts: Host[]
  subnets: Subnet[]
  flows: Flow[]
  links: Link[]
  timeline: Timeline
  credentials: Credential[]
  flags: Flag[]
  stats: Stats
  start: number
  end: number
  gateway: string | null
  truncated?: Truncation | null
  devices?: unknown[]
  zones: Zone[]
  protocols: ProtocolGroup[]
  sources: string[]
}

export type Direction = 'out' | 'in' | 'internal' | 'unknown'

export interface Transfer {
  id: string
  protocol: string
  operation: string
  direction: Direction
  name: string
  detail: string
  content_type: string | null
  bytes: number | null
  size_from_header: boolean
  frame: number
  at: number
  stream: number | null
  from: string
  to: string
  from_host: string | null
  to_host: string | null
  source: string
  file: string | null
  sha256: string | null
  sniffed: string | null
  notable: string | null
}

export interface ObjectReport {
  transfers: Transfer[]
  extracted: number
  bytes_extracted: number
  unmatched: number
  extraction_skipped: boolean
  note: string
  truncated: boolean
}

export interface DetailNode {
  text: string
  redacted: boolean
  children: DetailNode[]
}

export interface ByteBlock {
  label: string
  lines: string[]
}

export interface PacketDetail {
  frame: number
  tree: DetailNode[]
  protocols: string[]
  bytes: ByteBlock[] | null
  /// The bytes were asked for and held back: they carry the credential this packet's tree
  /// is hiding. Revealing it brings them back.
  bytes_withheld?: boolean
  redactions: number
}

export type SourceKind = 'capture' | 'live-capture' | 'config'

export interface Source {
  id: string
  kind: SourceKind
  file: string
  origin: string | null
  added: string
  bytes_on_disk: number
  packets: number | null
  duration_secs: number | null
  first_packet: number | null
  interface: string | null
  format: string | null
  error: string | null
}

export interface SessionMeta {
  id: string
  name: string
  notes: string
  created: string
  updated: string
  sources: Source[]
}

export interface SessionSummary extends SessionMeta {
  hosts: number
  packets: number
  bytes: number
  flags: number
  has_model: boolean
}

export interface Interface {
  name: string
  description: string | null
  addresses: string[]
  loopback: boolean
}

export interface ToolStatus {
  tshark: string | null
  dumpcap: string | null
  version: string | null
  can_capture: boolean
  capture_hint: string | null
}

export interface CaptureStatus {
  running: boolean
  session: string
  source: string
  interface: string
  packets: number
  bytes_on_disk: number
  started: string
  stopping: boolean
  error: string | null
}

export interface PacketRow {
  frame: number
  time: number
  source: string
  destination: string
  protocol: string
  length: number
  info: string
  stream: number | null
}

export interface Overlap {
  score: number
  shared_macs: number
  shared_subnets: string[]
  same_gateway: boolean
  time_overlap_secs: number
  reasons: string[]
}

export type EngineEvent =
  | { type: 'build-progress'; session: string; source: string; packets: number; total: number | null }
  | { type: 'model-changed'; session: string }
  | { type: 'capture'; status: CaptureStatus }
  | { type: 'sessions-changed' }
