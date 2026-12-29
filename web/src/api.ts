// Types and calls for the BlastMap API.

export type Confidence = 'confirmed' | 'inferred'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'note'

export interface Evidence {
  repo?: string
  file?: string
  line?: number
  commit?: string
  api?: string
}

export interface NodeRef {
  key: string
  kind: string
  name: string
}

export interface GraphNode extends NodeRef {
  repo?: string
}

export interface Edge {
  id: string
  kind: string
  src: string
  dst: string
  confidence: Confidence
  reason?: string
  evidence: Evidence[]
  first_seen?: string
  last_seen?: string
}

export interface Hop {
  edge: string
  to: NodeRef
  how: string
  confidence: Confidence
  reason?: string
  evidence: Evidence[] | null
}

export interface Finding {
  id: string
  rule: string
  title: string
  help: string
  severity: Severity
  confidence: Confidence
  message: string
  reason?: string
  repo: string
  evidence: Evidence[]
  entry: NodeRef
  score: { total: number; ease: number; sensitivity: number; confidence_factor: number; why: string[] | null }
  path?: Hop[]
  targets?: (NodeRef & { detail: string; sensitivity: number; confidence: Confidence; distance: number })[]
  scopes?: string[]
  ignored?: { reason: string; expires: string; by?: string; id?: number }
  covered_by?: string
  can_ignore?: boolean
}

export interface OrgInfo {
  login: string
  role: string
  repos: number
  synced_at: string | null
}

export interface Me {
  login: string
  orgs: OrgInfo[]
  github: string
}

export interface Picture {
  nodes: GraphNode[]
  edges: Edge[]
  total: number
}

export interface Reached extends NodeRef {
  level: string
  distance: number
  confidence: Confidence
  path: Hop[]
}

export interface ReachAnswer {
  start: NodeRef
  reached: Reached[]
  limit: string
  picture: Picture
}

export interface WhoAnswer {
  target: NodeRef
  by: (NodeRef & { distance: number })[]
  limit: string
  picture: Picture
}

export interface PathAnswer {
  start: NodeRef
  path: Reached
}

export interface Gap {
  repo?: string
  file?: string
  line?: number
  message: string
}

export interface RepoInfo {
  name: string
  private: boolean
  archived: boolean
  commit: string
  synced_at: string | null
  stats: { workflows?: number; jobs?: number; steps?: number }
  gaps: Gap[] | null
}

export interface Rule {
  id: string
  title: string
  description: string
  source: string
}

export interface PlayResult {
  findings: Finding[]
  error?: string
  truncated?: boolean
  ms: number
}

export interface FixEdit {
  kind: 'pin' | 'permissions'
  file: string
  line: number
  before: string
  after: string
  note: string
}

export interface FixPreview {
  repo: string
  branch: string
  base: string
  hash: string
  title: string
  body: string
  edits: FixEdit[]
  skipped: { file: string; line: number; what: string; reason: string }[]
  gaps: Gap[]
  diff: string
}

export interface FixList {
  enabled: boolean
  repos: string[]
  pulls: { repo: string; number: number; edits: number; approved_by: string; created_at: string }[]
}

export interface Wait {
  on: 'author' | 'reviewer' | 'ci' | 'pull' | 'merge'
  who: string[]
  teams?: string[]
  pull?: number
  why: string
}

export interface QueueRow {
  repo: string
  number: number
  title: string
  author: string
  head_repo: string
  created_at: string
  synced_at: string
  changed: string[]
  gaps: Gap[]
  waiting: Wait[]
  risk: { score: number; added: (Finding & { before: number })[]; fixed: Finding[] } | null
  why?: string
}

export interface QueueAnswer {
  pulls: QueueRow[]
  notes: { repo: string; message: string }[]
}

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, options: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const init: RequestInit = { method: options.method ?? 'GET', signal: options.signal ?? null }
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body)
    init.headers = { 'Content-Type': 'application/json' }
  }
  const r = await fetch(path, init)
  if (r.status === 204) return undefined as T
  const data: unknown = await r.json().catch(() => null)
  if (!r.ok) {
    const text = data && typeof data === 'object' && 'error' in data ? String(data.error) : `The server answered with status ${r.status}.`
    throw new ApiError(r.status, text)
  }
  return data as T
}

export const orgPath = (org: string, rest: string) => `/api/orgs/${encodeURIComponent(org)}/${rest}`

// evidenceLink points at the exact line on GitHub. Names come from repositories,
// so every part is encoded and the host is always the configured one.
export function evidenceLink(github: string, e: Evidence): string | null {
  if (!e.repo || !e.file || !/^[\w.-]+\/[\w.-]+$/.test(e.repo)) return null
  const file = e.file.split('/').map(encodeURIComponent).join('/')
  return `${github}/${e.repo}/blob/${encodeURIComponent(e.commit || 'HEAD')}/${file}${e.line ? `#L${e.line}` : ''}`
}

export function evidenceText(e: Evidence): string {
  if (e.api) return e.api
  return `${e.repo ? `${e.repo} ` : ''}${e.file ?? ''}${e.line ? `:${e.line}` : ''}`
}

export const kindName = (kind: string) => kind.replaceAll('_', ' ')

const unit: [Intl.RelativeTimeFormatUnit, number][] = [
  ['day', 86400],
  ['hour', 3600],
  ['minute', 60],
]

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return 'never'
  const seconds = Math.round((now - new Date(iso).getTime()) / 1000)
  for (const [u, n] of unit) {
    if (seconds >= n) return new Intl.RelativeTimeFormat('en').format(-Math.floor(seconds / n), u)
  }
  return 'just now'
}
