export interface User {
  id: number
  full_name: string
  username: string
  email: string
  role: 'SUPER_ADMIN' | 'SECURITY_ANALYST' | 'AUDITOR' | 'USER'
  verified: boolean
  blocked: boolean
}
export interface Auth { user: User; csrf: string }
export const profiles = {
  comprehensive: 'Comprehensive AD Audit',
  identity: 'Identity Audit',
  privilege: 'Privilege Review',
  policy: 'Policy Assessment',
}
export type Profile = keyof typeof profiles
export const severity = ['Critical', 'High', 'Medium', 'Low', 'Informational'] as const
export const statuses = ['Open', 'In Progress', 'Resolved', 'Accepted Risk', 'False Positive'] as const
export type FindingStatus = typeof statuses[number]
export const kinds = ['domain', 'ou', 'user', 'service', 'group', 'computer', 'controller'] as const
export type Kind = typeof kinds[number]
export const labels: Record<Kind, string> = {
  domain: 'Domain', ou: 'Organizational unit', user: 'User', service: 'Service account',
  group: 'Group', computer: 'Computer', controller: 'Domain controller',
}
export interface DirectoryNode {
  id: string; name: string; kind: Kind; username?: string; sid?: string; enabled?: boolean
  security_group?: boolean
  password_never_expires?: boolean; password_last_set?: number; last_logon?: number; expires?: number
  os?: string; os_version?: string; patch?: string; ldap_signing?: boolean; smb_signing?: boolean
  audit?: boolean; time_sync?: boolean; event_collection?: boolean
}
export interface Edge { source: string; target: string; kind: 'contains' | 'member' | 'delegated' | 'trust'; evidence: string }
export interface Snapshot {
  nodes: DirectoryNode[]; edges: Edge[]; policies: Record<string, unknown>[]
  observations: {kind: string; object: string; evidence: string}[]; limitations: string[]
}
export interface Risk {
  score: number | null; coverage: number; privileged: string[]; methodology: string
  privileged_accounts: number
  coverage_detail: Record<string, { observed: number; attempted: number }>
  baseline: Record<string, number>
}
export interface Run {
  id: number; owner_id: number; domain: string; description: string; profile: Profile
  source: 'demo' | 'offline' | 'ldaps'; scope: string[]; synthetic: boolean
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
  created_at: number; finished_at: number | null; risk: Risk | null
}
export interface Finding {
  id: number; key: string; title: string; object_id: string; category: string
  severity: typeof severity[number]; confidence: string; status: FindingStatus
  explanation: string; evidence: Record<string, unknown>; remediation: string; notes: string
  assignee: number | null
}
export interface RunDetail extends Run {
  snapshot: Snapshot | null
  findings: Finding[]
  events: {message: string; progress: number; timestamp: number}[]
}
export interface Domain {
  id: number; name: string; host: string; port: number; bind_identity: string; approved_ous: string[]
  readers: number[]; timeout: number; description: string; baseline: Record<string, number>; active: boolean
}
export interface Audit { id: number; action: string; actor_id: number | null; timestamp: number; target: string }

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, options: {method?: string; body?: unknown; csrf?: string} = {}): Promise<T> {
  const response = await fetch('/api' + path, {
    method: options.method || 'GET',
    headers: {
      ...(options.body !== undefined ? {'Content-Type': 'application/json'} : {}),
      ...(options.csrf ? {'X-CSRF-Token': options.csrf} : {}),
    },
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  })
  if (!response.ok) {
    const data = await response.json().catch(() => ({}))
    const detail = Array.isArray(data.detail)
      ? data.detail.map((error: {field: string; message: string}) => [error.field, error.message].filter(Boolean).join(' · ')).join('. ')
      : data.detail
    throw new ApiError(response.status, detail || 'The service could not complete this request.')
  }
  return response.json()
}

export function date(value?: number | null) {
  return value == null ? 'Unobserved' : new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium', timeStyle: 'short',
  }).format(value * 1000)
}

export function activeRun(run: Run) {
  return run.status === 'queued' || run.status === 'running'
}

export function downloadJson(name: string, payload: unknown) {
  const href = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], {type: 'application/json'}))
  const link = document.createElement('a')
  link.href = href
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}
