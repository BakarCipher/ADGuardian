import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { api, date, type Audit, type Auth, type Domain, type Run, type User } from './api'
import { buttonClass, ErrorBox, Loading, PageTitle } from './ui'

const roles = ['USER', 'AUDITOR', 'SECURITY_ANALYST', 'SUPER_ADMIN'] as const
const tabs = ['Staff', 'Domain approvals', 'Assessment access', 'Audit log', 'Settings'] as const
const emptyDomain = {name: '', host: '', port: 636, bind_identity: '', approved_ous: [], readers: [], timeout: 10, description: '', baseline: {}, active: true}
type Tab = typeof tabs[number]

export default function Admin({auth, runs}: {auth: Auth; runs: Run[]}) {
  const [tab, setTab] = useState<Tab>('Staff')
  const [domainId, setDomainId] = useState(0)
  const cache = useQueryClient()
  const users = useQuery({queryKey: ['admin-users'], queryFn: () => api<User[]>('/admin/users')})
  const domains = useQuery({queryKey: ['domains'], queryFn: () => api<Domain[]>('/domains'), enabled: tab === 'Domain approvals'})
  const audit = useQuery({queryKey: ['audit'], queryFn: () => api<Audit[]>('/admin/audit'), enabled: tab === 'Audit log'})
  const settings = useQuery({queryKey: ['admin-settings'], queryFn: () => api<Record<string, unknown>>('/admin/settings'), enabled: tab === 'Settings'})
  const staff = useMutation({mutationFn: ({id, role, blocked}: {id: number; role: string; blocked: boolean}) =>
    api<User>(`/admin/users/${id}`, {method: 'PATCH', csrf: auth.csrf, body: {role, blocked}}),
  onSuccess: () => {void cache.invalidateQueries({queryKey: ['admin-users']}); void cache.invalidateQueries({queryKey: ['audit']})}})
  const approve = useMutation({mutationFn: (form: FormData) => {
    const lines = (key: string) => String(form.get(key) || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    let baseline: unknown
    try { baseline = JSON.parse(String(form.get('baseline') || '{}')) } catch { throw new Error('Baseline overrides must be a JSON object.') }
    return api<Domain>('/admin/domains', {method: 'PUT', csrf: auth.csrf, body: {
      name: form.get('name'), host: form.get('host'), port: Number(form.get('port')), bind_identity: form.get('bind_identity'),
      approved_ous: lines('approved_ous'), readers: lines('readers').map(Number), timeout: Number(form.get('timeout')),
      description: form.get('description'), active: form.get('active') === 'on', baseline,
    }})
  }, onSuccess: row => {void cache.invalidateQueries({queryKey: ['domains']}); void cache.invalidateQueries({queryKey: ['audit']}); setDomainId(row.id)}})
  const grant = useMutation({mutationFn: (form: FormData) => api(`/admin/assessments/${form.get('run')}/access`, {method: 'PUT', csrf: auth.csrf,
    body: {user_id: Number(form.get('user')), allowed: form.get('mode') === 'allow'}}),
  onSuccess: () => {void cache.invalidateQueries({queryKey: ['audit']})}})
  const current = domains.data?.find(d => d.id === domainId) || emptyDomain
  const submit = (fn: (form: FormData) => void) => (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    fn(new FormData(event.currentTarget))
  }
  return <>
    <PageTitle eyebrow="ACCESS GOVERNANCE" title="Admin Panel" description="Manage staff, approve collection scopes and review workspace audit events."/>
    <div className="actions tabs" aria-label="Administration sections">{tabs.map(value => <button type="button" key={value} aria-pressed={tab === value}
      className={buttonClass(tab === value ? 'primary' : 'ghost')} onClick={() => setTab(value)}>{value}</button>)}</div>
    <ErrorBox error={users.error || (tab === 'Staff' ? staff.error : tab === 'Domain approvals' ? approve.error || domains.error : tab === 'Assessment access' ? grant.error : tab === 'Audit log' ? audit.error : settings.error)}/>
    {tab === 'Staff' && (users.isPending ? <Loading/> : <div className="panel table-wrap"><table><thead><tr><th>Account</th><th>State</th><th>Staff controls</th></tr></thead>
      <tbody>{users.data?.map(user => <tr key={user.id}><td><strong>{user.full_name} · #{user.id}</strong><small className="table-sub">{user.email} · {user.username}</small></td>
        <td><span className={`pill ${user.blocked ? 'failed' : user.verified ? 'completed' : 'queued'}`}>{user.blocked ? 'Blocked' : user.verified ? 'Verified' : 'Pending verification'}</span></td>
        <td>{user.id === auth.user.id ? 'Current administrator' : <form key={`${user.role}-${user.blocked}`} className="actions" onSubmit={submit(form =>
          staff.mutate({id: user.id, role: String(form.get('role')), blocked: form.get('blocked') === 'on'}))}>
          <select name="role" aria-label={`Role for ${user.username}`} defaultValue={user.role}>{roles.map(role => <option key={role}>{role}</option>)}</select>
          <label className="check"><input type="checkbox" name="blocked" defaultChecked={user.blocked}/> Block account</label>
          <button className={buttonClass()} disabled={staff.isPending}>Save</button></form>}</td></tr>)}</tbody></table></div>)}
    {tab === 'Domain approvals' && <section className="panel form-panel stack">
      <label>Approval record<select value={domainId} onChange={e => {setDomainId(Number(e.target.value)); approve.reset()}}>
        <option value={0}>New approval</option>{domains.data?.map(domain => <option value={domain.id} key={domain.id}>{domain.name}</option>)}</select></label>
      <form className="stack" key={domainId} onSubmit={submit(form => approve.mutate(form))}>
        <div className="form-grid"><label>Domain FQDN<input required name="name" defaultValue={current.name} readOnly={domainId !== 0} placeholder="adguardian.test"/></label>
          <label>Controller FQDN<input required name="host" defaultValue={current.host} placeholder="dc01.adguardian.test"/></label>
          <label>LDAPS port<input required name="port" type="number" min={1} max={65535} defaultValue={current.port}/></label>
          <label>Timeout (seconds)<input required name="timeout" type="number" min={3} max={20} defaultValue={current.timeout}/></label></div>
        <label>Read-only bind identity<input required name="bind_identity" defaultValue={current.bind_identity} placeholder="reader@adguardian.test"/></label>
        <label>Approved OU DNs <small>One per line</small><textarea required name="approved_ous" defaultValue={current.approved_ous.join('\n')} rows={3} placeholder="OU=Assessment,DC=adguardian,DC=test"/></label>
        <label>Granted account IDs <small>One per line</small><textarea name="readers" defaultValue={current.readers.join('\n')} rows={2}/></label>
        <label>Purpose and authorization reference<textarea name="description" defaultValue={current.description} rows={2}/></label>
        <label>Baseline overrides (JSON)<textarea name="baseline" className="mono" rows={3} defaultValue={JSON.stringify(current.baseline, null, 2)}/></label>
        <label className="check"><input name="active" type="checkbox" defaultChecked={current.active}/> Enable approved collection</label>
        {approve.isSuccess && <p className="notice success" role="status">Domain approval saved.</p>}
        <button className={buttonClass('primary')} disabled={approve.isPending}>Save approval</button>
      </form>
    </section>}
    {tab === 'Assessment access' && <form className="panel form-panel stack" onSubmit={submit(form => grant.mutate(form))}>
      <h2>Grant or revoke evidence access</h2>
      <label>Assessment<select name="run" required defaultValue=""><option value="">Select assessment</option>{runs.map(run => <option key={run.id} value={run.id}>#{run.id} · {run.domain}</option>)}</select></label>
      <label>Account<select name="user" required defaultValue=""><option value="">Select account</option>{users.data?.map(user => <option key={user.id} value={user.id}>{user.username} · {user.role}</option>)}</select></label>
      <label>Action<select name="mode"><option value="allow">Grant access</option><option value="revoke">Revoke access</option></select></label>
      {grant.isSuccess && <p className="notice success" role="status">Access updated.</p>}
      <button className={buttonClass('primary')} disabled={grant.isPending}>Apply access change</button>
    </form>}
    {tab === 'Audit log' && (audit.isPending ? <Loading/> : <div className="panel table-wrap"><table><thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Target</th></tr></thead>
      <tbody>{audit.data?.map(event => <tr key={event.id}><td>{date(event.timestamp)}</td><td className="mono">{event.action}</td><td>{event.actor_id ?? 'System'}</td><td>{event.target || '—'}</td></tr>)}</tbody></table></div>)}
    {tab === 'Settings' && (settings.isPending ? <Loading/> : <section className="panel form-panel stack"><h2>Deployment configuration</h2>
      <dl className="details">{Object.entries(settings.data || {}).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt>
        <dd className="mono">{typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value)}</dd></div>)}</dl></section>)}
  </>
}
