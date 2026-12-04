import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Building2, Download, FileUp, FlaskConical, LockKeyhole, Plus, ScanLine } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { activeRun, api, date, profiles, type Auth, type Domain, type Profile, type Run, type RunDetail } from './api'
import { buttonClass, Empty, ErrorBox, Loading, PageTitle } from './ui'

const sources = [
  ['demo', 'Synthetic lab', 'Generate a labeled example from the built-in directory fixture.', FlaskConical],
  ['offline', 'Offline import', 'Analyze a sanitized ADGuardian JSON snapshot.', FileUp],
  ['ldaps', 'Live LDAPS', 'Read approved directory scopes with a dedicated account.', LockKeyhole],
] as const
const reportTypes = {
  executive: 'Executive Security Summary', assessment: 'Active Directory Security Assessment',
  privilege: 'Privileged Account Audit', policy: 'Password Policy Review',
  controller: 'Domain Controller Security Review', remediation: 'Remediation Progress Report',
  comparison: 'Assessment Comparison Report',
}

export function NewAssessment({auth}: {auth: Auth}) {
  const [source, setSource] = useState<Run['source']>('demo')
  const [profile, setProfile] = useState<Profile>('comprehensive')
  const [domainId, setDomainId] = useState(0)
  const [scope, setScope] = useState<string[]>([])
  const [file, setFile] = useState<File>()
  const navigate = useNavigate()
  const cache = useQueryClient()
  const domains = useQuery({queryKey: ['domains'], queryFn: () => api<Domain[]>('/domains'), enabled: source === 'ldaps'})
  const selected = domains.data?.find(domain => domain.id === domainId)
  const live = auth.user.role === 'SECURITY_ANALYST' || auth.user.role === 'SUPER_ADMIN'
  const start = useMutation({
    gcTime: 0,
    mutationFn: async (form: FormData) => {
      let snapshot: unknown
      if (source === 'offline') {
        if (!file || file.size > 10 * 1024 * 1024) throw new Error('Choose a JSON snapshot under 10 MB.')
        try { snapshot = JSON.parse(await file.text()) } catch { throw new Error('The selected file is not valid JSON.') }
      }
      const password = form.get('password')
      form.delete('password')
      return api<Run>('/assessments', {method: 'POST', csrf: auth.csrf, body: {
        source, profile, description: form.get('description'), authorized: form.get('authorized') === 'on',
        ...(source === 'ldaps' ? {domain_id: domainId, scope, password} : {}),
        ...(source === 'offline' ? {snapshot} : {}),
      }})
    },
    onSuccess: run => { void cache.invalidateQueries({queryKey: ['assessments']}); navigate(`/assessments/${run.id}`) },
  })
  return <>
    <PageTitle eyebrow="ASSESSMENT OPERATIONS" title="New Assessment" description="Select a source, define the scope and choose which checks to run."/>
    <form className="stack" onSubmit={e => {e.preventDefault(); start.mutate(new FormData(e.currentTarget))}}>
      <fieldset className="panel form-panel"><legend>01 · Evidence source</legend><div className="source-grid">
        {sources.filter(([key]) => key !== 'ldaps' || live).map(([key, title, description, Icon]) =>
          <label key={key} className={`source-option ${source === key ? 'selected' : ''}`}>
            <input type="radio" name="source" value={key} checked={source === key} onChange={() => setSource(key)}/>
            <Icon size={22}/><strong>{title}</strong><span>{description}</span></label>)}</div>
      </fieldset>
      <fieldset className="panel form-panel stack"><legend>02 · Profile and scope</legend>
        <label>Assessment profile<select value={profile} onChange={e => setProfile(e.target.value as Profile)}>
          {Object.entries(profiles).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
        <label>Description <small>Optional</small><textarea name="description" maxLength={1000} rows={3} placeholder="Purpose and context for this run"/></label>
        {source === 'demo' && <div className="notice synthetic"><FlaskConical size={17}/> Scope preview · Synthetic demo.test directory</div>}
        {source === 'offline' && <label>Sanitized snapshot<input required type="file" accept=".json,application/json" onChange={e => setFile(e.target.files?.[0])}/></label>}
        {source === 'ldaps' && <>
          <ErrorBox error={domains.error}/>
          <label>Approved domain<select required value={domainId || ''} onChange={e => {setDomainId(Number(e.target.value)); setScope([])}}>
            <option value="">Select an approved domain</option>{domains.data?.filter(domain => domain.active).map(domain =>
              <option value={domain.id} key={domain.id}>{domain.name}</option>)}</select></label>
          {selected && <div className="stack"><p className="muted">LDAPS endpoint · {selected.host}:{selected.port}<br/>Collection identity · {selected.bind_identity}</p>
            <span className="eyebrow">APPROVED ORGANIZATIONAL UNITS</span>
            {selected.approved_ous.map(ou => <label className="check mono" key={ou}><input type="checkbox" checked={scope.includes(ou)}
              onChange={e => setScope(e.target.checked ? [...scope, ou] : scope.filter(value => value !== ou))}/>{ou}</label>)}</div>}
          <label>Collection account password<input name="password" required type="password" maxLength={256} autoComplete="off"/></label>
        </>}
        {source !== 'demo' && <label className="check"><input required name="authorized" type="checkbox"/>I am authorized to assess this directory and share this evidence within the workspace.</label>}
      </fieldset>
      <ErrorBox error={start.error}/>
      <div className="actions"><button className={buttonClass('primary')} disabled={start.isPending || (source === 'ldaps' && scope.length === 0)}>
        <ScanLine size={18}/>{start.isPending ? 'Queuing assessment…' : 'Start assessment'}</button><Link className={buttonClass('ghost')} to="/assessments">Cancel</Link></div>
    </form>
  </>
}

export function RunTable({runs}: {runs: Run[]}) {
  return <div className="table-wrap panel"><table><thead><tr><th>Assessment</th><th>Profile</th><th>Source</th><th>Status</th><th>Created</th><th>Coverage</th></tr></thead>
    <tbody>{runs.map(run => <tr key={run.id}><td><Link to={`/assessments/${run.id}`}>#{run.id} · {run.domain} <ArrowRight size={14}/></Link></td>
      <td>{profiles[run.profile]}</td><td>{run.synthetic ? <span className="pill cyan">Synthetic</span> : run.source.toUpperCase()}</td>
      <td><span className={`pill ${run.status}`}>{run.status}</span></td><td>{date(run.created_at)}</td><td>{run.risk ? `${run.risk.coverage}%` : '—'}</td></tr>)}</tbody></table></div>
}

function compatible(current: Run, previous: Run) {
  return current.id !== previous.id && current.status === 'completed' && previous.status === 'completed' &&
    current.domain === previous.domain && current.source === previous.source && current.profile === previous.profile &&
    current.synthetic === previous.synthetic && [...current.scope].sort().join('\0') === [...previous.scope].sort().join('\0')
}

export function HistoryPage({runs, loading, compare = false}: {runs: Run[]; loading: boolean; compare?: boolean}) {
  const [current, setCurrent] = useState(0)
  const [previous, setPrevious] = useState(0)
  const run = runs.find(row => row.id === current)
  const changes = useQuery({queryKey: ['comparison', current, previous], enabled: !!current && !!previous,
    queryFn: () => api<Record<string, unknown>>(`/assessments/${current}/compare/${previous}`)})
  return <>
    <PageTitle eyebrow="ASSESSMENT OPERATIONS" title={compare ? 'Assessment History' : 'Assessment Manager'}
      description={compare ? 'Compare like-for-like snapshots and review changes in observed evidence.' : 'Review the status and evidence of your assessment runs.'}/>
    {compare && <section className="panel form-panel stack"><h2>Compare assessments</h2>
      <div className="form-grid">
        <label>Current run<select value={current} onChange={e => {setCurrent(Number(e.target.value)); setPrevious(0)}}>
          <option value={0}>Select current assessment</option>{runs.filter(r => r.status === 'completed').map(r =>
            <option key={r.id} value={r.id}>#{r.id} · {r.domain}</option>)}</select></label>
        <label>Previous run<select value={previous} onChange={e => setPrevious(Number(e.target.value))} disabled={!run}>
          <option value={0}>Select previous assessment</option>{run && runs.filter(r => compatible(run, r) && r.id < run.id).map(r =>
            <option key={r.id} value={r.id}>#{r.id} · {r.domain}</option>)}</select></label>
      </div>
      <ErrorBox error={changes.error}/>
      {changes.isFetching && <Loading label="Comparing evidence"/>}
      {changes.data && <div className="comparison-grid">{Object.entries(changes.data).map(([key, value]) =>
        <article key={key}><h3>{key.replaceAll('_', ' ')}</h3>{Array.isArray(value) ? value.length ?
          <ul>{value.map((item, i) => <li key={i}>{Array.isArray(item) ? item.join(' → ') : String(item)}</li>)}</ul> :
          <p>None observed</p> : <p>{typeof value === 'boolean' ? value ? 'Changed' : 'No change observed' : String(value)}</p>}</article>)}</div>}
    </section>}
    {loading ? <Loading/> : runs.length ? <RunTable runs={runs}/> : <Empty title="No assessment runs" description="Completed and in-progress assessments will appear here."/>}
  </>
}

export function AssessmentDetail({auth, onSelect}: {auth: Auth; onSelect: (id: number) => void}) {
  const {id} = useParams()
  const cache = useQueryClient()
  const query = useQuery({queryKey: ['assessment', Number(id)], queryFn: () => api<RunDetail>(`/assessments/${id}`),
    refetchInterval: query => query.state.data && activeRun(query.state.data) ? 700 : false})
  const stop = useMutation({mutationFn: () => api(`/assessments/${id}/cancel`, {method: 'POST', csrf: auth.csrf}),
    onSuccess: () => {void cache.invalidateQueries({queryKey: ['assessment', Number(id)]}); void cache.invalidateQueries({queryKey: ['assessments']})}})
  if (query.isPending) return <Loading/>
  if (!query.data) return <ErrorBox error={query.error}/>
  const run = query.data
  const last = run.events.at(-1)
  return <>
    <PageTitle eyebrow={run.synthetic ? 'SYNTHETIC ASSESSMENT' : 'ASSESSMENT OPERATIONS'} title={`Assessment #${run.id}`} description={`${run.domain} · ${profiles[run.profile]}`}
      action={<span className={`pill ${run.status}`}>{run.status}</span>}/>
    <ErrorBox error={stop.error}/>
    <section className="panel form-panel stack">
      <h2>Execution timeline</h2>
      {last && <><progress max={100} value={last.progress} aria-label="Assessment progress"/><p className="muted">{last.message}</p></>}
      <ol className="timeline">{run.events.map((event, i) =>
        <li key={i}><span>{event.message}</span><time>{date(event.timestamp)}</time></li>)}</ol>
      {run.scope.length > 0 && <><h3>Approved scope</h3><ul>{run.scope.map(ou => <li key={ou} className="mono">{ou}</li>)}</ul></>}
      {run.description && <p>{run.description}</p>}
      {activeRun(run) && auth.user.role !== 'AUDITOR' && (auth.user.id === run.owner_id || auth.user.role === 'SUPER_ADMIN') &&
        <button className={buttonClass()} onClick={() => stop.mutate()} disabled={stop.isPending}>Cancel assessment</button>}
      {run.status === 'completed' && <div className="actions"><Link className={buttonClass('primary')} onClick={() => onSelect(run.id)} to="/findings">Review findings <ArrowRight size={17}/></Link>
        <Link className={buttonClass()} to={`/reports?run=${run.id}`}>Generate report</Link></div>}
    </section>
  </>
}

export function Reports({runs}: {runs: Run[]}) {
  const [id, setId] = useState(() => Number(new URLSearchParams(location.search).get('run')))
  const [previous, setPrevious] = useState(0)
  const [report, setReport] = useState<keyof typeof reportTypes>('assessment')
  const selected = runs.find(run => run.id === id) || runs[0]
  const available = selected && (report !== 'comparison' || previous)
  const endpoint = (format: 'pdf' | 'csv') => `/api/assessments/${selected?.id}/reports/${report}.${format}${report === 'comparison' ? '?previous=' + previous : ''}`
  return <>
    <PageTitle eyebrow="DELIVERABLES" title="Reports" description="Generate redacted deliverables from a completed assessment."/>
    {runs.length ? <div className="panel form-panel stack">
      <label>Assessment<select value={selected?.id} onChange={e => {setId(Number(e.target.value)); setPrevious(0)}}>
        {runs.map(run => <option key={run.id} value={run.id}>#{run.id} · {run.domain}{run.synthetic ? ' · Synthetic' : ''}</option>)}</select></label>
      <label>Report type<select value={report} onChange={e => setReport(e.target.value as keyof typeof reportTypes)}>
        {Object.entries(reportTypes).map(([value, title]) => <option key={value} value={value}>{title}</option>)}</select></label>
      {report === 'comparison' && <label>Previous run<select value={previous} onChange={e => setPrevious(Number(e.target.value))}>
        <option value={0}>Select previous assessment</option>{selected && runs.filter(r => compatible(selected, r) && r.id < selected.id).map(r =>
          <option key={r.id} value={r.id}>#{r.id} · {r.domain}</option>)}</select></label>}
      <p className="muted">Exports omit identity names, distinguished names and free-text notes.</p>
      {available && <div className="actions"><a className={buttonClass('primary')} href={endpoint('pdf')} download><Download size={17}/> Download PDF</a>
        <a className={buttonClass()} href={endpoint('csv')} download><Download size={17}/> Download CSV</a></div>}
    </div> : <Empty title="No reports available" description="Complete an assessment to export the findings."/>}
  </>
}

export function Domains({isAdmin}: {isAdmin: boolean}) {
  const query = useQuery({queryKey: ['domains'], queryFn: () => api<Domain[]>('/domains')})
  return <>
    <PageTitle eyebrow="AUTHORIZED SOURCES" title="Domains" description="Review directory endpoints and organizational units approved for assessment."
      action={isAdmin && <Link className={buttonClass('primary')} to="/admin"><Plus size={17}/> Manage approvals</Link>}/>
    <ErrorBox error={query.error}/>
    {query.isPending ? <Loading/> : query.data?.length ? <div className="feature-grid">{query.data.map(domain =>
      <article className="panel form-panel stack" key={domain.id}><span className="feature-icon"><Building2 size={20}/></span>
        <h2>{domain.name}</h2><span className={`pill ${domain.active ? 'completed' : 'failed'}`}>{domain.active ? 'Approved' : 'Inactive'}</span>
        <p className="muted">{domain.host}:{domain.port} · {domain.timeout}s timeout</p>
        {domain.description && <p>{domain.description}</p>}
        <ul className="mono">{domain.approved_ous.map(ou => <li key={ou}>{ou}</li>)}</ul></article>)}</div> :
      <Empty title="No approved domains" description="An administrator can register an authorized lab endpoint and grant access. Synthetic and offline runs are available from New Assessment."/>}
  </>
}

export function SettingsPage({auth}: {auth: Auth}) {
  const {section} = useParams()
  const cache = useQueryClient()
  const navigate = useNavigate()
  const save = useMutation({mutationFn: (full_name: string) => api<Auth['user']>('/auth/profile', {method: 'PATCH', csrf: auth.csrf, body: {full_name}}),
    onSuccess: user => cache.setQueryData(['auth'], {...auth, user})})
  const revoke = useMutation({mutationFn: () => api('/auth/revoke', {method: 'POST', csrf: auth.csrf}),
    onSuccess: () => {cache.clear(); navigate('/login', {replace: true})}})
  const submit = (event: FormEvent<HTMLFormElement>) => {event.preventDefault(); save.mutate(String(new FormData(event.currentTarget).get('full_name')))}
  return <>
    <PageTitle eyebrow="ACCOUNT" title={section === 'security' ? 'Security settings' : 'Profile settings'} description="Manage your account details and active sessions."/>
    <div className="actions tabs"><Link className={buttonClass(section === 'profile' ? 'primary' : 'ghost')} to="/settings/profile">Profile</Link>
      <Link className={buttonClass(section === 'security' ? 'primary' : 'ghost')} to="/settings/security">Security</Link></div>
    {section === 'security' ? <div className="panel form-panel stack"><h2>Session management</h2><p className="muted">Revoking sessions signs you out of every device.</p>
      <ErrorBox error={revoke.error}/><div className="actions"><button className={buttonClass()} onClick={() => revoke.mutate()} disabled={revoke.isPending}>Revoke all sessions</button>
        <Link className={buttonClass('ghost')} to="/forgot-password">Request a password reset</Link></div></div> :
      <form className="panel form-panel stack" onSubmit={submit}>
        <label>Full name<input name="full_name" defaultValue={auth.user.full_name} required minLength={2} maxLength={120}/></label>
        <label>Username<input readOnly value={auth.user.username}/></label><label>Email<input readOnly value={auth.user.email}/></label>
        <ErrorBox error={save.error}/>{save.isSuccess && <p className="notice success" role="status">Profile saved.</p>}
        <button className={buttonClass('primary')} disabled={save.isPending}>Save profile</button>
      </form>}
  </>
}
