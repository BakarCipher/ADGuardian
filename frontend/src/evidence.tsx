import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, ArrowRight, Building2, CheckCircle2, CircleHelp, Fingerprint, LockKeyhole, Monitor, Plus, ShieldAlert, Users, UsersRound } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, date, labels, severity, statuses, type Auth, type DirectoryNode, type Finding, type Run, type RunDetail } from './api'
import { RunTable } from './operations'
import { buttonClass, Empty, ErrorBox, Loading, Modal, PageTitle } from './ui'

const colors = ['#ff748e', '#ff9c7e', '#ffd17a', '#59b4fc', '#8ca6c7']
const tooltip = {contentStyle: {background: '#122139', borderColor: '#2f4464', borderRadius: 8}, itemStyle: {color: '#eef5ff'}}
const display = (value: unknown) => value == null ? 'Unobserved' : typeof value === 'boolean' ? value ? 'Yes' : 'No' : Array.isArray(value) ? value.join(' → ') : String(value)

function ChartPanel({title, children, description}: {title: string; children: React.ReactNode; description: string}) {
  return <section className="panel chart-panel"><h2>{title}</h2><p className="muted">{description}</p>{children}</section>
}

function nestedMembers(run: RunDetail, group: string) {
  const groups = new Set(run.snapshot?.nodes.filter(node => node.kind === 'group').map(node => node.id))
  const members = new Map<string, string[]>()
  for (const link of run.snapshot?.edges || []) {
    if (link.kind !== 'member') continue
    const current = members.get(link.target)
    if (current) current.push(link.source)
    else members.set(link.target, [link.source])
  }
  const seen = new Set([group, ...(members.get(group) || [])])
  const queue = (members.get(group) || []).filter(id => groups.has(id) && id !== group)
  const nested: string[] = []
  for (let i = 0; i < queue.length; i++) {
    for (const id of members.get(queue[i]) || []) {
      if (seen.has(id)) continue
      seen.add(id)
      nested.push(id)
      if (groups.has(id)) queue.push(id)
    }
  }
  return nested
}

export function Dashboard({runs, current, loading, readOnly}: {runs: Run[]; current?: RunDetail; loading: boolean; readOnly: boolean}) {
  const completed = runs.filter(run => run.status === 'completed')
  const nodes = current?.snapshot?.nodes || []
  const accounts = nodes.filter(node => node.kind === 'user' || node.kind === 'service')
  const active = accounts.filter(node => node.enabled === true).length
  const inactive = accounts.filter(node => node.enabled === false).length
  const findings = current?.findings || []
  const privileged = new Set(current?.risk?.privileged)
  const totals = [
    ['Assessed domains', new Set(completed.filter(run => run.synthetic === (current?.synthetic || false)).map(run => run.domain)).size, Building2],
    ['Total users', accounts.length, Users], ['Enabled users', active, CheckCircle2],
    ['Disabled users', inactive, CircleHelp], ['Privileged accounts', accounts.filter(node => privileged.has(node.id)).length, Fingerprint],
    ['Security groups', nodes.filter(node => node.kind === 'group' && node.security_group === true).length, UsersRound],
    ['Domain computers', nodes.filter(node => node.kind === 'computer' || node.kind === 'controller').length, Monitor],
    ['High-risk findings', findings.filter(f => ['High', 'Critical'].includes(f.severity)).length, ShieldAlert],
    ['Completed assessments', completed.filter(run => run.synthetic === (current?.synthetic || false)).length, Activity],
  ] as const
  const risk = severity.map((name, index) => ({name, count: findings.filter(f => f.severity === name).length, color: colors[index]}))
  const accountData = [{name: 'Enabled', count: active}, {name: 'Disabled', count: inactive}, {name: 'Unknown', count: accounts.length - active - inactive}]
  const categories = [...new Set(findings.map(f => f.category))].map(name => ({name, count: findings.filter(f => f.category === name).length}))
  const remediation = statuses.map(name => ({name, count: findings.filter(f => f.status === name).length}))
  const history = completed.filter(run => current && run.domain === current.domain && run.source === current.source &&
    run.profile === current.profile && run.synthetic === current.synthetic &&
    [...run.scope].sort().join('\0') === [...current.scope].sort().join('\0'))
    .slice(0, 12).reverse().map(run => ({name: `#${run.id}`, coverage: run.risk?.coverage, privileged: run.risk?.privileged_accounts}))
  const cta = !readOnly && <Link to="/assessments/new" className={buttonClass('primary')}><Plus size={18}/> New Assessment</Link>
  return <>
    <PageTitle eyebrow="SECURITY OPERATIONS" title="Assessment Overview" description="Review directory coverage, privileged identities and findings from your assessments." action={cta}/>
    {loading ? <Loading/> : !current ? <div className="panel dashboard-welcome">
      <span className="feature-icon"><Activity size={25}/></span><span className="eyebrow">WORKSPACE READY</span>
      <h2>Your directory evidence starts here.</h2><p>Run a synthetic assessment, import a sanitized export, or use an approved LDAPS connection to populate your workspace.</p>{cta}
    </div> : <>
      <div className="metrics">{totals.map(([label, value, Icon]) => <article className="panel metric" key={label}>
        <span className="metric-label"><Icon size={16}/>{label}</span><strong>{value}</strong><small>{current.synthetic ? 'Synthetic data' : 'Observed evidence'}</small></article>)}</div>
      <div className="chart-grid">
        <ChartPanel title="Risk distribution" description="Findings by assigned severity">
          <div className="chart-box"><ResponsiveContainer width="100%" height="100%"><BarChart data={risk}><CartesianGrid stroke="#26374e" vertical={false}/>
            <XAxis dataKey="name" stroke="#aabbd2" fontSize={11}/><YAxis stroke="#aabbd2" allowDecimals={false} width={29}/><Tooltip {...tooltip}/>
            <Bar dataKey="count" radius={[5, 5, 0, 0]} isAnimationActive={false}>{risk.map(item => <Cell key={item.name} fill={item.color}/>)}</Bar></BarChart></ResponsiveContainer></div>
          <div className="legend">{risk.map(item => <span key={item.name}><i style={{background: item.color}}/>{item.name} {item.count}</span>)}</div>
        </ChartPanel>
        <ChartPanel title="Account status" description="Observed account state in the selected snapshot">
          <div className="chart-box"><ResponsiveContainer width="100%" height="100%"><PieChart><Tooltip {...tooltip}/>
            <Pie data={accountData} dataKey="count" nameKey="name" innerRadius="53%" outerRadius="83%" paddingAngle={4} stroke="none" isAnimationActive={false}>
              {accountData.map((item, i) => <Cell key={item.name} fill={['#5ba5ff', '#9f8dfa', '#788da9'][i]}/>)}</Pie></PieChart></ResponsiveContainer></div>
          <div className="legend">{accountData.map(item => <span key={item.name}>{item.name} {item.count}</span>)}</div>
        </ChartPanel>
        {([['Assessment coverage', 'coverage'], ['Privileged identity trends', 'privileged']] as const).map(([title, key]) =>
          <ChartPanel key={key} title={title} description="Most recent comparable snapshots">
            <div className="chart-box"><ResponsiveContainer width="100%" height="100%"><LineChart data={history}>
              <CartesianGrid stroke="#26374e" vertical={false}/><XAxis dataKey="name" stroke="#aabbd2"/><YAxis stroke="#aabbd2" width={34} allowDecimals={false}/>
              <Tooltip {...tooltip}/><Line dataKey={key} stroke="#69caff" strokeWidth={2} isAnimationActive={false}/></LineChart></ResponsiveContainer></div>
            <div className="legend">{history.map(item => <span key={item.name}>{item.name} · {item[key]}{key === 'coverage' ? '%' : ''}</span>)}</div>
          </ChartPanel>)}
        {[['Finding categories', 'Observed concerns by category', categories], ['Remediation progress', 'Current finding disposition', remediation]].map(([title, description, data]) =>
          <ChartPanel key={String(title)} title={String(title)} description={String(description)}>
            <div className="chart-box"><ResponsiveContainer width="100%" height="100%"><BarChart data={data as {name: string; count: number}[]}>
              <CartesianGrid stroke="#26374e" vertical={false}/><XAxis dataKey="name" stroke="#aabbd2" fontSize={10} interval={0}/><YAxis stroke="#aabbd2" width={29} allowDecimals={false}/>
              <Tooltip {...tooltip}/><Bar dataKey="count" fill="#5ba5ff" radius={[4, 4, 0, 0]} isAnimationActive={false}/></BarChart></ResponsiveContainer></div>
          </ChartPanel>)}
      </div>
    </>}
    {runs.length > 0 && <section className="recent"><div className="section-title"><h2>Recent assessments</h2><Link to="/assessments">View all <ArrowRight size={15}/></Link></div><RunTable runs={runs.slice(0, 6)}/></section>}
  </>
}

const viewText = {
  identity: ['Users & Identities', 'Review account metadata, status and observed privilege.'],
  group: ['Groups & Privileges', 'Inspect group SIDs, direct members and nested administrative membership.'],
  policy: ['Password Policies', 'Compare observed password settings and scope with the assessment baseline.'],
  controller: ['Domain Controllers', 'Review inventory and available host security observations.'],
  computer: ['Computer Inventory', 'Inspect the computer objects observed in the selected snapshot.'],
}

export function Inventory({run, view}: {run: RunDetail; view: keyof typeof viewText}) {
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<DirectoryNode>()
  const [title, description] = viewText[view]
  const nodes = run.snapshot?.nodes || []
  const privileged = new Set(run.risk?.privileged)
  const results = nodes.filter(node => (view === 'identity' ? ['user', 'service'].includes(node.kind) : node.kind === view)
    && [node.name, node.username, node.id].some(value => value?.toLowerCase().includes(search.toLowerCase())))
  const relationships = run.snapshot?.edges.filter(edge => edge.source === selected?.id || edge.target === selected?.id)
  const byId = new Map(nodes.map(node => [node.id, node.name]))
  const nested = selected?.kind === 'group' ? nestedMembers(run, selected.id) : []
  return <>
    <PageTitle eyebrow="DIRECTORY EVIDENCE" title={title} description={description}/>
    {view === 'policy' ? run.snapshot?.policies.length ? <div className="feature-grid">
      {run.snapshot.policies.map((policy, index) => <article className="panel form-panel" key={index}>
        <h2>{String(policy.name)}</h2><dl className="details">{Object.entries(policy).filter(([key]) => key !== 'name').map(([key, value]) =>
          <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{Array.isArray(value) && !value.length ? 'None observed' : display(value)}</dd></div>)}</dl></article>)}</div>
      : <Empty title="Password policy unobserved" description="The selected source or assessment profile did not provide password policy evidence."/> :
      <>
        <div className="toolbar"><label>Search inventory<input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search directory objects"/></label>
          <span className="muted">{results.length} observed</span></div>
        {results.length ? <div className="panel table-wrap"><table><thead><tr><th>Object</th><th>Type</th><th>{view === 'identity' ? 'Account state' : view === 'group' ? 'Direct members' : 'Operating system'}</th><th>{view === 'identity' ? 'Last logon' : view === 'group' ? 'SID' : 'OS version'}</th></tr></thead>
          <tbody>{results.slice(0, 250).map(node => <tr key={node.id}><td><button className="text-button" onClick={() => setSelected(node)}>{node.name} <ArrowRight size={14}/></button></td>
            <td>{labels[node.kind]} {privileged.has(node.id) && <span className="pill cyan">Privileged</span>}</td>
            <td>{view === 'identity' ? node.enabled == null ? 'Unobserved' : node.enabled ? 'Enabled' : 'Disabled' :
              view === 'group' ? run.snapshot?.edges.filter(edge => edge.kind === 'member' && edge.target === node.id).length : display(node.os)}</td>
            <td>{view === 'identity' ? date(node.last_logon) : display(view === 'group' ? node.sid : node.os_version)}</td></tr>)}</tbody></table>
            {results.length > 250 && <p className="muted table-note">Showing the first 250 results. Narrow the search to see other objects.</p>}</div> :
          <Empty title="No matching objects" description="Check the search terms and the assessment scope."/>}
      </>}
    {run.snapshot?.observations.length ? <details className="panel form-panel"><summary>Directory configuration observations ({run.snapshot.observations.length})</summary>
      <dl className="details">{run.snapshot.observations.map((o, i) => <div key={i}><dt>{o.kind} · {o.object}</dt><dd>{o.evidence}</dd></div>)}</dl></details> : null}
    <Limitations run={run}/>
    <Modal open={!!selected} onOpenChange={open => {if (!open) setSelected(undefined)}} title={selected?.name || 'Directory object'} description={selected ? labels[selected.kind] : ''}>
      {selected && <>
        <dl className="details">{Object.entries(selected).filter(([key]) => !['kind', 'name'].includes(key)).map(([key, value]) =>
          <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{['last_logon', 'password_last_set', 'expires'].includes(key) ? date(value as number | undefined) : display(value)}</dd></div>)}</dl>
        <h3>Observed links</h3>{relationships?.length ? <ul>{relationships.slice(0, 100).map((edge, i) =>
          <li key={i}>{byId.get(edge.source)} → {edge.kind} → {byId.get(edge.target)}</li>)}</ul> : <p className="muted">No collected links.</p>}
        {selected.kind === 'group' && <><h3>Observed nested members ({nested.length})</h3>
          {nested.length ? <ul>{nested.slice(0, 100).map(id => <li key={id}>{byId.get(id)}</li>)}</ul> : <p className="muted">No nested members observed.</p>}</>}
      </>}
    </Modal>
  </>
}

function Limitations({run}: {run: RunDetail}) {
  return <details className="panel form-panel"><summary>Collection limitations</summary>
    {run.snapshot?.limitations.length ? <ul>{run.snapshot.limitations.map((value, i) => <li key={i}>{value}</li>)}</ul> :
      <p className="muted">The source supplied no limitation statements. Coverage reflects available fields.</p>}</details>
}

export function Findings({run, auth}: {run: RunDetail; auth: Auth}) {
  const [search, setSearch] = useState('')
  const [level, setLevel] = useState('')
  const [confidence, setConfidence] = useState('')
  const [status, setStatus] = useState('')
  const [id, setId] = useState<number>()
  const selected = run.findings.find(f => f.id === id)
  const filtered = run.findings.filter(f => (!level || f.severity === level) && (!confidence || f.confidence === confidence) &&
    (!status || f.status === status) && `${f.title} ${f.object_id} ${f.category}`.toLowerCase().includes(search.toLowerCase()))
  return <>
    <PageTitle eyebrow="ANALYSIS & REMEDIATION" title="Security Findings" description="Review observed configuration, evidence, confidence and recommended actions."/>
    <div className="toolbar filters">
      <label>Search<input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Finding or affected object"/></label>
      <label>Severity<select value={level} onChange={e => setLevel(e.target.value)}><option value="">All severities</option>{severity.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Confidence<select value={confidence} onChange={e => setConfidence(e.target.value)}><option value="">All confidence levels</option><option>High</option><option>Medium</option></select></label>
      <label>Status<select value={status} onChange={e => setStatus(e.target.value)}><option value="">All statuses</option>{statuses.map(s => <option key={s}>{s}</option>)}</select></label>
    </div>
    {filtered.length ? <div className="panel table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Confidence</th><th>Status</th></tr></thead><tbody>
      {filtered.slice(0, 250).map(f => <tr key={f.id}><td><button className="text-button" onClick={() => setId(f.id)}>{f.title} <ArrowRight size={14}/></button><small className="table-sub">{f.object_id}</small></td>
        <td><span className={`pill ${f.severity.toLowerCase()}`}>{f.severity}</span></td><td>{f.confidence}</td><td>{f.status}</td></tr>)}</tbody></table>
      {filtered.length > 250 && <p className="muted table-note">Showing the first 250 findings. Use filters to narrow the results.</p>}</div> :
      <Empty title="No matching findings" description="Check the filters or review assessment coverage for missing evidence."/>}
    <Modal open={!!selected} onOpenChange={open => {if (!open) setId(undefined)}} title={selected?.title || 'Finding detail'} description={selected?.object_id || ''}>
      {selected && <FindingDetails key={selected.id} finding={selected} run={run} auth={auth}/>}
    </Modal>
  </>
}

function FindingDetails({finding, run, auth}: {finding: Finding; run: RunDetail; auth: Auth}) {
  const cache = useQueryClient()
  const history = useQuery({queryKey: ['finding-history', finding.id], queryFn: () =>
    api<{timestamp: number; actor_id: number; updated: {status: string}}[]>(`/findings/${finding.id}/history`)})
  const change = useMutation({mutationFn: (form: FormData) => api(`/findings/${finding.id}`, {method: 'PATCH', csrf: auth.csrf,
    body: {status: form.get('status'), notes: form.get('notes'), assignee: Number(form.get('assignee')) || null}}),
    onSuccess: () => {
      void cache.invalidateQueries({queryKey: ['assessment', run.id]})
      void cache.invalidateQueries({queryKey: ['finding-history', finding.id]})
    }})
  return <div className="stack"><div className="actions"><span className={`pill ${finding.severity.toLowerCase()}`}>{finding.severity}</span><span className="pill">{finding.confidence} confidence</span></div>
    <p>{finding.explanation}</p><h3>Observed evidence</h3><dl className="details">{Object.entries(finding.evidence).map(([key, value]) =>
      <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{display(value)}</dd></div>)}</dl>
    <h3>Recommended action</h3><p>{finding.remediation}</p>
    {auth.user.role !== 'AUDITOR' ? <form className="stack" onSubmit={(e: FormEvent<HTMLFormElement>) => {e.preventDefault(); change.mutate(new FormData(e.currentTarget))}}>
      <div className="form-grid"><label>Status<select name="status" defaultValue={finding.status}>{statuses.map(s => <option key={s}>{s}</option>)}</select></label>
        <label>Assignee account ID<input type="number" name="assignee" min={1} placeholder={`Owner ID: ${run.owner_id}`} defaultValue={finding.assignee || ''}/></label></div>
      <label>Remediation notes<textarea name="notes" rows={3} maxLength={2000} defaultValue={finding.notes}/></label>
      <ErrorBox error={change.error}/>{change.isSuccess && <p className="notice success" role="status">Finding updated.</p>}
      <button className={buttonClass('primary')} disabled={change.isPending}>Save finding</button>
    </form> : <p>Status · {finding.status}{finding.notes && ` · ${finding.notes}`}</p>}
    <details><summary>Change history</summary><ErrorBox error={history.error}/>{history.data?.length ? <ul>{history.data.map((entry, i) =>
      <li key={i}>{date(entry.timestamp)} · Account #{entry.actor_id} · {entry.updated.status}</li>)}</ul> : <p className="muted">No recorded changes.</p>}</details>
  </div>
}

export function RiskPage({run}: {run: RunDetail}) {
  const risk = run.risk
  return <>
    <PageTitle eyebrow="SECURITY POSTURE" title="Risk Analysis" description="Read the posture indicator together with the coverage of each assessed area."/>
    {risk && <><div className="score-grid"><article className="panel score"><LockKeyhole size={21}/><span>Posture score</span><strong>{risk.score ?? '—'}<small> / 100</small></strong></article>
      <article className="panel score"><Activity size={21}/><span>Observed coverage</span><strong>{risk.coverage}<small> %</small></strong></article></div>
      <div className="panel form-panel stack"><h2>Coverage by assessment area</h2>
        {Object.entries(risk.coverage_detail).map(([key, value]) => <div key={key}><div className="section-title"><strong className="capitalize">{key}</strong><span className="muted">{value.observed} / {value.attempted} observed</span></div>
          <progress aria-label={`${key} coverage`} value={value.observed} max={value.attempted}/></div>)}
        <h3>Methodology</h3><p className="muted">{risk.methodology}</p>
        <details><summary>Baseline thresholds</summary><dl className="details">{Object.entries(risk.baseline).map(([key, value]) =>
          <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{value}</dd></div>)}</dl></details>
      </div></>}
    <Limitations run={run}/>
  </>
}
