import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, ArrowUpRight, Building2, ChartPie, ClipboardList, FileText, GitBranch, History, LayoutDashboard, LockKeyhole, LogOut, Menu, Monitor, Plus, Server, Settings, ShieldAlert, ShieldCheck, Users, UsersRound, X } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { lazy, Suspense, useEffect, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { activeRun, api, ApiError, type Auth, type Run, type RunDetail } from './api'
import { Brand, buttonClass, Empty, ErrorBox, Loading } from './ui'
import { AssessmentDetail, Domains, HistoryPage, NewAssessment, Reports, SettingsPage } from './operations'
import { Dashboard, Findings, Inventory, RiskPage } from './evidence'

const Graph = lazy(() => import('./graph'))
const Admin = lazy(() => import('./admin'))
const links = [
  ['WORKSPACE', [
    ['/dashboard', 'Overview', LayoutDashboard], ['/domains', 'Domains', Building2],
    ['/assessments/new', 'New Assessment', Plus], ['/assessments', 'Assessment Manager', ClipboardList],
  ]],
  ['DIRECTORY', [
    ['/identities', 'Users & Identities', Users], ['/groups', 'Groups & Privileges', UsersRound],
    ['/password-policies', 'Password Policies', LockKeyhole], ['/controllers', 'Domain Controllers', Server],
    ['/computers', 'Computer Inventory', Monitor], ['/relationships', 'Directory Relationships', GitBranch],
  ]],
  ['ANALYSIS', [
    ['/findings', 'Security Findings', ShieldAlert], ['/risk', 'Risk Analysis', ChartPie],
    ['/history', 'Assessment History', History], ['/reports', 'Reports', FileText],
    ['/settings/profile', 'Settings', Settings],
  ]],
] as const

export default function Workspace({auth}: {auth: Auth}) {
  const [chosen, setChosen] = useState<number>()
  const [drawer, setDrawer] = useState(false)
  const location = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const list = useQuery({queryKey: ['assessments'], queryFn: () => api<Run[]>('/assessments'),
    refetchInterval: query => query.state.data?.some(activeRun) ? 850 : false})
  const completed = list.data?.filter(row => row.status === 'completed') || []
  const current = completed.find(row => row.id === chosen) || completed[0]
  const detail = useQuery({queryKey: ['assessment', current?.id], enabled: Boolean(current),
    queryFn: () => api<RunDetail>(`/assessments/${current?.id}`)})
  const logout = useMutation({mutationFn: () => api('/auth/logout', {method: 'POST', csrf: auth.csrf}),
    onSuccess: () => {queryClient.clear(); navigate('/login', {replace: true})}})
  const readOnly = auth.user.role === 'AUDITOR'
  useEffect(() => {
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') setDrawer(false) }
    window.addEventListener('keydown', escape)
    return () => window.removeEventListener('keydown', escape)
  }, [])
  const unauthenticated = [list.error, detail.error, logout.error].some(error => error instanceof ApiError && error.status === 401)
  if (unauthenticated) return <Navigate to="/login" replace/>
  const missing = <Empty title="No completed assessment" description="Select an assessment source to populate this view with evidence."
    action={!readOnly && <Link className={buttonClass('primary')} to="/assessments/new"><Plus size={17}/> New Assessment</Link>}/>
  const withEvidence = (render: (value: RunDetail) => React.ReactNode) =>
    list.isPending || (current && detail.isPending) ? <Loading label="Loading assessment evidence"/> :
      detail.error ? <ErrorBox error={detail.error}/> : detail.data ? render(detail.data) : missing
  const title = links.flatMap(([, group]) => [...group]).find(([path]) => path === location.pathname)?.[1] ||
    (location.pathname.startsWith('/admin') ? 'Administration' : 'Assessment workspace')
  return <div className="shell">
    <a href="#workspace-main" className="skip">Skip to content</a>
    {drawer && <button className="drawer-overlay" aria-label="Close navigation" onClick={() => setDrawer(false)}/>}
    <aside id="workspace-navigation" className={`sidebar ${drawer ? 'sidebar-open' : ''}`}>
      <div className="sidebar-brand"><Brand compact/><button className="icon-button mobile-only" aria-label="Close navigation" onClick={() => setDrawer(false)}><X size={21}/></button></div>
      <div className="workspace-label"><span className="workspace-glyph"><Activity size={17}/></span><div><strong>Assessment workspace</strong><small>IDENTITY SECURITY</small></div></div>
      <nav aria-label="Workspace" className="workspace-nav">
        {links.map(([group, items]) => <div className="nav-group" key={group}><span>{group}</span>
          {items.filter(([path]) => !readOnly || path !== '/assessments/new').map(([path, label, Icon]) =>
            <NavLink end={path !== '/settings/profile'} key={path} to={path} onClick={() => setDrawer(false)}>
              <Icon size={17}/>{label}</NavLink>)}</div>)}
        {auth.user.role === 'SUPER_ADMIN' && <div className="nav-group"><span>ADMINISTRATION</span><NavLink to="/admin" onClick={() => setDrawer(false)}><ShieldCheck size={17}/> Admin Panel</NavLink></div>}
      </nav>
      <div className="sidebar-footer"><span className="avatar">{auth.user.full_name.slice(0, 2).toUpperCase()}</span>
        <div><strong>{auth.user.full_name}</strong><small>{auth.user.role.replaceAll('_', ' ')}</small></div>
        <button className="icon-button" aria-label="Sign out" onClick={() => logout.mutate()} disabled={logout.isPending}><LogOut size={17}/></button></div>
    </aside>
    <div className="shell-body">
      <header className="topbar"><div className="crumb"><button className="icon-button mobile-only" aria-label="Open navigation" aria-expanded={drawer}
        aria-controls="workspace-navigation" onClick={() => setDrawer(!drawer)}><Menu size={21}/></button>
        <span className="muted desktop-only">Workspace</span><span className="desktop-only">/</span><strong>{title}</strong></div>
        <div className="topbar-actions">{completed.length > 0 && <select aria-label="Evidence snapshot" value={current?.id || ''} onChange={e => setChosen(Number(e.target.value))}>
          {completed.map(run => <option value={run.id} key={run.id}>#{run.id} · {run.domain}{run.synthetic ? ' · Synthetic' : ''}</option>)}</select>}
          <Link to="/" className="icon-button desktop-only" aria-label="Product overview"><ArrowUpRight size={18}/></Link></div>
      </header>
      <main id="workspace-main" className="workspace-main">
        <ErrorBox error={list.error || logout.error}/>
        {current?.synthetic && <div className="notice synthetic"><ShieldCheck size={17}/><span><strong>Synthetic evidence.</strong> The selected snapshot contains illustrative lab data.</span></div>}
        <AnimatePresence mode="wait" initial={false}><motion.div key={location.pathname} initial={{opacity: 0, y: 5}} animate={{opacity: 1, y: 0}} exit={{opacity: 0}} transition={{duration: .14}}>
          <Suspense fallback={<Loading/>}><Routes location={location}>
            <Route path="/dashboard" element={<Dashboard runs={list.data || []} current={detail.data} loading={list.isPending || (!!current && detail.isPending)} readOnly={readOnly}/>}/>
            <Route path="/domains" element={<Domains isAdmin={auth.user.role === 'SUPER_ADMIN'}/>}/>
            <Route path="/assessments/new" element={readOnly ? <Navigate to="/assessments" replace/> : <NewAssessment auth={auth}/>}/>
            <Route path="/assessments" element={<HistoryPage runs={list.data || []} loading={list.isPending}/>}/>
            <Route path="/history" element={<HistoryPage runs={list.data || []} loading={list.isPending} compare/>}/>
            <Route path="/assessments/:id" element={<AssessmentDetail auth={auth} onSelect={setChosen}/>}/>
            <Route path="/identities" element={withEvidence(run => <Inventory run={run} view="identity"/>)}/>
            <Route path="/groups" element={withEvidence(run => <Inventory run={run} view="group"/>)}/>
            <Route path="/password-policies" element={withEvidence(run => <Inventory run={run} view="policy"/>)}/>
            <Route path="/controllers" element={withEvidence(run => <Inventory run={run} view="controller"/>)}/>
            <Route path="/computers" element={withEvidence(run => <Inventory run={run} view="computer"/>)}/>
            <Route path="/relationships" element={withEvidence(run => <Graph run={run}/>)}/>
            <Route path="/findings" element={withEvidence(run => <Findings run={run} auth={auth}/>)}/>
            <Route path="/risk" element={withEvidence(run => <RiskPage run={run}/>)}/>
            <Route path="/reports" element={<Reports runs={completed}/>}/>
            <Route path="/settings" element={<Navigate to="/settings/profile" replace/>}/>
            <Route path="/settings/:section" element={<SettingsPage auth={auth}/>}/>
            <Route path="/admin" element={auth.user.role === 'SUPER_ADMIN' ? <Admin auth={auth} runs={list.data || []}/> : <Empty title="Restricted workspace" description="Administration requires the SUPER_ADMIN role."/>}/>
            <Route path="*" element={<Empty title="Page not found" description="Return to the assessment overview." action={<Link className={buttonClass()} to="/dashboard">Overview</Link>}/>}/>
          </Routes></Suspense>
        </motion.div></AnimatePresence>
      </main>
    </div>
  </div>
}
