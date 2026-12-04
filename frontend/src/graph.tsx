import { Background, Controls, MiniMap, ReactFlow, type Edge, type Node } from '@xyflow/react'
import { Download, Network } from 'lucide-react'
import { useMemo, useState } from 'react'
import { kinds, labels, type Kind, type RunDetail } from './api'
import { buttonClass, Empty, PageTitle } from './ui'
import '@xyflow/react/dist/style.css'

const palette: Record<Kind, string> = {
  domain: '#79baff', ou: '#5dbde4', user: '#64dbd1', service: '#ffd18c',
  group: '#b5a1ff', computer: '#8ec8b5', controller: '#88a8ff',
}
const lineColor = {contains: '#527aa9', member: '#84dfe9', delegated: '#f2b46b', trust: '#bca2f9'}
const columns: Kind[][] = [['domain'], ['ou', 'controller'], ['user', 'service', 'computer'], ['group']]
const limit = 180
const xml = (value: string) => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')

function exportSvg(nodes: Node[], edges: Edge[], synthetic: boolean) {
  const height = Math.max(380, ...nodes.map(node => node.position.y + 100))
  const byId = new Map(nodes.map(node => [node.id, node]))
  const links = edges.map(edge => {
    const a = byId.get(edge.source)!.position, b = byId.get(edge.target)!.position
    return `<path d="M${a.x + 86} ${a.y + 23} L${b.x + 86} ${b.y + 23}" fill="none" stroke="${edge.style?.stroke || '#527aa9'}"/>`
  })
  const objects = nodes.map(node => `<g transform="translate(${node.position.x} ${node.position.y})"><rect width="172" height="46" rx="8" fill="#15243a" stroke="${node.style?.borderColor}"/><text x="12" y="28" fill="#f0f5ff" font-size="12">${xml(String(node.data.label))}</text></g>`)
  const text = `<svg xmlns="http://www.w3.org/2000/svg" width="1030" height="${height}" viewBox="0 0 1030 ${height}" font-family="sans-serif"><rect width="1030" height="${height}" fill="#0b1423"/><text x="26" y="32" fill="#b6d6ff" font-size="16">ADGuardian · ${synthetic ? 'SYNTHETIC TOPOLOGY' : 'CONFIDENTIAL DIRECTORY TOPOLOGY'}</text>${links.join('')}${objects.join('')}</svg>`
  const href = URL.createObjectURL(new Blob([text], {type: 'image/svg+xml'}))
  const link = document.createElement('a')
  link.href = href
  link.download = 'adguardian-topology.svg'
  link.click()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}

export default function Graph({run}: {run: RunDetail}) {
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('')
  const [relationship, setRelationship] = useState('')
  const [selected, setSelected] = useState<string>()
  const [privOnly, setPrivOnly] = useState(false)
  const snapshot = run.snapshot
  const {nodes, edges, count} = useMemo(() => {
    const privileged = new Set(run.risk?.privileged)
    const query = search.trim().toLowerCase()
    const matching = (snapshot?.nodes || []).filter(node => (!kind || node.kind === kind) &&
      (!privOnly || privileged.has(node.id)) && `${node.name} ${node.username || ''} ${node.id}`.toLowerCase().includes(query))
    const included = matching.slice(0, limit)
    const nodes: Node[] = columns.flatMap((kinds, index) => included.filter(node => kinds.includes(node.kind)).map((node, i) => ({
      id: node.id, data: {label: (privileged.has(node.id) ? '◆ ' : '') + (node.name.length > 22 ? node.name.slice(0, 21) + '…' : node.name)},
      position: {x: 28 + index * 250, y: 60 + i * 86},
      style: {background: '#15243a', color: '#f0f5ff', width: 172, minHeight: 46,
        borderColor: privileged.has(node.id) ? '#ffd18c' : palette[node.kind], borderRadius: 8},
    })))
    const visible = new Set(nodes.map(node => node.id))
    const edges: Edge[] = (snapshot?.edges || []).filter(edge => visible.has(edge.source) && visible.has(edge.target) &&
      (!relationship || edge.kind === relationship)).map(edge => ({
      ...edge, id: JSON.stringify([edge.kind, edge.source, edge.target]),
      style: {stroke: lineColor[edge.kind], strokeWidth: 1.6, strokeDasharray: edge.kind === 'contains' ? undefined : '5 4'},
    }))
    return {nodes, edges, count: matching.length}
  }, [kind, privOnly, relationship, run.risk?.privileged, search, snapshot])
  const selectedNode = snapshot?.nodes.find(node => node.id === selected && nodes.some(n => n.id === node.id))
  const names = new Map(snapshot?.nodes.map(node => [node.id, node.name]))
  return <>
    <PageTitle eyebrow="DIRECTORY INTELLIGENCE" title="Directory Relationships" description="Explore collected links and the evidence behind them."
      action={nodes.length > 0 && <button className={buttonClass()} onClick={() => exportSvg(nodes, edges, run.synthetic)}><Download size={17}/> Export SVG</button>}/>
    <div className="toolbar filters">
      <label>Search objects<input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Name, username or DN"/></label>
      <label>Object type<select value={kind} onChange={e => setKind(e.target.value)}><option value="">All types</option>
        {kinds.map(kind => <option key={kind} value={kind}>{labels[kind]}</option>)}</select></label>
      <label>Relationship<select value={relationship} onChange={e => setRelationship(e.target.value)}><option value="">All relationships</option>
        {Object.keys(lineColor).map(value => <option value={value} key={value}>{value}</option>)}</select></label>
      <label className="check"><input type="checkbox" checked={privOnly} onChange={e => setPrivOnly(e.target.checked)}/>Privileged only</label>
    </div>
    {count > limit && <p className="notice">Showing {limit} of {count} matching objects. Narrow the filters to view other objects.</p>}
    {nodes.length ? <section className="panel graph-panel" aria-label="Directory graph">
      <div className="section-title graph-header"><h2><Network size={18}/> Observed topology</h2><span className="mono muted">{nodes.length} OBJECTS / {edges.length} LINKS</span></div>
      <div className="graph-canvas"><ReactFlow key={`${run.id}/${kind}/${search}/${privOnly}`} nodes={nodes} edges={edges} fitView fitViewOptions={{maxZoom: 1}}
        colorMode="dark" nodesDraggable={false} nodesConnectable={false} onNodeClick={(_, node) => setSelected(node.id)}>
        <Background gap={20} color="#314561"/><Controls showInteractive={false}/><MiniMap nodeColor={node => String(node.style?.borderColor || '#79baff')} pannable zoomable/>
      </ReactFlow></div>
      <div className="legend graph-legend">{Object.entries(lineColor).map(([label, color]) => <span key={label}><i style={{background: color}}/>{label}</span>)}<span>◆ Observed privileged membership</span></div>
    </section> : <Empty title="No graph objects match" description="Change the filters or choose an assessment with directory inventory."/>}
    {nodes.length > 0 && <section className="panel form-panel stack"><label>Inspect graph object<select value={selectedNode?.id || ''} onChange={e => setSelected(e.target.value)}>
      <option value="">Select an object</option>{nodes.map(node => <option value={node.id} key={node.id}>{names.get(node.id)}</option>)}</select></label>
      {selectedNode && <><h2>{selectedNode.name}</h2><p className="muted">{labels[selectedNode.kind]} · {selectedNode.id}</p>
        <dl className="details">{snapshot?.edges.filter(edge => edge.source === selected || edge.target === selected).slice(0, 100).map((edge, i) =>
          <div key={i}><dt>{names.get(edge.source)} → {edge.kind} → {names.get(edge.target)}</dt><dd>{edge.evidence}</dd></div>)}</dl></>}
      <p className="muted">A relationship records an observation. Effective access depends on the full security context.</p>
    </section>}
  </>
}
