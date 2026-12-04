import { ArrowDown, ArrowRight, Check, Database, FileText, GitBranch, LockKeyhole, Network, ScanLine, Server, ShieldCheck, Users } from 'lucide-react'
import { motion } from 'motion/react'
import { Link } from 'react-router-dom'
import { Brand, buttonClass } from './ui'

const features = [
  {icon: ScanLine, title: 'Scoped collection', description: 'Collect from approved organizational units over certificate-validated LDAPS, or import a sanitized snapshot.'},
  {icon: GitBranch, title: 'Privilege visibility', description: 'Follow direct and nested group membership from identities to sensitive roles with supporting evidence.'},
  {icon: FileText, title: 'Assessment reporting', description: 'Compare assessment runs, track remediation and export redacted PDF and CSV reports.'},
]
const workflow = [
  ['Scope the assessment', 'Choose an approved directory scope, a sanitized import or the synthetic lab.'],
  ['Review observed evidence', 'Inspect identities, group relationships, policy deviations and collection gaps.'],
  ['Track remediation', 'Record decisions, compare subsequent runs and export a report for stakeholders.'],
]

function Topology() {
  const nodes = [
    {x: 230, y: 66, title: 'demo.test', label: 'DOMAIN', icon: Database, central: true},
    {x: 95, y: 162, title: 'DC-01', label: 'CONTROLLER', icon: Server},
    {x: 230, y: 162, title: 'Operations', label: 'ORG UNIT', icon: Network},
    {x: 365, y: 162, title: 'People', label: 'ORG UNIT', icon: Network},
    {x: 95, y: 272, title: 'ENG-PC-02', label: 'COMPUTER', icon: Server},
    {x: 230, y: 272, title: 'Domain Admins', label: 'SECURITY GROUP', icon: ShieldCheck},
    {x: 365, y: 272, title: 'Lab user', label: 'USER', icon: Users},
  ]
  const paths = [
    'M230 91 V112 H95 V137', 'M230 91 V137', 'M230 112 H365 V137',
    'M230 187 V213 H95 V247', 'M230 187 V247', 'M365 187 V247',
  ]
  return <figure className="topology" aria-label="Illustrative topology containing a domain, domain controller, organizational units, computer, security group and service account">
    <figcaption className="topology-head"><span><Network size={15}/> Directory topology</span><span className="pill cyan"><i/> ILLUSTRATIVE</span></figcaption>
    <svg className="topology-svg" viewBox="0 0 460 325" role="img" aria-label="Synthetic Active Directory relationship diagram">
      <defs><pattern id="dots" width="18" height="18" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#263a58"/></pattern></defs>
      <rect width="460" height="325" fill="url(#dots)" opacity=".64"/>
      {paths.map((d, index) => <motion.path key={d} d={d} stroke="#385d8a" strokeWidth="1.5" fill="none"
        initial={{pathLength: 0}} animate={{pathLength: 1}} transition={{duration: .65, delay: index * .065}}/>)}
      <motion.path d="M365 299 V318 H230 V299" stroke="#65dbf0" strokeDasharray="5 5" fill="none"
        initial={{opacity: 0}} animate={{opacity: 1}} transition={{delay: .6}}/>
      {nodes.map(({x, y, title, label, icon: Icon, central}, index) =>
        <motion.g key={title} transform={`translate(${x - 58} ${y - 25})`}
          initial={{opacity: 0}} animate={{opacity: 1}} transition={{delay: .08 * index}}>
          <rect width="116" height="51" rx="9" fill={central ? '#142f57' : '#101c2f'} stroke={central ? '#5b9bff' : '#2c4568'}/>
          <Icon x={10} y={15} size={16} color={central ? '#91c7ff' : '#75d4ee'}/>
          <text x="33" y="21" fill="#f0f5ff" fontSize="10.5" fontWeight="700">{title}</text>
          <text x="33" y="36" fill="#9aadc7" fontSize="6.9" letterSpacing=".36">{label}</text>
        </motion.g>)}
    </svg>
    <div className="topology-foot"><span><i/> OU containment</span><span><i/> Group membership</span><span>Synthetic directory</span></div>
  </figure>
}

export default function Landing() {
  return <div className="landing">
    <a href="#main" className="skip">Skip to content</a>
    <header className="public-header"><div className="public-inner">
      <Brand/><nav aria-label="Product"><a href="#capabilities">Capabilities</a><a href="#workflow">Workflow</a><a href="#responsible">Responsible use</a></nav>
      <div className="header-actions"><Link className={buttonClass('ghost')} to="/login">Sign In</Link><Link className={buttonClass('primary')} to="/register">Create Account <ArrowRight size={15}/></Link></div>
    </div></header>
    <main id="main">
      <section className="hero">
        <div className="public-inner hero-grid">
          <motion.div className="hero-copy" initial={{opacity: 0, y: 12}} animate={{opacity: 1, y: 0}}>
            <span className="pill cyan hero-pill"><ShieldCheck size={14}/> ACTIVE DIRECTORY SECURITY INTELLIGENCE</span>
            <h1>AD<span>Guardian</span></h1>
            <p className="tagline">Audit. Analyze. Harden. Protect.</p>
            <p className="hero-desc">See who holds privilege, trace how they got it and turn directory evidence into an assessment you can act on.</p>
            <div className="hero-actions"><Link to="/register" className={buttonClass('primary')}>Create Account <ArrowRight size={18}/></Link>
              <a href="#workflow" className={buttonClass()}>See the workflow <ArrowDown size={16}/></a></div>
            <div className="hero-meta"><span><LockKeyhole size={15}/> Read-only collection</span><span><Check size={16}/> Synthetic lab available</span></div>
          </motion.div>
          <Topology/>
        </div>
      </section>
      <section className="public-inner landing-section" id="capabilities">
        <span className="eyebrow">ASSESSMENT CAPABILITIES</span><h2>From directory evidence to clear decisions.</h2>
        <div className="feature-grid">{features.map(({icon: Icon, title, description}) =>
          <article className="panel feature" key={title}><span className="feature-icon"><Icon size={22}/></span><h3>{title}</h3><p>{description}</p></article>)}</div>
      </section>
      <section className="landing-section workflow" id="workflow"><div className="public-inner">
        <span className="eyebrow">ASSESSMENT WORKFLOW</span><h2>Scope, analyze and report.</h2>
        <div className="feature-grid">{workflow.map(([title, description], index) =>
          <article key={title} className="workflow-step"><span>0{index + 1}</span><h3>{title}</h3><p>{description}</p></article>)}</div>
        <article className="panel insight"><div><span className="pill cyan">SYNTHETIC INSIGHT PREVIEW</span>
          <h3>Disabled account retains privileged membership</h3>
          <p>A group membership link connects a disabled lab identity to Backup Operators. Review the assignment and record the decision.</p></div>
          <span className="pill high">High severity</span></article>
      </div></section>
      <section className="public-inner landing-section responsible" id="responsible">
        <span className="feature-icon"><LockKeyhole size={24}/></span><div><span className="eyebrow">RESPONSIBLE USE</span>
          <h2>Assess directories you have permission to review.</h2><p>Use the synthetic lab to explore the workflow. For live collection, obtain written authorization and use a dedicated read-only identity within the approved scope.</p></div>
        <Link className={buttonClass('primary')} to="/register">Create Account <ArrowRight size={16}/></Link>
      </section>
    </main>
    <footer className="public-footer"><div className="public-inner"><Brand compact/><p>Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></p></div></footer>
  </div>
}
