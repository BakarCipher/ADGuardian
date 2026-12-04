import * as Dialog from '@radix-ui/react-dialog'
import { CircleAlert, LoaderCircle, ShieldCheck, X } from 'lucide-react'
import { MotionConfig, motion } from 'motion/react'
import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
export { Button, buttonClass } from './components/ui/button'

export function Brand({compact = false}: {compact?: boolean}) {
  return <Link to="/" className="brand" aria-label="ADGuardian home">
    <span className="brand-mark"><ShieldCheck size={22}/></span>
    <span><small>BAKARCIPHER</small><b>AD<span>Guardian</span></b></span>
    {!compact && <span className="brand-divider"/>}
  </Link>
}

export function ErrorBox({error}: {error: unknown}) {
  if (!error) return null
  return <div role="alert" className="notice error"><CircleAlert size={17}/><span>{error instanceof Error ? error.message : String(error)}</span></div>
}

export function Loading({label = 'Loading workspace'}: {label?: string}) {
  return <div className="loading" role="status"><LoaderCircle size={20} className="spinner"/>{label}</div>
}

export function Empty({title, description, action}: {title: string; description: string; action?: ReactNode}) {
  return <div className="empty panel"><span className="empty-icon"><ShieldCheck size={25}/></span>
    <h2>{title}</h2><p>{description}</p>{action}</div>
}

export function Modal({title, description, open, onOpenChange, children}: {
  title: string; description: string; open: boolean; onOpenChange: (open: boolean) => void; children: ReactNode
}) {
  return <Dialog.Root open={open} onOpenChange={onOpenChange}>
    <Dialog.Portal>
      <Dialog.Overlay className="overlay"/>
      <Dialog.Content asChild>
        <motion.div className="modal" initial={{opacity: 0, scale: .98}} animate={{opacity: 1, scale: 1}}>
          <Dialog.Title>{title}</Dialog.Title>
          <Dialog.Description className="muted">{description}</Dialog.Description>
          <Dialog.Close className="icon-button modal-close" aria-label="Close dialog"><X size={19}/></Dialog.Close>
          {children}
        </motion.div>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>
}

export function PageTitle({eyebrow = 'WORKSPACE', title, description, action}: {
  eyebrow?: string; title: string; description: string; action?: ReactNode
}) {
  return <header className="page-title"><div><span className="eyebrow">{eyebrow}</span><h1>{title}</h1>
    <p>{description}</p></div>{action}</header>
}

export function MotionSettings({children}: {children: ReactNode}) {
  return <MotionConfig reducedMotion="user" transition={{duration: .23}}>{children}</MotionConfig>
}
