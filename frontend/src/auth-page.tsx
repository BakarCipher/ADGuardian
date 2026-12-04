import { ArrowLeft, ArrowRight, ShieldCheck } from 'lucide-react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { z } from 'zod'
import { api, type Auth } from './api'
import { Brand, Button, ErrorBox } from './ui'

const password = z.string().min(12, 'Use at least 12 characters').max(128)
const schema = {
  login: z.object({identity: z.string().min(1, 'Enter your username or email').max(254), password: z.string().min(1, 'Enter your password').max(128)}),
  register: z.object({full_name: z.string().trim().min(2).max(120), username: z.string().regex(/^[a-zA-Z0-9_.-]{3,40}$/, 'Use 3–40 letters, numbers, dots, underscores or dashes'),
    email: z.email(), password, confirm_password: password, terms: z.boolean().refine(v => v, 'Accept the authorized-use terms')})
    .refine(v => v.password === v.confirm_password, {path: ['confirm_password'], message: 'Passwords must match'}),
  'forgot-password': z.object({email: z.email()}),
  'resend-verification': z.object({email: z.email()}),
  'reset-password': z.object({password, confirm_password: password}).refine(v => v.password === v.confirm_password, {path: ['confirm_password'], message: 'Passwords must match'}),
  'verify-email': z.object({}),
}
type Mode = keyof typeof schema
const text: Record<Mode, [string, string, string]> = {
  login: ['Sign in to ADGuardian', 'Access your assessment workspace and directory evidence.', 'Sign In'],
  register: ['Create your account', 'Set up a workspace for authorized directory assessments.', 'Create Account'],
  'forgot-password': ['Reset your password', 'We’ll send a time-limited link to your account email.', 'Send reset link'],
  'resend-verification': ['Resend verification', 'Request a fresh link to verify your email address.', 'Send verification link'],
  'reset-password': ['Choose a new password', 'Updating your password revokes your existing sessions.', 'Update password'],
  'verify-email': ['Verify your email', 'Confirm the address linked to your ADGuardian account.', 'Verify email'],
}

type Values = {identity?: string; full_name?: string; username?: string; email?: string; password?: string; confirm_password?: string; terms?: boolean}

export default function AuthPage({mode, onLogin}: {mode: Mode; onLogin: (auth: Auth) => void}) {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const [failure, setFailure] = useState<unknown>()
  const [success, setSuccess] = useState('')
  const form = useForm<Values>({resolver: zodResolver(schema[mode]) as never, defaultValues: {terms: false}})
  const token = params.get('token')
  const tokenMissing = (mode === 'reset-password' || mode === 'verify-email') && !token
  const [title, description, action] = text[mode]
  const submit = async (values: Values) => {
    setFailure(undefined)
    try {
      if (mode === 'login') {
        onLogin(await api<Auth>('/auth/login', {method: 'POST', body: values}))
        navigate('/dashboard', {replace: true})
      } else {
        let body: unknown = values
        if (mode === 'verify-email') body = {token}
        if (mode === 'reset-password') body = {token, password: values.password}
        const result = await api<{message: string}>(`/auth/${mode}`, {method: 'POST', body})
        setSuccess(result.message)
      }
    } catch (error) { setFailure(error) }
  }
  const field = (name: keyof Values, label: string, type = 'text', autoComplete?: string) =>
    <label key={name}>{label}<input type={type} autoComplete={autoComplete} {...form.register(name)}
      aria-invalid={Boolean(form.formState.errors[name])}/>
      {form.formState.errors[name] && <span className="field-error" role="alert">{form.formState.errors[name]?.message}</span>}</label>
  return <div className="auth-layout">
    <aside className="auth-aside"><Brand compact/><div className="auth-message"><span className="feature-icon"><ShieldCheck size={27}/></span>
      <span className="eyebrow">IDENTITY SECURITY WORKSPACE</span><h2>Directory evidence.<br/>Clear decisions.</h2>
      <p>Scope assessments, trace observed privilege and record what needs attention.</p></div><span className="mono muted">BAKARCIPHER · ADGUARDIAN</span></aside>
    <main className="auth-main">
      <Link to="/" className="back"><ArrowLeft size={17}/> Product overview</Link>
      <section className="auth-card"><span className="eyebrow">ACCOUNT ACCESS</span><h1>{title}</h1><p>{description}</p>
        <ErrorBox error={failure || (tokenMissing ? 'Open the link from your email to continue.' : undefined)}/>
        {success ? <div className="stack"><p role="status" className="notice success">{success}</p><Button asChild variant="primary"><Link to="/login">Go to sign in <ArrowRight size={16}/></Link></Button></div> :
          <form className="stack" onSubmit={form.handleSubmit(submit)} noValidate>
            {mode === 'login' && field('identity', 'Username or email', 'text', 'username')}
            {mode === 'register' && <>{field('full_name', 'Full name', 'text', 'name')}{field('username', 'Username', 'text', 'username')}</>}
            {['register', 'forgot-password', 'resend-verification'].includes(mode) && field('email', 'Email', 'email', 'email')}
            {['register', 'login', 'reset-password'].includes(mode) && field('password', 'Password', 'password', mode === 'login' ? 'current-password' : 'new-password')}
            {['register', 'reset-password'].includes(mode) && field('confirm_password', 'Confirm password', 'password', 'new-password')}
            {mode === 'register' && <label className="check"><input type="checkbox" {...form.register('terms')}/>
              <span>I accept the <Link to="/#responsible">authorized-use terms</Link>.{form.formState.errors.terms && <span className="field-error">{form.formState.errors.terms.message}</span>}</span></label>}
            <Button variant="primary" disabled={form.formState.isSubmitting || tokenMissing}>
              {form.formState.isSubmitting ? 'Working…' : action}<ArrowRight size={16}/></Button>
          </form>}
        <div className="auth-links">{mode === 'login' ? <><Link to="/register">Create an account</Link><Link to="/forgot-password">Forgot password?</Link><Link to="/resend-verification">Resend verification</Link></> :
          !success && <Link to="/login">Back to sign in</Link>}</div>
      </section>
    </main>
  </div>
}
