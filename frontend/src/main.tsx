import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { api, ApiError, type Auth } from './api'
import Landing from './landing'
import { ErrorBox, Loading, MotionSettings } from './ui'
import './style.css'

const AuthPage = lazy(() => import('./auth-page'))
const Workspace = lazy(() => import('./workspace'))
const client = new QueryClient({defaultOptions: {queries: {
  staleTime: 4000, retry: false, refetchOnWindowFocus: true,
}}})

function Protected() {
  const query = useQuery({queryKey: ['auth'], queryFn: () => api<Auth>('/auth/me')})
  if (query.isPending) return <Loading/>
  if (query.error instanceof ApiError && query.error.status === 401) return <Navigate to="/login" replace/>
  if (!query.data) return <div className="public-inner landing-section"><ErrorBox error={query.error}/><button className="btn" onClick={() => query.refetch()}>Retry</button></div>
  return <Workspace auth={query.data}/>
}

function App() {
  const modes = ['login', 'register', 'forgot-password', 'resend-verification', 'reset-password', 'verify-email'] as const
  return <Suspense fallback={<Loading/>}><Routes>
    <Route path="/" element={<Landing/>}/>
    {modes.map(mode => <Route key={mode} path={`/${mode}`} element={<AuthPage key={mode} mode={mode} onLogin={auth => {
      client.clear()
      client.setQueryData(['auth'], auth)
    }}/>}/>)}
    <Route path="*" element={<Protected/>}/>
  </Routes></Suspense>
}

createRoot(document.getElementById('root')!).render(
  <StrictMode><BrowserRouter><QueryClientProvider client={client}><MotionSettings><App/></MotionSettings></QueryClientProvider></BrowserRouter></StrictMode>,
)
