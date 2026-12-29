import { Suspense, lazy, useCallback, useEffect } from 'react'
import { BrowserRouter, Link, NavLink, Navigate, Outlet, Route, Routes, useNavigate, useParams } from 'react-router'
import { ApiError, type Me, ago, api } from './api'
import { Findings } from './Findings'
import { Fixes } from './Fixes'
import { useApi } from './hooks'
import { GitHubURL, Status } from './parts'
import { Playground } from './Playground'
import { Repos } from './Repos'
import { Reviews } from './Reviews'

// The graph library is large, so it loads only when someone opens this page.
const Explore = lazy(() => import('./Explore').then((m) => ({ default: m.Explore })))

export function App() {
  return (
    <BrowserRouter>
      <Session />
    </BrowserRouter>
  )
}

function Session() {
  const { data: me, error, loading } = useApi<Me>('/api/me')
  if (error instanceof ApiError && error.status === 401) return <Welcome />
  if (!me)
    return (
      <main className="center">
        <Status loading={loading} error={error} />
      </main>
    )
  return (
    <GitHubURL value={me.github}>
      <Routes>
        <Route path="/" element={<Start me={me} />} />
        <Route path="/:org" element={<Org me={me} />}>
          <Route index element={<Navigate to="findings" replace />} />
          <Route path="findings" element={<Findings />} />
          <Route path="explore" element={<Explore />} />
          <Route path="reviews" element={<Reviews />} />
          <Route path="fixes" element={<Fixes />} />
          <Route path="repos" element={<Repos />} />
          <Route path="playground" element={<Playground />} />
          <Route path="*" element={<p>There is no such page.</p>} />
        </Route>
      </Routes>
    </GitHubURL>
  )
}

function Welcome() {
  return (
    <main className="center welcome">
      <img src="/icon.svg" alt="" width="56" height="56" />
      <h1>BlastMap</h1>
      <p>If one action, dependency or account is compromised, what can the attacker reach?</p>
      <a className="button primary" href="/auth/login">
        Sign in with GitHub
      </a>
      <p className="muted">You see only the organizations and repositories that you can access on GitHub.</p>
    </main>
  )
}

function Start({ me }: { me: Me }) {
  const only = me.orgs.length === 1 ? me.orgs[0] : undefined
  if (only) return <Navigate to={`/${only.login}/findings`} replace />
  return (
    <>
      <Top me={me} />
      <main>
        <h1>Organizations</h1>
        {me.orgs.length === 0 ? (
          <div className="box">
            <p>None of your organizations uses this BlastMap yet, or you have no access to their repositories.</p>
            <p className="muted">An organization owner has to install the GitHub App first.</p>
          </div>
        ) : (
          <ul className="cards">
            {me.orgs.map((o) => (
              <li key={o.login}>
                <Link to={`/${o.login}/findings`} className="card">
                  <strong>{o.login}</strong>
                  <span className="muted">
                    {o.repos} repositories you can read, {o.role}, synced {ago(o.synced_at)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </main>
    </>
  )
}

function Top({ me, org }: { me: Me; org?: string }) {
  const logout = useCallback(async () => {
    await api('/auth/logout', { method: 'POST' })
    window.location.assign('/')
  }, [])
  return (
    <header className="top">
      <Link to="/" className="brand">
        <img src="/icon.svg" alt="" width="26" height="26" /> BlastMap
      </Link>
      {org && me.orgs.length > 1 && <OrgSwitch me={me} org={org} />}
      {org && me.orgs.length === 1 && <span className="org">{org}</span>}
      {org && (
        <nav aria-label="Sections">
          <NavLink to={`/${org}/findings`}>Findings</NavLink>
          <NavLink to={`/${org}/explore`}>Explore</NavLink>
          <NavLink to={`/${org}/reviews`}>Reviews</NavLink>
          <NavLink to={`/${org}/fixes`}>Fixes</NavLink>
          <NavLink to={`/${org}/repos`}>Coverage</NavLink>
          <NavLink to={`/${org}/playground`}>Rule playground</NavLink>
        </nav>
      )}
      <span className="user">
        {me.login}{' '}
        <button type="button" onClick={() => void logout()}>
          Sign out
        </button>
      </span>
    </header>
  )
}

function OrgSwitch({ me, org }: { me: Me; org: string }) {
  const go = useNavigate()
  return (
    <select aria-label="Organization" value={org} onChange={(e) => void go(`/${e.target.value}/findings`)}>
      {me.orgs.map((o) => (
        <option key={o.login}>{o.login}</option>
      ))}
    </select>
  )
}

function Org({ me }: { me: Me }) {
  const { org = '' } = useParams()
  const known = me.orgs.find((o) => o.login.toLowerCase() === org.toLowerCase())
  useEffect(() => {
    document.title = known ? `${known.login} - BlastMap` : 'BlastMap'
  }, [known])
  if (!known)
    return (
      <>
        <Top me={me} />
        <main>
          <p className="box error" role="alert">
            This organization does not exist, or you do not have access to it on GitHub.
          </p>
        </main>
      </>
    )
  return (
    <>
      <Top me={me} org={known.login} />
      <main>
        <Suspense fallback={<Status loading error={null} />}>
          <Outlet context={known.login} />
        </Suspense>
      </main>
    </>
  )
}
