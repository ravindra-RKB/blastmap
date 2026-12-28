import { type SyntheticEvent, useMemo, useState } from 'react'
import { Link, useOutletContext, useSearchParams } from 'react-router'
import { type Finding, type Severity, ago, api, orgPath } from './api'
import { useApi } from './hooks'
import { Conf, PathView, Proof, Sev, Status } from './parts'

const order: Severity[] = ['critical', 'high', 'medium', 'low', 'note']

const fixable = new Set(['unpinned-action', 'secret-exposed-to-unpinned-action', 'excessive-permissions'])

type View = 'open' | 'ignored'

export function Findings() {
  const org = useOutletContext<string>()
  const { data, error, loading, reload } = useApi<{ findings: Finding[]; warnings: string[]; synced_at: string | null }>(orgPath(org, 'findings'))
  const [params, setParams] = useSearchParams()
  const [view, setView] = useState<View>('open')
  const [severity, setSeverity] = useState<Severity | ''>('')
  const [text, setText] = useState('')
  const all = useMemo(() => data?.findings ?? [], [data])
  const selected = params.get('id')

  const groups = useMemo(() => {
    const open = all.filter((f) => !f.ignored && !f.covered_by)
    return { open, ignored: all.filter((f) => f.ignored) }
  }, [all])
  const shown = groups[view].filter(
    (f) =>
      (!severity || f.severity === severity) &&
      `${f.repo} ${f.rule} ${f.message} ${f.entry.name} ${f.evidence[0]?.file ?? ''}`.toLowerCase().includes(text.toLowerCase()),
  )

  return (
    <Status loading={loading} error={error}>
      <div className="title">
        <h1>Findings</h1>
        <span className="muted">synced {ago(data?.synced_at)}</span>
      </div>
      <div className="filters">
        <div className="tabs" role="group" aria-label="Severity">
          <button type="button" aria-pressed={severity === ''} onClick={() => setSeverity('')}>
            All {groups[view].length}
          </button>
          {order.map((s) => (
            <button type="button" key={s} aria-pressed={severity === s} className={`sev-${s}`} onClick={() => setSeverity(severity === s ? '' : s)}>
              {s} {groups[view].filter((f) => f.severity === s).length}
            </button>
          ))}
        </div>
        <input type="search" placeholder="Filter by repository, rule or text" aria-label="Filter" value={text} onChange={(e) => setText(e.target.value)} />
        <label>
          <input type="checkbox" checked={view === 'ignored'} onChange={(e) => setView(e.target.checked ? 'ignored' : 'open')} /> Show ignored (
          {groups.ignored.length})
        </label>
      </div>
      {data?.warnings.map((w) => (
        <p key={w} className="box warn">
          {w}
        </p>
      ))}
      {shown.length === 0 && (
        <p className="box">
          {all.length === 0
            ? 'No findings in the repositories you can see. The Coverage page lists what could not be analyzed.'
            : 'No finding matches these filters.'}
        </p>
      )}
      <ul className="findings">
        {shown.map((f) => (
          <li key={f.id}>
            <button
              type="button"
              className="finding"
              aria-expanded={selected === f.id}
              onClick={() => setParams(selected === f.id ? {} : { id: f.id }, { replace: true })}
            >
              <Sev value={f.severity} score={f.score.total} />
              <span className="what">
                <strong>{f.title}</strong>
                <span>{f.message}</span>
              </span>
              <span className="where">
                {f.repo}
                <Conf value={f.confidence} />
              </span>
            </button>
            {selected === f.id && <Detail org={org} f={f} changed={reload} />}
          </li>
        ))}
      </ul>
    </Status>
  )
}

function Detail({ org, f, changed }: { org: string; f: Finding; changed: () => void }) {
  const more = (f.targets ?? []).filter((t) => !f.path?.some((h) => h.to.key === t.key))
  return (
    <div className="detail">
      <div>
        {f.path?.length ? <PathView start={f.entry} hops={f.path} /> : <Proof list={f.evidence} />}
        {more.length > 0 && (
          <p>
            Also reachable: {more.slice(0, 8).map((t) => t.name).join(', ')}
            {more.length > 8 && ` and ${more.length - 8} more`}
          </p>
        )}
        <p>
          <Link to={`/${org}/explore?node=${encodeURIComponent(f.entry.key)}&mode=reach`}>Show everything that {f.entry.name} can reach</Link>
        </p>
      </div>
      <div>
        {(f.score.why?.length ?? 0) > 0 && (
          <section>
            <h3>Why the score is {f.score.total}</h3>
            <ul>{f.score.why?.map((w) => <li key={w}>{w}</li>)}</ul>
          </section>
        )}
        {f.help && (
          <section>
            <h3>How to fix it</h3>
            <p>{f.help}</p>
            {f.can_ignore && fixable.has(f.rule) && (
              <p>
                <Link to={`/${org}/fixes?repo=${encodeURIComponent(f.repo)}`}>Prepare a fix for {f.repo}</Link>
              </p>
            )}
          </section>
        )}
        <section>
          <h3>{f.ignored ? 'Ignored' : 'Ignore'}</h3>
          <IgnoreBox org={org} f={f} changed={changed} />
        </section>
        <p className="muted">
          Rule <code>{f.rule}</code>, finding <code>{f.id}</code>
        </p>
      </div>
    </div>
  )
}

const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10)

function IgnoreBox({ org, f, changed }: { org: string; f: Finding; changed: () => void }) {
  const [reason, setReason] = useState('')
  const [expires, setExpires] = useState(inDays(90))
  const [error, setError] = useState('')
  const send = async (run: () => Promise<unknown>) => {
    setError('')
    try {
      await run()
      changed()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }
  if (f.ignored) {
    const { reason: why, expires: until, by, id } = f.ignored
    return (
      <>
        <p>
          {why} (until {until}, {by ? `by ${by}` : 'from .blastmap.yml'})
        </p>
        {id && f.can_ignore && (
          <button type="button" onClick={() => void send(() => api(orgPath(org, `ignores/${id}`), { method: 'DELETE' }))}>
            Stop ignoring
          </button>
        )}
        {error && <p role="alert" className="error">{error}</p>}
      </>
    )
  }
  if (!f.can_ignore) return <p className="muted">Only people who can push to {f.repo} can ignore its findings.</p>
  const submit = (e: SyntheticEvent) => {
    e.preventDefault()
    void send(() => api(orgPath(org, 'ignores'), { method: 'POST', body: { finding: f.id, reason, expires } }))
  }
  return (
    <form onSubmit={submit} className="ignore">
      <label>
        Reason
        <input required minLength={5} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why is this acceptable?" />
      </label>
      <label>
        Until
        <input required type="date" min={inDays(0)} max={inDays(365)} value={expires} onChange={(e) => setExpires(e.target.value)} />
      </label>
      <button type="submit">Ignore finding</button>
      {error && <p role="alert" className="error">{error}</p>}
    </form>
  )
}
