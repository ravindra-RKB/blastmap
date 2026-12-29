import { useContext, useState } from 'react'
import { useOutletContext } from 'react-router'
import { type QueueAnswer, type QueueRow, type Wait, ago, orgPath } from './api'
import { useApi } from './hooks'
import { GitHubURL, PathView, Proof, Sev, Status } from './parts'

const words: Record<Wait['on'], string> = { author: 'author', reviewer: 'reviewer', ci: 'CI', pull: 'another pull request', merge: 'ready to merge' }
const order = Object.keys(words) as Wait['on'][]

export function Reviews() {
  const org = useOutletContext<string>()
  const { data, error, loading } = useApi<QueueAnswer>(orgPath(org, 'pulls'))
  const [on, setOn] = useState<Wait['on'] | ''>('')
  const [selected, setSelected] = useState('')
  const all = data?.pulls ?? []
  const shown = all.filter((p) => !on || p.waiting[0]?.on === on)
  return (
    <Status loading={loading} error={error}>
      <div className="title">
        <h1>Review queue</h1>
        <span className="muted">open pull requests, the largest added risk first</span>
      </div>
      <div className="filters">
        <div className="tabs" role="group" aria-label="Waiting for">
          <button type="button" aria-pressed={on === ''} onClick={() => setOn('')}>
            All {all.length}
          </button>
          {order.map((w) => (
            <button type="button" key={w} aria-pressed={on === w} onClick={() => setOn(on === w ? '' : w)}>
              {words[w]} {all.filter((p) => p.waiting[0]?.on === w).length}
            </button>
          ))}
        </div>
      </div>
      {data?.notes.map((n) => (
        <p key={n.repo + n.message} className="box warn">
          {n.repo && `${n.repo}: `}
          {n.message}
        </p>
      ))}
      {shown.length === 0 && <p className="box">{all.length === 0 ? 'There are no open pull requests in the repositories you can see.' : 'No pull request matches this filter.'}</p>}
      <ul className="findings" aria-label="Pull requests">
        {shown.map((p) => {
          const key = `${p.repo}#${p.number}`
          return (
            <li key={key}>
              <button type="button" className="finding" aria-expanded={selected === key} onClick={() => setSelected(selected === key ? '' : key)}>
                <Risk p={p} />
                <span className="what">
                  <strong>{p.title}</strong>
                  <span>{p.waiting[0] && <Waiting w={p.waiting[0]} />}</span>
                </span>
                <span className="where">
                  {key}
                  <span className="muted">
                    {p.author}, {ago(p.created_at)}
                  </span>
                </span>
              </button>
              {selected === key && <Detail p={p} />}
            </li>
          )
        })}
      </ul>
    </Status>
  )
}

function Risk({ p }: { p: QueueRow }) {
  const worst = p.risk?.added[0]
  if (worst) return <Sev value={worst.severity} score={p.risk?.score} />
  if (!p.risk) return <span className="sev sev-medium">unknown</span>
  if (p.gaps.length > 0) return <span className="sev sev-medium">not sure</span>
  return <span className="sev sev-note">{p.risk.fixed.length > 0 ? 'less risk' : 'no new risk'}</span>
}

function Waiting({ w }: { w: Wait }) {
  const who = [...w.who, ...(w.teams ?? []).map((t) => `@${t}`)]
  if (w.on === 'merge') return <>Ready to merge: {w.why}</>
  return (
    <>
      Waiting for {w.on === 'pull' ? `#${w.pull}` : words[w.on]}
      {who.length > 0 && ` (${who.join(', ')})`}: {w.why}
    </>
  )
}

function Detail({ p }: { p: QueueRow }) {
  const github = useContext(GitHubURL)
  const link = /^[\w.-]+\/[\w.-]+$/.test(p.repo) ? `${github}/${p.repo}/pull/${p.number}` : undefined
  const fork = p.head_repo.toLowerCase() !== p.repo.toLowerCase()
  return (
    <div className="detail">
      <div>
        {p.why && <p className="error">The added risk is unknown: {p.why}.</p>}
        {p.risk?.added.map((f) => (
          <section key={f.id}>
            <h3>
              {f.before > 0 ? `Gets worse, from ${f.before} to ${f.score.total}` : 'New'}: {f.title}
            </h3>
            <p>{f.message}</p>
            {f.path?.length ? <PathView start={f.entry} hops={f.path} /> : <Proof list={f.evidence} />}
          </section>
        ))}
        {(p.risk?.fixed.length ?? 0) > 0 && (
          <section>
            <h3>Fixes</h3>
            <ul>
              {p.risk?.fixed.map((f) => (
                <li key={f.id}>
                  {f.message} <Proof list={f.evidence} />
                </li>
              ))}
            </ul>
          </section>
        )}
        {p.risk && p.risk.added.length + p.risk.fixed.length === 0 && (
          <p>
            {p.changed.length === 0 ? 'It changes no workflow, action or package manifest.' : 'Its workflow and dependency changes add no attack path.'} BlastMap does not read
            the other code, so a review is still needed.
          </p>
        )}
      </div>
      <div>
        <section>
          <h3>What has to happen</h3>
          <ul>
            {p.waiting.map((w) => (
              <li key={w.on + w.why}>
                <Waiting w={w} />
              </li>
            ))}
          </ul>
        </section>
        {p.changed.length > 0 && (
          <section>
            <h3>Changed files that matter</h3>
            <ul>{p.changed.map((f) => <li key={f}><code>{f}</code></li>)}</ul>
          </section>
        )}
        {p.gaps.length > 0 && (
          <section>
            <h3>Not analyzed</h3>
            <ul>
              {p.gaps.map((g) => (
                <li key={`${g.file}${g.line}${g.message}`}>
                  {g.file && <code>{g.file}</code>} {g.message}
                </li>
              ))}
            </ul>
          </section>
        )}
        <p>
          {fork && `From the fork ${p.head_repo || 'of a deleted account'}. `}
          {link && (
            <a href={link} target="_blank" rel="noreferrer">
              Open {p.repo}#{p.number} on GitHub
            </a>
          )}
        </p>
        <p className="muted">Read {ago(p.synced_at)}. BlastMap cannot see branch protection, so it counts one approval as enough.</p>
      </div>
    </div>
  )
}
