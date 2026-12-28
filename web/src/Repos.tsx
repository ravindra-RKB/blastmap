import { useState } from 'react'
import { useOutletContext } from 'react-router'
import { type Gap, type RepoInfo, ago, orgPath } from './api'
import { useApi } from './hooks'
import { Status } from './parts'

export function Repos() {
  const org = useOutletContext<string>()
  const { data, error, loading } = useApi<{ repos: RepoInfo[]; gaps: Gap[] | null; synced_at: string | null }>(orgPath(org, 'repos'))
  const [text, setText] = useState('')
  const list = data?.repos.filter((r) => r.name.toLowerCase().includes(text.toLowerCase())) ?? []
  return (
    <Status loading={loading} error={error}>
      <div className="title">
        <h1>Coverage</h1>
        <span className="muted">organization settings synced {ago(data?.synced_at)}</span>
      </div>
      <p>What BlastMap read, and what it could not analyze. Nothing is skipped silently.</p>
      {(data?.gaps?.length ?? 0) > 0 && (
        <section className="box warn">
          <h2>Organization</h2>
          <Gaps list={data?.gaps ?? []} />
        </section>
      )}
      <input type="search" aria-label="Filter repositories" placeholder="Filter repositories" value={text} onChange={(e) => setText(e.target.value)} />
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Repository</th>
              <th>Synced</th>
              <th>Workflows</th>
              <th>Jobs</th>
              <th>Not analyzed</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.name}>
                <td>
                  <strong>{r.name}</strong> <span className="muted">{[r.private && 'private', r.archived && 'archived'].filter(Boolean).join(', ')}</span>
                  <br />
                  <code>{r.commit.slice(0, 7)}</code>
                </td>
                <td>{ago(r.synced_at)}</td>
                <td>{r.stats.workflows ?? 0}</td>
                <td>{r.stats.jobs ?? 0}</td>
                <td>{r.gaps?.length ? <Gaps list={r.gaps} /> : 'nothing'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Status>
  )
}

function Gaps({ list }: { list: Gap[] }) {
  return (
    <ul className="gaps">
      {list.map((g, i) => (
        // Two gaps can have the same text, and the list never changes in place.
        // oxlint-disable-next-line react/no-array-index-key
        <li key={i}>
          {g.file && (
            <code>
              {g.file}
              {g.line ? `:${g.line}` : ''}
            </code>
          )}{' '}
          {g.message}
        </li>
      ))}
    </ul>
  )
}
