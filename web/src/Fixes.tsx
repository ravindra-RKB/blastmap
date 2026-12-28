import { type ReactNode, useContext, useState } from 'react'
import { useOutletContext, useSearchParams } from 'react-router'
import { type FixList, type FixPreview, ago, api, orgPath } from './api'
import { useApi } from './hooks'
import { GitHubURL, Status } from './parts'

export function Fixes() {
  const org = useOutletContext<string>()
  const { data, error, loading, reload } = useApi<FixList>(orgPath(org, 'fixes'))
  const [params, setParams] = useSearchParams()
  const [options, setOptions] = useState({ pin: true, permissions: true, all_actions: false })
  const [preview, setPreview] = useState<FixPreview | null>(null)
  const [opened, setOpened] = useState<{ number: number; url: string } | null>(null)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const asked = params.get('repo') ?? ''
  const repo = data?.repos.includes(asked) ? asked : (data?.repos[0] ?? '')

  const send = async (run: () => Promise<void>) => {
    setBusy(true)
    setProblem('')
    try {
      await run()
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  const clear = () => {
    setPreview(null)
    setOpened(null)
    setProblem('')
  }
  const prepare = () =>
    send(async () => {
      clear()
      setPreview(await api<FixPreview>(orgPath(org, 'fixes/preview'), { method: 'POST', body: { repo, ...options } }))
    })
  // The approval names the exact change that is on the screen.
  const approve = (p: FixPreview) =>
    send(async () => {
      setOpened(await api(orgPath(org, 'fixes'), { method: 'POST', body: { repo: p.repo, ...options, base: p.base, hash: p.hash } }))
      reload()
    })
  const option = (key: keyof typeof options, label: string) => (
    <label>
      <input
        type="checkbox"
        checked={options[key]}
        onChange={(e) => {
          clear()
          setOptions({ ...options, [key]: e.target.checked })
        }}
      />{' '}
      {label}
    </label>
  )

  return (
    <Status loading={loading} error={error}>
      <div className="title">
        <h1>Fixes</h1>
      </div>
      <p>BlastMap prepares a change and shows it here. It opens a pull request only after you approve it, always from a new branch.</p>
      {data?.repos.length === 0 && <p className="box">You need push access to a repository to fix it.</p>}
      {repo && (
        <div className="row">
          <select
            aria-label="Repository"
            value={repo}
            onChange={(e) => {
              clear()
              setParams({ repo: e.target.value }, { replace: true })
            }}
          >
            {data?.repos.map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
          {option('pin', 'Pin third-party actions')}
          {option('permissions', 'Remove unused permissions')}
          {option('all_actions', 'Also pin own and GitHub actions')}
          <button type="button" className="primary" disabled={busy} onClick={() => void prepare()}>
            {busy && !preview ? 'Preparing…' : 'Show the change'}
          </button>
        </div>
      )}
      {problem && (
        <p role="alert" className="box error">
          {problem}
        </p>
      )}
      {preview && (
        <Preview p={preview}>
          {opened ? (
            <p className="box" role="status">
              Pull request{' '}
              <a href={opened.url} target="_blank" rel="noreferrer">
                {preview.repo}#{opened.number}
              </a>{' '}
              is open. Run its checks before you merge it.
            </p>
          ) : data?.enabled ? (
            <div className="approve">
              <button type="button" className="primary" disabled={busy} onClick={() => void approve(preview)}>
                {busy ? 'Opening…' : 'Approve and open pull request'}
              </button>
              <span className="muted">
                From a new branch into <code>{preview.branch}</code> of {preview.repo}
              </span>
            </div>
          ) : (
            <p className="box">Opening pull requests is not set up on this server. Apply the change by hand, or run “blastmap fix . --write”.</p>
          )}
        </Preview>
      )}
      {(data?.pulls.length ?? 0) > 0 && (
        <section>
          <h2>Opened by BlastMap</h2>
          <ul className="gaps">{data?.pulls.map((x) => <Pull key={`${x.repo}${x.number}`} x={x} />)}</ul>
        </section>
      )}
    </Status>
  )
}

function Pull({ x }: { x: FixList['pulls'][number] }) {
  const github = useContext(GitHubURL)
  return (
    <li>
      <a href={`${github}/${x.repo}/pull/${x.number}`} target="_blank" rel="noreferrer">
        {x.repo}#{x.number}
      </a>
      , {x.edits} {x.edits === 1 ? 'line' : 'lines'}, approved by {x.approved_by}, {ago(x.created_at)}
    </li>
  )
}

function Preview({ p, children }: { p: FixPreview; children: ReactNode }) {
  return (
    <section aria-label="Proposed change">
      {p.edits.length === 0 ? (
        <p className="box">There is nothing to change automatically in {p.repo}.</p>
      ) : (
        <>
          <h2>{p.title}</h2>
          <p>
            {p.edits.length} {p.edits.length === 1 ? 'line' : 'lines'} at commit <code>{p.base.slice(0, 7)}</code>. Pinned commits are the ones the tags point to right
            now; BlastMap did not review them.
          </p>
          <Diff text={p.diff} />
          {p.edits.some((e) => e.kind === 'permissions') && (
            <p className="box warn">Removed permissions are inferred from the actions and commands that BlastMap knows. Run the workflows before you merge.</p>
          )}
          <details>
            <summary>Text of the pull request</summary>
            <pre className="box">{p.body}</pre>
          </details>
          {children}
        </>
      )}
      {p.skipped.length > 0 && (
        <section className="box warn">
          <h3>To fix by hand</h3>
          <ul className="gaps">
            {p.skipped.map((s) => (
              <li key={`${s.file}:${s.line}:${s.what}`}>
                <code>
                  {s.file}:{s.line}
                </code>{' '}
                {s.what}: {s.reason}
              </li>
            ))}
          </ul>
        </section>
      )}
      {p.gaps.length > 0 && (
        <p className="muted">
          Not analyzed: {p.gaps.length} {p.gaps.length === 1 ? 'item' : 'items'}, see Coverage.
        </p>
      )}
    </section>
  )
}

const kinds: [string, string][] = [
  ['+++', 'file'],
  ['---', 'file'],
  ['@@', 'hunk'],
  ['+', 'add'],
  ['-', 'del'],
]

function Diff({ text }: { text: string }) {
  return (
    <pre className="diff" aria-label="Diff">
      {text
        .trimEnd()
        .split('\n')
        .map((line, i) => (
          // oxlint-disable-next-line react/no-array-index-key
          <span key={i} className={kinds.find(([k]) => line.startsWith(k))?.[1]}>
            {line || ' '}
          </span>
        ))}
    </pre>
  )
}
