import { useState } from 'react'
import { useOutletContext } from 'react-router'
import { type PlayResult, type Rule, api, orgPath } from './api'
import { useApi } from './hooks'
import { PathView, Proof, Sev } from './parts'

export const example = `# METADATA
# title: Jobs that publish a package
# custom:
#   id: my-publish-jobs
package blastmap.rules.playground

# The input is the graph: input.nodes and input.edges.
finding contains {
	"node": job.key,
	"message": sprintf("%s publishes %s", [job.name, edge.dst]),
	"evidence": edge.evidence,
	"note": true,
} if {
	some edge in input.edges
	edge.kind == "publishes"
	some job in input.nodes
	job.key == edge.src
}
`

export function Playground() {
  const org = useOutletContext<string>()
  const rules = useApi<Rule[]>('/api/rules')
  const [source, setSource] = useState(example)
  const [result, setResult] = useState<PlayResult | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const run = async () => {
    setBusy(true)
    setError('')
    setResult(null)
    try {
      setResult(await api<PlayResult>(orgPath(org, 'playground'), { method: 'POST', body: { source } }))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <div className="title">
        <h1>Rule playground</h1>
      </div>
      <p>
        Write a rule in Rego and run it on the current graph of {org}, limited to what you can see. A rule has 5 seconds, no network and no clock. Nothing is saved.
      </p>
      <div className="split even">
        <div>
          <div className="row">
            <select
              aria-label="Start from a rule"
              value=""
              onChange={(e) => {
                const r = rules.data?.find((x) => x.id === e.target.value)
                setSource(r ? r.source : example)
              }}
            >
              <option value="">Start from a rule…</option>
              <option value="example">Example</option>
              {rules.data?.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.title}
                </option>
              ))}
            </select>
            <button type="button" className="primary" disabled={busy} onClick={() => void run()}>
              {busy ? 'Running…' : 'Run'}
            </button>
          </div>
          <textarea aria-label="Rule source" className="code" spellCheck={false} value={source} onChange={(e) => setSource(e.target.value)} />
        </div>
        <div aria-live="polite">
          {error && (
            <p className="box error" role="alert">
              {error}
            </p>
          )}
          {result?.error && <pre className="box error">{result.error}</pre>}
          {result && !result.error && (
            <>
              <h2>
                {result.findings.length} {result.findings.length === 1 ? 'result' : 'results'} <span className="muted">in {result.ms} ms</span>
              </h2>
              {result.truncated && <p className="box warn">Only the first {result.findings.length} results are shown.</p>}
              <ul className="findings">
                {result.findings.map((f) => (
                  <li key={f.id} className="detail">
                    <p>
                      <Sev value={f.severity} score={f.score.total} /> {f.message} <span className="muted">{f.repo}</span>
                    </p>
                    {f.path?.length ? <PathView start={f.entry} hops={f.path} /> : <Proof list={f.evidence} />}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>
    </>
  )
}
