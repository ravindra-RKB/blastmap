import { type ReactNode, createContext, useContext } from 'react'
import { type Confidence, type Evidence, type Hop, type NodeRef, type Severity, evidenceLink, evidenceText, kindName } from './api'

export const GitHubURL = createContext('https://github.com')

export function Sev({ value, score }: { value: Severity; score?: number }) {
  return (
    <span className={`sev sev-${value}`}>
      {value}
      {score !== undefined && value !== 'note' && <b>{score}</b>}
    </span>
  )
}

export function Conf({ value }: { value: Confidence }) {
  const title = value === 'confirmed' ? 'Read directly from a file or from GitHub' : 'A conclusion from usage. GitHub does not show it directly.'
  return (
    <span className={`conf conf-${value}`} title={title}>
      {value}
    </span>
  )
}

export function Proof({ list }: { list: Evidence[] | null | undefined }) {
  const github = useContext(GitHubURL)
  if (!list?.length) return null
  return (
    <span className="proof">
      {list.slice(0, 3).map((e) => {
        const link = evidenceLink(github, e)
        const text = evidenceText(e)
        return link ? (
          <a key={text} href={link} target="_blank" rel="noreferrer">
            {text}
          </a>
        ) : (
          <code key={text}>{text}</code>
        )
      })}
      {list.length > 3 && <span className="muted">and {list.length - 3} more</span>}
    </span>
  )
}

export function Kind({ kind }: { kind: string }) {
  return <span className={`kind k-${kind}`}>{kindName(kind)}</span>
}

// PathView shows every step of an attack with its proof.
export function PathView({ start, hops, seen }: { start: NodeRef; hops: Hop[]; seen?: Map<string, string> }) {
  return (
    <ol className="path" aria-label="Attack path">
      <li className="stop">
        <Kind kind={start.kind} />
        <strong>{start.name}</strong>
        <span className="muted">compromised</span>
      </li>
      {hops.map((h) => {
        const first = seen?.get(h.edge)
        return (
          <li key={h.edge} className={`hop hop-${h.confidence}`}>
            <div className="how">
              {h.how} <Conf value={h.confidence} />
            </div>
            <div className="stop">
              <Kind kind={h.to.kind} />
              <strong>{h.to.name}</strong>
              <Proof list={h.evidence} />
            </div>
            {h.confidence === 'inferred' && h.reason && <div className="why">Inferred because {h.reason}.</div>}
            {first && <div className="why">First seen {new Date(first).toLocaleString()}</div>}
          </li>
        )
      })}
    </ol>
  )
}

export function Status({ loading, error, children }: { loading: boolean; error: Error | null; children?: ReactNode }) {
  if (error)
    return (
      <p className="box error" role="alert">
        {error.message}
      </p>
    )
  if (loading)
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    )
  return <>{children}</>
}
