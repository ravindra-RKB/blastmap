import { type ReactNode, useDeferredValue, useMemo, useState } from 'react'
import { useOutletContext, useSearchParams } from 'react-router'
import { type GraphNode, type PathAnswer, type Picture, type ReachAnswer, type WhoAnswer, kindName, orgPath } from './api'
import { GraphView } from './GraphView'
import { useApi } from './hooks'
import { Kind, PathView, Status } from './parts'

const kinds = ['action', 'package', 'user', 'team', 'secret', 'repo', 'workflow', 'job', 'environment', 'org']

export function Explore() {
  const org = useOutletContext<string>()
  const [params, setParams] = useSearchParams()
  const node = params.get('node')
  const mode = params.get('mode') === 'who' ? 'who' : 'reach'
  const pick = params.get('pick')
  const set = (next: Record<string, string>) => setParams({ ...(node ? { node } : {}), mode, ...next })
  return (
    <>
      <div className="title">
        <h1>Explore</h1>
      </div>
      <div className="explore-bar">
        <Search key={node} org={org} open={!node} onPick={(n) => setParams({ node: n.key, mode })} />
        <div className="tabs" role="group" aria-label="Question">
          <button type="button" aria-pressed={mode === 'reach'} onClick={() => set({ mode: 'reach' })}>
            What can it reach?
          </button>
          <button type="button" aria-pressed={mode === 'who'} onClick={() => set({ mode: 'who' })}>
            Who can reach it?
          </button>
        </div>
      </div>
      {!node && <p className="box">Pick a starting point above, for example an action, a package or a person.</p>}
      {node && mode === 'reach' && <Reach org={org} node={node} pick={pick} onPick={(k) => set(k ? { pick: k } : {})} />}
      {node && mode === 'who' && <Who org={org} node={node} pick={pick} onPick={(k) => set(k ? { pick: k } : {})} />}
    </>
  )
}

function Search({ org, open, onPick }: { org: string; open: boolean; onPick: (n: GraphNode) => void }) {
  const [q, setQ] = useState('')
  const [kind, setKind] = useState('')
  const text = useDeferredValue(q)
  const wanted = open || text !== '' || kind !== ''
  const { data, error, loading } = useApi<GraphNode[]>(wanted ? orgPath(org, `nodes?${new URLSearchParams({ q: text, kind })}`) : null)
  return (
    <div className="search">
      <div>
        <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">Everything</option>
          {kinds.map((k) => (
            <option key={k} value={k}>
              {kindName(k)}
            </option>
          ))}
        </select>
        <input type="search" aria-label="Search the graph" placeholder="Search an action, package, person, secret…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <Status loading={loading && !data} error={error}>
        {wanted && <ul className="results" aria-label="Search results">
          {data?.map((n) => (
            <li key={n.key}>
              <button type="button" onClick={() => onPick(n)}>
                <Kind kind={n.kind} /> {n.name} {n.repo && n.repo !== n.name && <span className="muted">{n.repo}</span>}
              </button>
            </li>
          ))}
          {data?.length === 0 && <li className="muted">Nothing found.</li>}
        </ul>}
      </Status>
    </div>
  )
}

interface PanelProps {
  org: string
  node: string
  pick: string | null
  onPick: (key: string | null) => void
}

function firstSeen(p: Picture) {
  return new Map(p.edges.flatMap((e) => (e.first_seen ? [[e.id, e.first_seen] as const] : [])))
}

function Reach({ org, node, pick, onPick }: PanelProps) {
  const { data, error, loading } = useApi<ReachAnswer>(orgPath(org, `reach?node=${encodeURIComponent(node)}`))
  const seen = useMemo(() => (data ? firstSeen(data.picture) : undefined), [data])
  const chosen = data?.reached.find((r) => r.key === pick)
  return (
    <Status loading={loading} error={error}>
      {data && (
        <Split
          title={`${data.start.name} can reach ${data.reached.length} ${data.reached.length === 1 ? 'node' : 'nodes'}`}
          picture={data.picture}
          root={node}
          limit={data.limit}
          pick={pick}
          onPick={onPick}
          path={new Set(chosen?.path.map((h) => h.edge))}
          items={data.reached}
        >
          {chosen && <PathView start={data.start} hops={chosen.path} {...(seen ? { seen } : {})} />}
        </Split>
      )}
    </Status>
  )
}

function Who({ org, node, pick, onPick }: PanelProps) {
  const { data, error, loading } = useApi<WhoAnswer>(orgPath(org, `who?node=${encodeURIComponent(node)}`))
  const known = data?.by.some((r) => r.key === pick)
  const path = useApi<PathAnswer>(known && pick ? orgPath(org, `path?${new URLSearchParams({ from: pick, to: node })}`) : null)
  const seen = useMemo(() => (data ? firstSeen(data.picture) : undefined), [data])
  return (
    <Status loading={loading} error={error}>
      {data && (
        <Split
          title={`${data.target.name} can be reached from ${data.by.length} ${data.by.length === 1 ? 'node' : 'nodes'}`}
          picture={data.picture}
          root={node}
          limit={data.limit}
          pick={pick}
          onPick={onPick}
          path={new Set(path.data?.path.path.map((h) => h.edge))}
          items={data.by}
        >
          {known && (
            <Status loading={path.loading} error={path.error}>
              {path.data && <PathView start={path.data.start} hops={path.data.path.path} {...(seen ? { seen } : {})} />}
            </Status>
          )}
        </Split>
      )}
    </Status>
  )
}

interface SplitProps {
  title: string
  picture: Picture
  root: string
  limit: string
  pick: string | null
  onPick: (key: string | null) => void
  path: Set<string>
  items: { key: string; kind: string; name: string; distance: number }[]
  children: ReactNode
}

function Split({ title, picture, root, limit, pick, onPick, path, items, children }: SplitProps) {
  return (
    <>
      <h2>{title}</h2>
      {limit && <p className="box warn">Not complete: {limit}.</p>}
      {picture.total > picture.nodes.length && (
        <p className="box warn">
          The picture shows the nearest {picture.nodes.length} of {picture.total} nodes. The list has all of them.
        </p>
      )}
      <div className="split">
        <GraphView picture={picture} root={root} picked={pick} path={path} onPick={onPick} />
        <aside>
          {children || <p className="muted">Select a node in the picture or in the list to see the path and its proof.</p>}
          <ul className="results" aria-label="Nodes">
            {items.map((x) => (
              <li key={x.key}>
                <button type="button" aria-pressed={x.key === pick} onClick={() => onPick(x.key === pick ? null : x.key)}>
                  <Kind kind={x.kind} /> {x.name}{' '}
                  <span className="muted">
                    {x.distance} {x.distance === 1 ? 'step' : 'steps'}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </aside>
      </div>
    </>
  )
}
