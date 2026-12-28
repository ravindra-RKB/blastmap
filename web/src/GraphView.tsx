import cytoscape from 'cytoscape'
import dagre from 'cytoscape-dagre'
import { useEffect, useRef } from 'react'
import { type Edge, type Picture, kindName } from './api'

cytoscape.use(dagre)

interface Props {
  picture: Picture
  root: string
  picked: string | null
  path: Set<string>
  onPick: (key: string | null) => void
}

const color: Record<string, string> = {
  action: '#d9572b',
  package: '#b7791f',
  package_version: '#b7791f',
  external: '#d9572b',
  secret: '#c02a5c',
  environment: '#c02a5c',
  user: '#2b6cb0',
  team: '#2b6cb0',
  org: '#2b6cb0',
  repo: '#2f855a',
  workflow: '#6b46c1',
  job: '#6b46c1',
}

// Edges are stored the way GitHub describes them, for example "job uses action".
// A compromise moves the other way there: from the action into the job.
export function attackDirection(e: Pick<Edge, 'kind' | 'src' | 'dst'>): [string, string] {
  return e.kind === 'uses_action' || e.kind === 'depends_on' ? [e.dst, e.src] : [e.src, e.dst]
}

const short = (s: string) => (s.length > 28 ? `${s.slice(0, 13)}…${s.slice(-14)}` : s)

export function GraphView({ picture, root, picked, path, onPick }: Props) {
  const box = useRef<HTMLDivElement>(null)
  const graph = useRef<cytoscape.Core | null>(null)
  const pick = useRef(onPick)
  useEffect(() => {
    pick.current = onPick
  })

  useEffect(() => {
    if (!box.current) return
    const css = getComputedStyle(document.documentElement)
    const ink = css.getPropertyValue('--ink').trim() || '#222'
    const line = css.getPropertyValue('--edge').trim() || '#999'
    const cy = cytoscape({
      container: box.current,
      elements: [
        ...picture.nodes.map((n) => ({ data: { id: n.key, label: `${short(n.name)}\n${kindName(n.kind)}`, color: color[n.kind] ?? '#666' } })),
        ...picture.edges.map((e) => {
          const [source, target] = attackDirection(e)
          return { data: { id: `e:${e.id}`, edge: e.id, source, target }, classes: e.confidence }
        }),
      ],
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)', width: 22, height: 22, label: 'data(label)', color: ink, 'font-size': 10, 'text-wrap': 'wrap',
            'text-valign': 'bottom', 'text-margin-y': 4, 'min-zoomed-font-size': 6,
          },
        },
        { selector: 'edge', style: { width: 1.4, 'line-color': line, 'target-arrow-color': line, 'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'arrow-scale': 0.8 } },
        { selector: 'edge.inferred', style: { 'line-style': 'dashed' } },
        { selector: 'node.root', style: { width: 32, height: 32, 'border-width': 3, 'border-color': ink } },
        { selector: 'node.picked', style: { 'border-width': 3, 'border-color': ink } },
        { selector: 'edge.path', style: { width: 3.5, 'line-color': '#e4572e', 'target-arrow-color': '#e4572e', 'z-index': 9 } },
        { selector: '.dim', style: { opacity: 0.22 } },
      ],
      minZoom: 0.1,
      maxZoom: 3,
      wheelSensitivity: 0.3,
    })
    // Long chains are easier to read from top to bottom. Take what fits larger.
    const arrange = (rankDir: 'LR' | 'TB') => {
      const options = { name: 'dagre', rankDir, nodeSep: rankDir === 'LR' ? 30 : 60, rankSep: rankDir === 'LR' ? 80 : 34, animate: false, padding: 24 }
      cy.layout(options as cytoscape.LayoutOptions).run()
      return cy.zoom()
    }
    const wide = arrange('LR')
    if (wide < 1 && arrange('TB') < wide) arrange('LR')
    if (cy.zoom() > 1.5) {
      cy.zoom(1.5)
      cy.center()
    }
    cy.on('tap', 'node', (e) => pick.current((e.target as cytoscape.NodeSingular).id()))
    cy.on('tap', (e) => {
      if (e.target === cy) pick.current(null)
    })
    graph.current = cy
    return () => {
      graph.current = null
      cy.destroy()
    }
  }, [picture])

  useEffect(() => {
    const cy = graph.current
    if (!cy) return
    cy.batch(() => {
      cy.elements().removeClass('root picked path dim')
      cy.getElementById(root).addClass('root')
      if (picked) cy.getElementById(picked).addClass('picked')
      if (path.size > 0) {
        const on = cy.edges().filter((e) => path.has(String(e.data('edge'))))
        on.addClass('path')
        cy.elements().difference(on.union(on.connectedNodes())).addClass('dim')
      }
    })
  }, [picture, root, picked, path])

  return (
    <figure className="graph">
      <div ref={box} className="canvas" role="img" aria-label={`Graph with ${picture.nodes.length} nodes. The list next to it holds the same nodes.`} />
      <figcaption>
        Arrows point where an attack goes. <span className="legend solid">confirmed</span> <span className="legend dashed">inferred</span>
        <button type="button" onClick={() => graph.current?.fit(undefined, 30)}>
          Fit
        </button>
      </figcaption>
    </figure>
  )
}
