import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Finding } from './api'
import { App } from './App'

const evil = '<img src=x onerror=alert(1)>'

const finding: Finding = {
  id: 'f1',
  rule: 'secret-exposed-to-unpinned-action',
  title: 'Secret is exposed',
  help: 'Pin the action.',
  severity: 'high',
  confidence: 'inferred',
  message: evil,
  repo: 'acme/sdk',
  evidence: [{ repo: 'acme/sdk', file: 'release.yml', line: 12, commit: 'c0ffee' }],
  entry: { key: 'action:x/y@v1', kind: 'action', name: 'x/y@v1' },
  score: { total: 48, ease: 3, sensitivity: 5, confidence_factor: 0.8, why: ['ease 3 of 5'] },
  path: [
    {
      edge: 'e1',
      to: { key: 'package:npm/@acme/sdk', kind: 'package', name: '@acme/sdk' },
      how: 'publishes',
      confidence: 'inferred',
      reason: 'the step uses NPM_TOKEN',
      evidence: [{ repo: 'acme/sdk', file: 'release.yml', line: 14, commit: 'c0ffee' }],
    },
  ],
  can_ignore: true,
}

let answers: Record<string, [number, unknown]>
const calls: [string, RequestInit][] = []

beforeEach(() => {
  calls.length = 0
  answers = {
    '/api/me': [200, { login: 'olivia', github: 'https://github.com', orgs: [{ login: 'acme', role: 'owner', repos: 5, synced_at: null }] }],
    '/api/orgs/acme/findings': [200, { findings: [finding, { ...finding, id: 'f2', can_ignore: false, repo: 'acme/docs' }], warnings: [], synced_at: null }],
  }
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    calls.push([url, init])
    const [status, body] = answers[url] ?? [404, { error: `no answer for ${url}` }]
    return new Response(JSON.stringify(body), { status })
  })
  window.history.replaceState(null, '', '/')
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

test('a visitor gets the sign-in page', async () => {
  answers['/api/me'] = [401, { error: 'please sign in' }]
  render(<App />)
  expect((await screen.findByRole('link', { name: 'Sign in with GitHub' })).getAttribute('href')).toBe('/auth/login')
})

test('findings show the path, the proof and what is inferred', async () => {
  render(<App />)
  const rows = await screen.findAllByRole('button', { name: /Secret is exposed/ })
  expect(rows).toHaveLength(2)
  fireEvent.click(rows[0] as HTMLElement)
  const path = await screen.findByRole('list', { name: 'Attack path' })
  expect(path.textContent).toContain('Inferred because the step uses NPM_TOKEN.')
  expect(screen.getByRole('link', { name: 'acme/sdk release.yml:14' }).getAttribute('href')).toBe('https://github.com/acme/sdk/blob/c0ffee/release.yml#L14')
  expect(screen.getByText('Why the score is 48')).toBeTruthy()
})

test('text from a repository is never markup', async () => {
  render(<App />)
  expect(await screen.findAllByText(evil)).toHaveLength(2)
  expect(document.querySelector('img[src="x"]')).toBeNull()
})

test('ignoring needs a reason and write access', async () => {
  render(<App />)
  const rows = await screen.findAllByRole('button', { name: /Secret is exposed/ })
  fireEvent.click(rows[1] as HTMLElement)
  expect(await screen.findByText(/Only people who can push to acme\/docs/)).toBeTruthy()
  fireEvent.click(rows[0] as HTMLElement)
  answers['/api/orgs/acme/ignores'] = [400, { error: 'the ignore needs a reason' }]
  fireEvent.change(await screen.findByLabelText('Reason'), { target: { value: 'known and accepted' } })
  fireEvent.click(screen.getByRole('button', { name: 'Ignore finding' }))
  expect((await screen.findByRole('alert')).textContent).toBe('the ignore needs a reason')
  const sent = calls.find(([u]) => u === '/api/orgs/acme/ignores')
  expect(JSON.parse(String(sent?.[1].body))).toMatchObject({ finding: 'f1', reason: 'known and accepted' })
})

test('an unknown organization is not opened', async () => {
  window.history.replaceState(null, '', '/rival/findings')
  render(<App />)
  expect((await screen.findByRole('alert')).textContent).toContain('do not have access')
  await waitFor(() => expect(calls.every(([u]) => !u.includes('rival'))).toBe(true))
})

test('approving sends the hash of the change that is on the screen', async () => {
  window.history.replaceState(null, '', '/acme/fixes')
  const edit = { kind: 'permissions', file: 'a.yml', line: 4, before: 'contents: write', after: 'contents: read', note: '' }
  answers['/api/orgs/acme/fixes'] = [200, { enabled: true, repos: ['acme/sdk'], pulls: [] }]
  answers['/api/orgs/acme/fixes/preview'] = [
    200,
    { repo: 'acme/sdk', branch: 'main', base: 'c0ffee0', hash: 'abc123', title: evil, body: evil, edits: [edit], skipped: [], gaps: [], diff: `--- a/a.yml\n+++ b/a.yml\n@@ -4,1 +4,1 @@\n-${evil}\n+x\n` },
  ]
  render(<App />)
  fireEvent.click(await screen.findByRole('button', { name: 'Show the change' }))
  const approve = await screen.findByRole('button', { name: 'Approve and open pull request' })
  expect(document.querySelector('img[src="x"]')).toBeNull()
  expect(screen.getByText(/Removed permissions are inferred/)).toBeTruthy()
  fireEvent.click(approve)
  await waitFor(() => expect(calls.filter(([, i]) => i.method === 'POST')).toHaveLength(2))
  const post = calls.filter(([url, i]) => url === '/api/orgs/acme/fixes' && i.method === 'POST')
  expect(JSON.parse(String(post[0]?.[1].body))).toEqual({ repo: 'acme/sdk', pin: true, permissions: true, all_actions: false, base: 'c0ffee0', hash: 'abc123' })
})

test('the review queue says what is unknown instead of calling it safe', async () => {
  const pull = {
    repo: 'acme/sdk', number: 1, title: evil, author: 'eve', head_repo: '', created_at: '2026-12-01T00:00:00Z', synced_at: '2026-12-01T00:00:00Z',
    changed: [], gaps: [], waiting: [{ on: 'reviewer', who: [], why: 'nobody was asked for a review yet' }], risk: { score: 0, added: [], fixed: [] },
  }
  answers['/api/orgs/acme/pulls'] = [
    200,
    {
      pulls: [
        { ...pull, number: 1, risk: { score: 48, added: [{ ...finding, before: 20 }], fixed: [] } },
        { ...pull, number: 2, risk: null, why: 'working it out takes too long' },
        { ...pull, number: 3, gaps: [{ file: 'x.yml', message: 'is not valid YAML' }] },
        { ...pull, number: 4 },
      ],
      notes: [{ repo: 'acme/web', message: 'pull requests could not be read' }],
    },
  ]
  window.history.replaceState(null, '', '/acme/reviews')
  render(<App />)
  const rows = await screen.findAllByRole('button', { name: /acme\/sdk#/ })
  expect(rows.map((r) => r.firstElementChild?.textContent)).toEqual(['high48', 'unknown', 'not sure', 'no new risk'])
  expect(screen.getByText(/acme\/web: pull requests could not be read/)).toBeTruthy()
  expect(document.querySelector('img[src="x"]')).toBeNull()
  fireEvent.click(rows[0] as HTMLElement)
  expect(screen.getByText(/Gets worse, from 20 to 48/)).toBeTruthy()
  fireEvent.click(rows[3] as HTMLElement)
  expect(screen.getByText(/It changes no workflow, action or package manifest/)).toBeTruthy()
  expect(screen.getByText(/of a deleted account/)).toBeTruthy()
})
