import { expect, test } from 'vitest'
import { ago, evidenceLink, evidenceText } from './api'
import { attackDirection } from './GraphView'

const gh = 'https://github.com'

test('evidence links go to the exact line and commit', () => {
  expect(evidenceLink(gh, { repo: 'acme/sdk', file: '.github/workflows/a b.yml', line: 7, commit: 'abc' })).toBe(
    'https://github.com/acme/sdk/blob/abc/.github/workflows/a%20b.yml#L7',
  )
  expect(evidenceLink(gh, { api: 'GET /orgs/acme/members' })).toBeNull()
  expect(evidenceText({ api: 'GET /orgs/acme/members' })).toBe('GET /orgs/acme/members')
})

test('names from a repository cannot change where a link goes', () => {
  expect(evidenceLink(gh, { repo: '../../evil.example/x', file: 'a' })).toBeNull()
  expect(evidenceLink(gh, { repo: 'a/b?x=', file: 'a' })).toBeNull()
  expect(evidenceLink(gh, { repo: 'a/b', file: 'x#y?z/"><script>', commit: 'main/../..' })).toBe(
    'https://github.com/a/b/blob/main%2F..%2F../x%23y%3Fz/%22%3E%3Cscript%3E',
  )
})

test('times are relative', () => {
  const now = Date.parse('2026-12-29T12:00:00Z')
  expect(ago(null, now)).toBe('never')
  expect(ago('2026-12-29T11:59:50Z', now)).toBe('just now')
  expect(ago('2026-12-29T09:30:00Z', now)).toBe('2 hours ago')
  expect(ago('2026-12-27T12:00:00Z', now)).toBe('2 days ago')
})

test('arrows follow the attack', () => {
  expect(attackDirection({ kind: 'uses_action', src: 'job', dst: 'action' })).toEqual(['action', 'job'])
  expect(attackDirection({ kind: 'reads_secret', src: 'job', dst: 'secret' })).toEqual(['job', 'secret'])
})
