import { type ChildProcess, execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { createServer } from 'node:net'
import path from 'node:path'

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer()
    s.on('error', reject)
    s.listen(0, '127.0.0.1', () => {
      const address = s.address()
      s.close(() => resolve(typeof address === 'object' && address ? address.port : 0))
    })
  })
}

// Builds the programs, creates a new database and starts everything on free
// ports. The tests get the addresses through E2E_URL and E2E_GITHUB.
export default async function setup() {
  const root = path.resolve(import.meta.dirname, '../..')
  const dir = mkdtempSync(path.join(tmpdir(), 'blastmap-e2e-'))
  const exe = process.platform === 'win32' ? '.exe' : ''
  execFileSync('go', ['build', '-o', dir + path.sep, './cmd/blastmap', './cmd/fakegithub', './internal/testdb/createdb'], { cwd: root, stdio: 'inherit' })
  const database = execFileSync(path.join(dir, `createdb${exe}`), { encoding: 'utf8' }).trim()
  const running: ChildProcess[] = []
  const start = (name: string, args: string[], env: Record<string, string> = {}) => {
    const p = spawn(path.join(dir, name + exe), args, { cwd: dir, env: { ...process.env, ...env }, stdio: ['ignore', 'ignore', 'pipe'] })
    let log = ''
    p.stderr?.on('data', (b: Buffer) => (log += b.toString()))
    p.on('exit', (code) => {
      if (code) console.error(`${name} ended with ${code}\n${log}`)
    })
    running.push(p)
  }
  const ready = async (url: string) => {
    for (let i = 0; i < 100; i++) {
      if (await fetch(url).then((r) => r.ok, () => false)) return
      await new Promise((r) => setTimeout(r, 100))
    }
    throw new Error(`${url} did not start`)
  }
  const stop = async () => {
    await Promise.all(
      running.map((p) => {
        p.removeAllListeners('exit')
        if (p.exitCode !== null) return
        return new Promise((done) => {
          p.on('exit', done)
          p.kill()
        })
      }),
    )
    execFileSync(path.join(dir, `createdb${exe}`), ['--drop', database])
    rmSync(dir, { recursive: true, force: true })
  }
  try {
    const github = `127.0.0.1:${await freePort()}`
    const port = await freePort()
    process.env.E2E_GITHUB = `http://${github}`
    process.env.E2E_URL = `http://localhost:${port}`
    start('fakegithub', ['--listen', github, '--out', 'demo', '--database', database, '--webhook', `http://127.0.0.1:${port}/webhooks/github`])
    await ready(`http://${github}/_demo`)
    const env = Object.fromEntries(
      readFileSync(path.join(dir, 'demo/demo.env'), 'utf8')
        .split('\n')
        .filter((l) => l && !l.startsWith('#'))
        .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
    )
    start('blastmap', ['serve', '--with-worker'], { ...env, BLASTMAP_LISTEN: `127.0.0.1:${port}`, BLASTMAP_URL: process.env.E2E_URL })
    await ready(`http://127.0.0.1:${port}/healthz`)
  } catch (e) {
    await stop()
    throw e
  }
  return stop
}
