// The set-up command (bin/at1c.mjs), run as a newcomer would, in throwaway folders. Uses the built dist/.
import { describe, it, expect } from 'vitest'
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const BIN = path.resolve(__dirname, '../bin/at1c.mjs')
function place() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-setup-'))
  const home = path.join(root, 'home')
  const dir = path.join(root, 'my project')
  fs.mkdirSync(home)
  fs.mkdirSync(dir)
  const run = (...a: string[]) => {
    const r = spawnSync(process.execPath, [BIN, ...a], { cwd: dir, env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: 'utf8', input: 'y\n' })
    return { code: r.status, out: r.stdout + r.stderr }
  }
  const read = (f: string) => fs.readFileSync(path.join(dir, f), 'utf8')
  const key = path.join(home, 'at1c-secrets', 'local_me.mldsa65.json')
  return { home, dir, run, read, key }
}

/** Another newcomer, with a key of their own. */
const place2 = () => { const p = place(); p.run('setup'); return p }

describe('npx @at1c/sdk setup', () => {
  it('makes a private key, pins only the public half, and never prints the secret', () => {
    const p = place()
    const r = p.run('setup')
    expect(r.code).toBe(0)
    const seed = JSON.parse(fs.readFileSync(p.key, 'utf8')).seed_hex
    expect(seed).toMatch(/^[0-9a-f]{64}$/)
    if (process.platform !== 'win32') expect(fs.statSync(p.key).mode & 0o777).toBe(0o600)
    expect(r.out).not.toContain(seed)
    for (const f of fs.readdirSync(p.dir)) expect(p.read(f)).not.toContain(seed)
    expect(Object.keys(JSON.parse(p.read('trusted-keys.json')).keys)).toEqual(['local#me'])
    expect(JSON.parse(p.read('at1c.json'))).toEqual({ authority: 'local#me', audience: 'my-project' })
  })
  it('a piped "y" approves nothing: with no terminal, there is nobody to ask', () => {
    const p = place()
    expect(p.run('setup').out).toContain('nobody to ask')
    expect(fs.existsSync(path.join(p.dir, 'receipts.json'))).toBe(false)
  })
  it('run twice, it changes nothing', () => {
    const p = place()
    p.run('setup')
    const before = [fs.readFileSync(p.key, 'utf8'), p.read('trusted-keys.json'), p.read('at1c.json')]
    expect(p.run('setup').code).toBe(0)
    expect([fs.readFileSync(p.key, 'utf8'), p.read('trusted-keys.json'), p.read('at1c.json')]).toEqual(before)
  })
  it('never replaces a different key already trusted under the same name', () => {
    const p = place()
    p.run('setup')
    fs.rmSync(p.key)
    const before = p.read('trusted-keys.json')
    const r = p.run('setup')
    expect(r.code).toBe(1)
    expect(r.out).toContain('is missing')
    expect(fs.existsSync(p.key)).toBe(false) // no stray new key either
    fs.cpSync(path.join(place2().home, 'at1c-secrets'), path.dirname(p.key), { recursive: true })
    expect(p.run('setup').out).toContain('already trusts a different key')
    expect(p.read('trusted-keys.json')).toBe(before)
  })
  it('leaves a trust list it cannot read alone', () => {
    const p = place()
    fs.writeFileSync(path.join(p.dir, 'trusted-keys.json'), '{ broken')
    expect(p.run('setup').code).toBe(1)
    expect(p.read('trusted-keys.json')).toBe('{ broken')
  })
  it('keeps what you approved out of git, and adds the lines once', () => {
    const p = place()
    fs.writeFileSync(path.join(p.dir, '.gitignore'), 'node_modules')
    p.run('setup')
    p.run('setup')
    expect(p.read('.gitignore')).toBe('node_modules\nreceipts.json\n.at1c/\n')
  })
  it('a folder keeps its names, and odd names are refused', () => {
    const p = place()
    p.run('setup')
    expect(p.run('setup', '--gate', 'other').code).toBe(1)
    expect(place().run('setup', '--name', 'a?b').code).toBe(1)
    expect(place().run('try').out).toContain('not set up yet')
  })
})
