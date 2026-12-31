// npx @at1c/sdk merge <branch>: the refusals that need no terminal. Uses the built dist/.
// Saying yes or no needs a real terminal; that was checked by hand-run script on 31 Dec 2026, not here.
import { describe, it, expect } from 'vitest'
import { execFileSync, spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const BIN = path.resolve(__dirname, '../bin/at1c.mjs')
function place() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-merge-test-'))
  const home = path.join(root, 'home')
  const dir = path.join(root, 'project')
  fs.mkdirSync(home)
  fs.mkdirSync(dir)
  const env = { ...process.env, HOME: home, USERPROFILE: home, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' }
  const git = (...a: string[]) => execFileSync('git', a, { cwd: dir, env, encoding: 'utf8' }).trim()
  const run = (...a: string[]) => {
    const r = spawnSync(process.execPath, [BIN, ...a], { cwd: dir, env, encoding: 'utf8', input: 'yes\n' })
    return { code: r.status, out: r.stdout + r.stderr }
  }
  git('init', '-q', '-b', 'main')
  run('setup', '--no-try')
  git('add', '-A')
  git('commit', '-q', '-m', 'setup')
  git('checkout', '-q', '-b', 'work')
  fs.writeFileSync(path.join(dir, 'b.txt'), 'x\n')
  git('add', 'b.txt')
  git('commit', '-q', '-m', 'work')
  git('checkout', '-q', 'main')
  return { git, run }
}

describe('npx @at1c/sdk merge', () => {
  it('a piped "yes" merges nothing: with no terminal, there is nobody to ask', () => {
    const p = place()
    const before = p.git('rev-parse', 'HEAD')
    const r = p.run('merge', 'work')
    expect(r.code).toBe(1)
    expect(r.out).toContain('a human must answer')
    expect(p.git('rev-parse', 'HEAD')).toBe(before)
  })
  it('needs a branch name', () => {
    const r = place().run('merge')
    expect(r.code).toBe(1)
    expect(r.out).toContain('say which branch')
  })
})
