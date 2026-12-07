// Repository receipts: the audit command, end to end with real git, real merges through the gate and real signatures.
// Keys here are deterministic THROWAWAY seeds. Never use them for anything real.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { LocalKeyApprover } from '../src/approver'
import { Gate, MemoryNonceStore, NO_REVOCATIONS } from '../src/gate'
import { repoPayloadFor, RECEIPTS_DIR } from '../src/repo'
import { mergeWithReceipt, repoApprovalRequest, receiptPathFor } from '../src/repoGate'
import { auditRepoReceipts, type AuditOptions } from '../src/repoAudit'
import type { KeyRecord } from '../src/verify'

const AUTH = 'did:web:test.example#approver-1'
const AUD = 'repo-gate.test.example'
const REPO = 'demo'
const AGENT = 'agent:coder'
let tmp = ''
let bare = ''
let work = ''
let n = 0

const run = (dir: string, ...args: string[]) =>
  execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
  }).toString().trim()
const write = (p: string, s: string) => {
  fs.mkdirSync(path.dirname(path.join(work, p)), { recursive: true })
  fs.writeFileSync(path.join(work, p), s)
}
const commit = (msg: string) => {
  run(work, 'add', '-A')
  run(work, 'commit', '-q', '-m', msg)
  return run(work, 'rev-parse', 'HEAD')
}

const approver = new LocalKeyApprover({ authority: AUTH, seed: new Uint8Array(32).fill(9), prompt: async () => true })
const key: KeyRecord = approver.publicRecord('2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z')
const gate = new Gate({ audience: AUD, pinned: { [AUTH]: key }, allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS })

/** One approved change, merged into main through the real gate. Returns the receipt. */
async function approvedMerge(edit: () => void) {
  const b = `agent-${++n}`
  run(work, 'fetch', '-q', 'origin')
  run(work, 'checkout', '-q', '-B', b, 'origin/main')
  edit()
  const workCommit = commit('agent work')
  const base = run(work, 'rev-parse', 'origin/main')
  const bundle = await approver.approve(repoApprovalRequest({
    audience: AUD, repo: REPO, branch: 'main', agent_id: AGENT, agent_public_key: 'AAAA',
    payload: repoPayloadFor(work, base, workCommit),
  }))
  write(receiptPathFor(bundle.receipt.receipt_id), JSON.stringify(bundle, null, 2) + '\n')
  commit('at1c receipt')
  run(work, 'push', '-q', 'origin', `${b}:refs/heads/${b}`)
  const out = await mergeWithReceipt({ repoDir: bare, repo: REPO, gate }, { branch: 'main', source: b, agent_id: AGENT })
  if (out.status !== 'merged') throw new Error('setup merge refused: ' + out.code)
  return bundle.receipt
}

/** A commit pushed straight to main, around the gate (what an audit must catch). */
function directPush(edit: () => void, msg = 'direct push') {
  run(work, 'fetch', '-q', 'origin')
  run(work, 'checkout', '-q', '-B', `direct-${++n}`, 'origin/main')
  edit()
  const c = commit(msg)
  run(work, 'push', '-q', 'origin', `HEAD:refs/heads/main`)
  return c
}

const opts = (over: Partial<AuditOptions> = {}): AuditOptions => ({
  repoDir: bare, at: 'refs/heads/main', repo: REPO, branch: 'main', audience: AUD,
  pinned: { [AUTH]: key }, allowedAlgs: ['ML-DSA-65'], revoked: NO_REVOCATIONS, ...over,
})
const codes = (r: ReturnType<typeof auditRepoReceipts>) => r.entries.map((e) => `${e.receipt_id}:${e.status}:${e.code}`)

let r1: any
let r2: any

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-audit-'))
  bare = path.join(tmp, 'host.git')
  work = path.join(tmp, 'work')
  execFileSync('git', ['init', '-q', '--bare', '-b', 'main', bare])
  execFileSync('git', ['clone', '-q', bare, work], { stdio: 'ignore' })
  run(work, 'checkout', '-q', '-b', 'main')
  write('README.md', 'hello\n')
  commit('start')
  run(work, 'push', '-q', 'origin', 'main')
})
afterAll(() => {
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true })
})

describe('audit command: re-checks the old receipts kept in the repo', () => {
  it('an empty receipts folder is ok, with nothing to report', () => {
    const rep = auditRepoReceipts(opts())
    expect(rep.ok).toBe(true)
    expect(rep.entries.length).toBe(0)
  })

  it('passes two real merges, long after their 5-minute expiry would matter, and says where each landed', async () => {
    r1 = await approvedMerge(() => write('src/a.txt', 'one\n'))
    const tip1 = run(bare, 'rev-parse', 'refs/heads/main')
    r2 = await approvedMerge(() => write('src/b.txt', 'two\n'))
    const rep = auditRepoReceipts(opts())
    expect(rep.ok).toBe(true)
    expect(codes(rep).sort()).toEqual([`${r1.receipt_id}:ok:OK`, `${r2.receipt_id}:ok:OK`].sort())
    const e1 = rep.entries.find((e) => e.receipt_id === r1.receipt_id)!
    expect(e1.landed).toBe(tip1)
    expect(e1.added_in).toBe(tip1)
  })

  it('checks the key as of issued_at: a key that has since passed its valid_until still passes', () => {
    const until = new Date(Date.parse(r2.issued_at) + 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
    const rep = auditRepoReceipts(opts({ pinned: { [AUTH]: { ...key, valid_until: until } } }))
    expect(rep.entries.find((e) => e.receipt_id === r2.receipt_id)!.code).toBe('OK')
  })

  it('fails a receipt signed before its key was valid (KEY_NOT_VALID)', () => {
    const rep = auditRepoReceipts(opts({ pinned: { [AUTH]: { ...key, valid_from: '2099-01-01T00:00:00Z', valid_until: '2099-06-01T00:00:00Z' } } }))
    expect(rep.ok).toBe(false)
    expect(rep.entries.every((e) => e.status === 'failed' && e.code === 'KEY_NOT_VALID')).toBe(true)
  })

  it('flags, never silently passes, a key revoked since (KEY_REVOKED_SINCE)', () => {
    const rep = auditRepoReceipts(opts({ pinned: { [AUTH]: { ...key, revoked: true } } }))
    expect(rep.ok).toBe(false)
    expect(rep.entries.every((e) => e.status === 'flagged' && e.code === 'KEY_REVOKED_SINCE')).toBe(true)
  })

  it('flags a receipt revoked since (RECEIPT_REVOKED)', () => {
    const rep = auditRepoReceipts(opts({ revoked: () => new Set([r1.receipt_id]) }))
    expect(rep.ok).toBe(false)
    expect(codes(rep).sort()).toEqual([`${r1.receipt_id}:flagged:RECEIPT_REVOKED`, `${r2.receipt_id}:ok:OK`].sort())
  })

  it('fails receipts made for another gate, repository or branch, or signed by an unknown key', () => {
    expect(auditRepoReceipts(opts({ audience: 'other-gate' })).entries[0].code).toBe('AUDIENCE_MISMATCH')
    expect(auditRepoReceipts(opts({ repo: 'other' })).entries[0].code).toBe('CONTEXT_MISMATCH')
    expect(auditRepoReceipts(opts({ branch: 'dev' })).entries[0].code).toBe('CONTEXT_MISMATCH')
    expect(auditRepoReceipts(opts({ pinned: {} })).entries[0].code).toBe('UNKNOWN_AUTHORITY')
  })

  it('catches a change pushed around the gate (PAYLOAD_MISMATCH on the receipt before it)', async () => {
    directPush(() => write('src/sneaky.txt', 'no receipt\n'))
    const r3 = await approvedMerge(() => write('src/c.txt', 'three\n'))
    const rep = auditRepoReceipts(opts())
    expect(rep.ok).toBe(false)
    expect(codes(rep).sort()).toEqual([
      `${r1.receipt_id}:ok:OK`, `${r2.receipt_id}:failed:PAYLOAD_MISMATCH`, `${r3.receipt_id}:ok:OK`,
    ].sort())
    // Auditing an earlier point in history, before the sneaky push, everything was fine.
    const before = auditRepoReceipts(opts({ at: run(bare, 'rev-parse', 'refs/heads/main~3') }))
    expect(before.ok).toBe(true)
  })

  it('catches an old receipt edited later, even when its signature still checks out (RECEIPT_CHANGED)', () => {
    const p = receiptPathFor(r1.receipt_id)
    const tip = run(bare, 'rev-parse', 'refs/heads/main')
    directPush(() => {
      const b = JSON.parse(fs.readFileSync(path.join(work, p), 'utf8'))
      fs.writeFileSync(path.join(work, p), JSON.stringify(b) + '\n') // same content, reformatted
    }, 'reformat old receipt')
    const rep = auditRepoReceipts(opts())
    expect(rep.entries.find((e) => e.receipt_id === r1.receipt_id)!.code).toBe('RECEIPT_CHANGED')
    run(bare, 'update-ref', 'refs/heads/main', tip) // undo, for the next test
  })

  it('catches a forged receipt (BAD_SIGNATURE) and junk in the receipts folder (BAD_RECEIPT_FILE)', () => {
    const tip = run(bare, 'rev-parse', 'refs/heads/main')
    directPush(() => {
      const b = JSON.parse(fs.readFileSync(path.join(work, receiptPathFor(r2.receipt_id)), 'utf8'))
      b.receipt.receipt_id = 'at1c_01M7HWR0FC12V5AR8G4ZAZWP81'
      b.receipt.action.scope_ref = 'changed after signing' // a signed field, edited after signing
      write(receiptPathFor(b.receipt.receipt_id), JSON.stringify(b))
      write(`${RECEIPTS_DIR}notes.txt`, 'not a receipt\n')
    }, 'forge')
    const rep = auditRepoReceipts(opts())
    const forged = rep.entries.find((e) => e.receipt_id === 'at1c_01M7HWR0FC12V5AR8G4ZAZWP81')!
    expect(forged.code).toBe('BAD_SIGNATURE')
    expect(rep.entries.find((e) => e.path.endsWith('notes.txt'))!.code).toBe('BAD_RECEIPT_FILE')
    run(bare, 'update-ref', 'refs/heads/main', tip)
  })

  it('reports a bad starting point instead of throwing (AUDIT_ERROR)', () => {
    const rep = auditRepoReceipts(opts({ at: '--upload-pack=evil' }))
    expect(rep.ok).toBe(false)
    expect(rep.entries[0].code).toBe('AUDIT_ERROR')
  })

  it('changes nothing in the repository', () => {
    const before = run(bare, 'for-each-ref')
    auditRepoReceipts(opts())
    expect(run(bare, 'for-each-ref')).toBe(before)
  })
})
