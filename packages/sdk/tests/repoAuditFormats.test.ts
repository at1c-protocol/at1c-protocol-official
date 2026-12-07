// SDK 4.0.0: the audit command still reads receipts made before format 3. A repository keeps every receipt for good,
// so format 2 receipts (made by SDK 3.x, agent description inside the receipt) and format 3 receipts (description in
// the attachment) sit side by side in .at1c/receipts/ and must each pass by their own rules.
// Keys here are deterministic THROWAWAY seeds. Never use them for anything real.
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { LocalKeyApprover } from '../src/approver'
import { Gate, MemoryNonceStore, NO_REVOCATIONS } from '../src/gate'
import { repoPayloadFor } from '../src/repo'
import { mergeWithReceipt, repoApprovalRequest, receiptPathFor } from '../src/repoGate'
import { auditRepoReceipts, type AuditOptions } from '../src/repoAudit'
import { attachmentHashOf, jcs, RECEIPT_CONTEXT_V2, type KeyRecord } from '../src/verify'

const AUTH = 'did:web:test.example#approver-1'
const AUD = 'repo-gate.test.example'
const REPO = 'demo'
const AGENT = 'agent:coder'
const SEED = new Uint8Array(32).fill(11)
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

const approver = new LocalKeyApprover({ authority: AUTH, seed: SEED, prompt: async () => true })
const key: KeyRecord = approver.publicRecord('2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z')
const gate = new Gate({ audience: AUD, pinned: { [AUTH]: key }, allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS })
const opts = (): AuditOptions => ({
  repoDir: bare, at: 'refs/heads/main', repo: REPO, branch: 'main', audience: AUD,
  pinned: { [AUTH]: key }, allowedAlgs: ['ML-DSA-65'], revoked: NO_REVOCATIONS,
})

/** Rewrites a fresh format 3 bundle the way SDK 3.x made it (format 2), signed with the same throwaway key. */
function asFormat2(bundle: any, tamper = false): any {
  const attachment = { payload: bundle.attachment.payload, salt: bundle.attachment.salt }
  const receipt: any = structuredClone(bundle.receipt)
  receipt.version = '2'
  receipt.action.description = bundle.attachment.description
  receipt.action.payload_hash = attachmentHashOf(attachment, '2')
  delete receipt.approval.signature
  const sig = ml_dsa65.sign(new TextEncoder().encode(jcs(receipt)), ml_dsa65.keygen(SEED).secretKey, {
    context: new TextEncoder().encode(RECEIPT_CONTEXT_V2),
  })
  receipt.approval.signature = Buffer.from(sig).toString('base64url')
  if (tamper) receipt.action.description = 'edited after signing'
  return { receipt, attachment }
}

/** One change. Format 3 goes through the real gate; format 2 is pushed straight to main, as the SDK 3.x gate did. */
async function change(edit: () => void, format: '2' | '3', tamper = false) {
  const b = `agent-${++n}`
  run(work, 'fetch', '-q', 'origin')
  run(work, 'checkout', '-q', '-B', b, 'origin/main')
  edit()
  const workCommit = commit('agent work')
  const base = run(work, 'rev-parse', 'origin/main')
  let bundle: any = await approver.approve(repoApprovalRequest({
    audience: AUD, repo: REPO, branch: 'main', agent_id: AGENT, agent_public_key: 'AAAA',
    payload: repoPayloadFor(work, base, workCommit),
  }))
  if (format === '2') bundle = asFormat2(bundle, tamper)
  write(receiptPathFor(bundle.receipt.receipt_id), JSON.stringify(bundle, null, 2) + '\n')
  commit('at1c receipt')
  if (format === '2') {
    run(work, 'push', '-q', 'origin', 'HEAD:refs/heads/main')
  } else {
    run(work, 'push', '-q', 'origin', `${b}:refs/heads/${b}`)
    const out = await mergeWithReceipt({ repoDir: bare, repo: REPO, gate }, { branch: 'main', source: b, agent_id: AGENT })
    if (out.status !== 'merged') throw new Error('setup merge refused: ' + out.code)
  }
  return bundle
}

beforeAll(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-audit-formats-'))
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

describe('audit across receipt formats 2 and 3', () => {
  let old: any
  let current: any

  it('an old format 2 receipt and a new format 3 receipt both pass, each by its own rules', async () => {
    old = await change(() => write('src/a.txt', 'one\n'), '2')
    current = await change(() => write('src/b.txt', 'two\n'), '3')
    expect(old.receipt.version).toBe('2')
    expect(old.receipt.action.description).toBe('1 file added or changed, 0 removed')
    expect(current.receipt.version).toBe('3')
    expect('description' in current.receipt.action).toBe(false)
    expect(current.attachment.description).toBe('1 file added or changed, 0 removed')
    const rep = auditRepoReceipts(opts())
    expect(rep.entries.map((e) => `${e.receipt_id}:${e.code}`).sort())
      .toEqual([`${old.receipt.receipt_id}:OK`, `${current.receipt.receipt_id}:OK`].sort())
    expect(rep.ok).toBe(true)
  })

  it('a format 2 receipt whose description was edited after signing fails (BAD_SIGNATURE)', async () => {
    const forged = await change(() => write('src/c.txt', 'three\n'), '2', true)
    const rep = auditRepoReceipts(opts())
    expect(rep.entries.find((e) => e.receipt_id === forged.receipt.receipt_id)!.code).toBe('BAD_SIGNATURE')
    expect(rep.ok).toBe(false)
  })
})
