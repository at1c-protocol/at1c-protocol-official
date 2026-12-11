// Approval modes (spec/approval-modes.md): standing, everyday and never records, the gate's signed policy, caps and
// the tally, cancels, and "never beats a one-off approval". Keys are deterministic THROWAWAY seeds. Never use them for
// anything real. Slow on purpose: each SLH-DSA-SHA2-192s signature takes about two seconds.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa.js'
import {
  ModeGate, makeModeRecord, makeCancel, makeGatePolicy, checkModeRecord, checkCancel, checkGatePolicy, policyLoosens,
  modeRecordShapeOk, withPartnerKey, MANDATE_CONTEXT, type DualSigner, type DualKeyRecord, type ModeRecord,
} from '../src/approvalModes'
import { LocalKeyApprover } from '../src/approver'
import { Gate, MemoryNonceStore, approveAndRun } from '../src/gate'
import { jcs } from '../src/verify'

const AUTH = 'did:web:test.local#modes-1'
const AUD = 'gate.test.local'
const fill = (n: number, len: number) => new Uint8Array(len).fill(n)
const ml = ml_dsa65.keygen(fill(41, 32))
const slh = slh_dsa_sha2_192s.keygen(fill(42, 72))
const signer: DualSigner = { authority: AUTH, ml_dsa_65: ml.secretKey, slh_dsa_sha2_192s: slh.secretKey }
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64url')
const mlRecord = { alg: 'ML-DSA-65', public_key: b64(ml.publicKey), valid_from: '2026-01-01T00:00:00Z', valid_until: '2028-01-01T00:00:00Z', revoked: false }
const pinned: Record<string, DualKeyRecord> = { [AUTH]: withPartnerKey(mlRecord, b64(slh.publicKey)) }
let seq = 0
const rand = (n: number) => { const u = new Uint8Array(n); u.fill((++seq) % 250 + 1); return u } // deterministic, distinct

const T0 = Date.parse('2026-12-11T10:00:00Z')
const H = 3600e3, D = 24 * H
let clock = T0
const now = () => new Date(clock)

const POLICY = makeGatePolicy({
  audience: AUD, seq: 1, at: new Date(T0 - D),
  categories: { archive_mail: 'everyday', pay_invoice: 'money', export_contacts: 'personal_data' },
  amount_fields: { pay_invoice: 'amount_pence' }, signer,
})

// Records made once (each one is a two-second SLH-DSA signature).
const standing = makeModeRecord({
  mode: 'standing', audience: AUD, agent_id: 'agent:bills', type: 'pay_invoice', resources: ['payee:acme-energy', 'payee:water-co'],
  limits: { per_action_max: 2000, period: 'week', per_period_max: 5000, count_per_period: 3 },
  issued_at: new Date(T0), expires_at: new Date(T0 + 90 * D), signer, policy: POLICY, rand,
}).record
const everyday = makeModeRecord({
  mode: 'everyday', audience: AUD, agent_id: 'agent:mail', type: 'archive_mail', resources: ['mailbox:inbox'],
  issued_at: new Date(T0), expires_at: new Date(T0 + 365 * D), signer, policy: POLICY, rand,
}).record
const never = makeModeRecord({
  mode: 'never', audience: AUD, agent_id: 'agent:mail', type: 'send_email', resources: ['mailto:alice@example.com'],
  issued_at: new Date(T0), expires_at: new Date(T0 + 30 * D), signer, policy: POLICY, rand,
}).record

function gateWith(records: unknown[], extra: Partial<{ cancels: unknown[]; revoked: Set<string> }> = {}) {
  clock = T0
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-modes-'))
  const g = new ModeGate({
    audience: AUD, pinned, stateDir: dir, now, records: () => records,
    cancels: extra.cancels ? () => extra.cancels as unknown[] : undefined,
    revoked: extra.revoked ? () => extra.revoked as Set<string> : undefined,
  })
  expect(g.offerPolicy(POLICY)).toBe('ACCEPTED')
  return { g, dir }
}
const pay = (resource = 'payee:acme-energy', agent = 'agent:bills') => ({ agent_id: agent, type: 'pay_invoice', resource })

describe('Mode records: shape and signatures', () => {
  it('a made record is well-formed, double-signed and valid at this gate', () => {
    expect(modeRecordShapeOk(standing)).toBe(true)
    expect(standing.algs).toEqual(['ML-DSA-65', 'SLH-DSA-SHA2-192s'])
    expect(standing.record_id).toMatch(/^mdt_[0-9A-Z]{26}$/)
    expect(checkModeRecord(standing, { audience: AUD, pinned, now: new Date(T0 + H), category: 'money' })).toBe('OK')
  })
  it('one changed byte in either half, or a swapped half, is a bad signature', () => {
    const flip = (s: string) => (s[5] === 'A' ? s.slice(0, 5) + 'B' + s.slice(6) : s.slice(0, 5) + 'A' + s.slice(6))
    const a = { ...standing, signature: { ...standing.signature, ml_dsa_65: flip(standing.signature.ml_dsa_65) } }
    const b = { ...standing, signature: { ...standing.signature, slh_dsa_sha2_192s: flip(standing.signature.slh_dsa_sha2_192s) } }
    const c = { ...standing, signature: { ...standing.signature, slh_dsa_sha2_192s: never.signature.slh_dsa_sha2_192s } }
    for (const r of [a, b, c]) expect(checkModeRecord(r, { audience: AUD, pinned, now: new Date(T0 + H), category: 'money' })).toBe('BAD_SIGNATURE')
  })
  it('a record with one signature, or claiming one algorithm, is refused by shape', () => {
    const one = { ...standing, signature: { ml_dsa_65: standing.signature.ml_dsa_65 } }
    const alg = { ...standing, algs: ['ML-DSA-65'] }
    expect(checkModeRecord(one, { audience: AUD, pinned, now: new Date(T0), category: 'money' })).toBe('SCHEMA')
    expect(checkModeRecord(alg, { audience: AUD, pinned, now: new Date(T0), category: 'money' })).toBe('SCHEMA')
  })
  it('a pinned key without the SLH-DSA half cannot sign mode records', () => {
    expect(checkModeRecord(standing, { audience: AUD, pinned: { [AUTH]: mlRecord }, now: new Date(T0), category: 'money' })).toBe('NOT_DUAL_KEY')
  })
  it('the policy signature does not pass as a mode record, and wrong gate names are refused', () => {
    expect(checkGatePolicy(POLICY, { audience: AUD, pinned, now: new Date(T0) })).toBe('OK')
    expect(checkGatePolicy(POLICY, { audience: 'other.gate', pinned, now: new Date(T0) })).toBe('AUDIENCE_MISMATCH')
    expect(checkModeRecord(standing, { audience: 'other.gate', pinned, now: new Date(T0), category: 'money' })).toBe('AUDIENCE_MISMATCH')
  })
  it('agent text cannot ride along: extra fields and free text are refused', () => {
    expect(modeRecordShapeOk({ ...standing, note: 'hello' })).toBe(false)
    expect(modeRecordShapeOk({ ...standing, action: { ...standing.action, resources: ['https://x.test/?q=1'] } })).toBe(false)
    expect(modeRecordShapeOk({ ...standing, action: { ...standing.action, resources: ['b', 'a'] } })).toBe(false)
  })
  it('the approver refuses to make a record the gate would ignore', () => {
    expect(() => makeModeRecord({ mode: 'standing', audience: AUD, agent_id: 'a', type: 'pay_invoice', resources: ['p'],
      limits: { period: 'week', count_per_period: 1, per_action_max: 1, per_period_max: 1 },
      issued_at: new Date(T0), expires_at: new Date(T0 + 91 * D), signer, policy: POLICY, rand })).toThrow('longest life')
    expect(() => makeModeRecord({ mode: 'everyday', audience: AUD, agent_id: 'a', type: 'pay_invoice', resources: ['p'],
      issued_at: new Date(T0), expires_at: new Date(T0 + D), signer, policy: POLICY, rand })).toThrow('not an everyday action')
  })
  it('the text the human signs is built from the record, and its digest is signed', () => {
    const { display, record } = makeModeRecord({ mode: 'never', audience: AUD, agent_id: 'agent:x', type: 'delete_files', resources: ['dir:/home'],
      issued_at: new Date(T0), expires_at: new Date(T0 + D), signer, policy: POLICY, rand })
    expect(display).toContain('NEVER (block)')
    expect(display).toContain('"delete_files"')
    expect(display).toContain('even with a one-off approval')
    const { createHash } = require('crypto')
    expect(record.display_digest).toBe('sha256:' + createHash('sha256').update(display, 'utf8').digest('hex'))
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
})

describe('Standing approvals: caps and the tally', () => {
  it('runs within every cap, and the gate keeps the count', async () => {
    const { g } = gateWith([standing])
    let paid: any
    const out = await g.run(pay(), { amount_pence: 1500, ref: 'INV-1' }, (p) => { paid = p; return 'ok' })
    expect(out.status).toBe('executed')
    expect(out.decision).toMatchObject({ result: 'RUN_STANDING', record_id: standing.record_id, amount: 1500, category: 'money' })
    expect(paid).toEqual({ amount_pence: 1500, ref: 'INV-1' })
    expect(g.readTally(standing.record_id).length).toBe(1)
  })
  it('over the per-payment cap: ask, and nothing runs', async () => {
    const { g } = gateWith([standing])
    let ran = false
    const out = await g.run(pay(), { amount_pence: 2001 }, () => { ran = true })
    expect(out.status).toBe('refused')
    expect(out.decision).toEqual({ result: 'ASK', reason: 'OVER_ACTION_CAP', category: 'money' })
    expect(ran).toBe(false)
  })
  it('over the weekly total: ask; after the rolling week the room comes back', () => {
    const { g } = gateWith([standing])
    expect(g.decide(pay(), { amount_pence: 2000 }).result).toBe('RUN_STANDING')
    clock += D
    expect(g.decide(pay(), { amount_pence: 2000 }).result).toBe('RUN_STANDING')
    clock += D
    expect(g.decide(pay(), { amount_pence: 1001 })).toEqual({ result: 'ASK', reason: 'OVER_PERIOD_CAP', category: 'money' })
    clock = T0 + 7 * D + 1000 // the first payment has left the rolling 7 days
    expect(g.decide(pay(), { amount_pence: 1001 }).result).toBe('RUN_STANDING')
  })
  it('over the count: ask (two requests cannot both slip under)', () => {
    const { g } = gateWith([standing])
    for (let i = 0; i < 3; i++) expect(g.decide(pay(), { amount_pence: 10 }).result).toBe('RUN_STANDING')
    expect(g.decide(pay(), { amount_pence: 10 })).toEqual({ result: 'ASK', reason: 'OVER_COUNT', category: 'money' })
  })
  it('a run whose action then fails still counts', async () => {
    const { g } = gateWith([standing])
    await expect(g.run(pay(), { amount_pence: 10 }, () => { throw new Error('bank down') })).rejects.toThrow('bank down')
    expect(g.readTally(standing.record_id).length).toBe(1)
  })
  it('an unreadable amount means ask, never run', () => {
    const { g } = gateWith([standing])
    for (const p of [{}, { amount_pence: '10' }, { amount_pence: -1 }, { amount_pence: 1.5 }, null]) {
      expect(g.decide(pay(), p)).toEqual({ result: 'ASK', reason: 'AMOUNT_UNREADABLE', category: 'money' })
    }
  })
  it('a payee not on the list: ask (new resource); another agent: ask (no record)', () => {
    const { g } = gateWith([standing])
    expect(g.decide(pay('payee:stranger'), { amount_pence: 1 })).toEqual({ result: 'ASK', reason: 'NEW_RESOURCE', category: 'money' })
    expect(g.decide(pay('payee:acme-energy', 'agent:other'), { amount_pence: 1 })).toEqual({ result: 'ASK', reason: 'NO_RECORD', category: 'money' })
  })
  it('after the end date: ask (record ended), never "allowed"', () => {
    const { g } = gateWith([standing])
    clock = T0 + 90 * D
    expect(g.decide(pay(), { amount_pence: 1 })).toEqual({ result: 'ASK', reason: 'RECORD_ENDED', category: 'money' })
  })
  it('a record from another gate is ignored', () => {
    const { g } = gateWith([{ ...standing, audience: 'other.gate' }])
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('ASK')
  })
})

describe('Everyday and never', () => {
  it('an everyday chore runs and is counted', () => {
    const { g } = gateWith([everyday])
    expect(g.decide({ agent_id: 'agent:mail', type: 'archive_mail', resource: 'mailbox:inbox' }, { ids: [1, 2] }))
      .toEqual({ result: 'RUN_EVERYDAY', record_id: everyday.record_id, category: 'everyday' })
    expect(g.readTally(everyday.record_id).length).toBe(1)
  })
  it('a never block refuses without asking', () => {
    const { g } = gateWith([never])
    expect(g.decide({ agent_id: 'agent:mail', type: 'send_email', resource: 'mailto:alice@example.com' }, {}))
      .toEqual({ result: 'NEVER', record_id: never.record_id, category: 'higher' })
  })
  it('a never that has ended becomes ask, not allowed', () => {
    const { g } = gateWith([never])
    clock = T0 + 30 * D
    expect(g.decide({ agent_id: 'agent:mail', type: 'send_email', resource: 'mailto:alice@example.com' }, {}))
      .toEqual({ result: 'ASK', reason: 'RECORD_ENDED', category: 'higher' })
  })
  it('never beats a one-off approval: the receipt is refused and not spent', async () => {
    const { g } = gateWith([never])
    const approver = new LocalKeyApprover({ authority: 'did:web:test.local#approver-1', seed: fill(9, 32), now, prompt: async () => true })
    const nonces = new MemoryNonceStore()
    const gate = new Gate({
      audience: AUD, allowedAlgs: ['ML-DSA-65'], nonces, now, revoked: () => new Set<string>(),
      pinned: { 'did:web:test.local#approver-1': approver.publicRecord('2026-01-01T00:00:00Z', '2028-01-01T00:00:00Z') },
      blocked: g.isBlocked.bind(g),
    })
    const req = { audience: AUD, agent_id: 'agent:mail', agent_public_key: 'AAAA', type: 'send_email', class: 'irreversible' as const,
      resource: 'mailto:alice@example.com', payload: { body: 'hi' } }
    let ran = false
    const out = await approveAndRun(approver, gate, req, () => { ran = true })
    expect(out.status).toBe('refused')
    expect((out as any).code).toBe('NEVER')
    expect(ran).toBe(false)
    expect(nonces.checkAndRecord(out.bundle.receipt.nonce)).toBe(true) // not burned by the refusal
  })
  it('a gate whose block list cannot be read refuses (fail closed)', async () => {
    const approver = new LocalKeyApprover({ authority: 'did:web:test.local#approver-1', seed: fill(9, 32), now, prompt: async () => true })
    const gate = new Gate({
      audience: AUD, allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), now, revoked: () => new Set<string>(),
      pinned: { 'did:web:test.local#approver-1': approver.publicRecord('2026-01-01T00:00:00Z', '2028-01-01T00:00:00Z') },
      blocked: () => { throw new Error('disk gone') },
    })
    const out = await approveAndRun(approver, gate, { audience: AUD, agent_id: 'a', agent_public_key: 'AAAA', type: 't', class: 'irreversible',
      resource: 'r', payload: {} }, () => 1)
    expect((out as any).code).toBe('GATE_ERROR')
  })
})

describe('Cancelling', () => {
  it('a signed cancel takes effect at once and cannot be undone', () => {
    const cancel = makeCancel({ cancels: standing.record_id, audience: AUD, at: new Date(T0), signer, rand })
    const cancels: unknown[] = [cancel]
    const { g } = gateWith([standing], { cancels })
    expect(g.decide(pay(), { amount_pence: 1 })).toEqual({ result: 'ASK', reason: 'RECORD_ENDED', category: 'money' })
    cancels.length = 0 // the cancel file goes missing
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('ASK') // still cancelled
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
  it('an operator revocation also cancels, and removing the line does not bring it back', () => {
    const revoked = new Set<string>([standing.record_id])
    const { g } = gateWith([standing], { revoked })
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('ASK')
    revoked.clear()
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('ASK')
  })
})

describe("The gate's signed policy", () => {
  it('tightening takes effect at once; loosening waits 24 hours of the gate clock', () => {
    const { g } = gateWith([])
    const tighter = makeGatePolicy({ audience: AUD, seq: 2, at: new Date(T0), signer,
      categories: { archive_mail: 'higher', pay_invoice: 'money', export_contacts: 'personal_data' }, amount_fields: { pay_invoice: 'amount_pence' } })
    expect(policyLoosens(POLICY, tighter)).toBe(false)
    expect(g.offerPolicy(tighter)).toBe('ACCEPTED')
    expect(g.categoryOf('archive_mail')).toBe('higher')
    const looser = makeGatePolicy({ audience: AUD, seq: 3, at: new Date(T0), signer,
      categories: { archive_mail: 'everyday', pay_invoice: 'money', export_contacts: 'personal_data' }, amount_fields: { pay_invoice: 'amount_pence' } })
    expect(policyLoosens(tighter, looser)).toBe(true)
    expect(g.offerPolicy(looser)).toBe('PENDING')
    clock = T0 + 24 * H - 1000
    expect(g.categoryOf('archive_mail')).toBe('higher')
    clock = T0 + 24 * H
    expect(g.categoryOf('archive_mail')).toBe('everyday')
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
  it('an older policy is refused (no rollback), and two policies with one number conflict', () => {
    const { g } = gateWith([])
    const p2 = makeGatePolicy({ audience: AUD, seq: 2, at: new Date(T0), signer, categories: { pay_invoice: 'money' }, amount_fields: { pay_invoice: 'amount_pence' } })
    expect(g.offerPolicy(p2)).toBe('ACCEPTED') // only tightens: archive_mail is no longer everyday
    expect(g.categoryOf('archive_mail')).toBe('higher')
    expect(g.offerPolicy(POLICY)).toBe('ROLLBACK')
    const p2b = makeGatePolicy({ audience: AUD, seq: 2, at: new Date(T0), signer, categories: { pay_invoice: 'money', x: 'higher' }, amount_fields: { pay_invoice: 'amount_pence' } })
    expect(g.offerPolicy(p2b)).toBe('CONFLICT')
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
  it('the floor: a type once marked money can never become everyday here', () => {
    const { g } = gateWith([])
    const bad = makeGatePolicy({ audience: AUD, seq: 2, at: new Date(T0), signer,
      categories: { archive_mail: 'everyday', pay_invoice: 'everyday' }, amount_fields: { pay_invoice: 'amount_pence' } })
    expect(g.offerPolicy(bad)).toBe('FLOOR')
    expect(g.categoryOf('pay_invoice')).toBe('money')
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
  it('an unknown action type is treated as the strictest category', () => {
    const { g } = gateWith([])
    expect(g.categoryOf('launch_rocket')).toBe('higher')
  })
  it('a record too long for its category under the policy in force is ignored', () => {
    // Made while pay_invoice was everyday at another gate's policy (1 year), checked here where it is money (90 days).
    const lax = { ...POLICY, categories: { pay_invoice: 'everyday' as const } }
    const long = makeModeRecord({ mode: 'standing', audience: AUD, agent_id: 'agent:bills', type: 'pay_invoice', resources: ['payee:acme-energy'],
      limits: { period: 'week', count_per_period: 5, per_action_max: 100, per_period_max: 500 },
      issued_at: new Date(T0), expires_at: new Date(T0 + 200 * D), signer, policy: lax as any, rand }).record
    expect(checkModeRecord(long, { audience: AUD, pinned, now: new Date(T0), category: 'money' })).toBe('TOO_LONG')
    const { g } = gateWith([long])
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('ASK')
  }, 120000) // makes SLH-DSA signatures: about 9 s each on a laptop
  it('a gate with no accepted policy refuses (fail closed)', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-modes-'))
    const g = new ModeGate({ audience: AUD, pinned, stateDir: dir, now, records: () => [standing] })
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('GATE_ERROR')
  })
  it('a corrupt tally refuses (fail closed)', () => {
    const { g, dir } = gateWith([standing])
    fs.writeFileSync(path.join(dir, 'tally', standing.record_id + '.json'), '{not json')
    expect(g.decide(pay(), { amount_pence: 1 }).result).toBe('GATE_ERROR')
  })
})

describe('Labels keep kinds apart', () => {
  it('a mode record re-labelled as a policy does not verify', () => {
    const asPolicy: any = { record: 'AT1C/gate-policy/v1', audience: AUD, seq: 1, issued_at: standing.issued_at, categories: {},
      amount_fields: {}, loosen_wait_s: 86400, authority: AUTH, algs: standing.algs, signature: standing.signature }
    expect(checkGatePolicy(asPolicy, { audience: AUD, pinned, now: new Date(T0) })).toBe('BAD_SIGNATURE')
    expect(MANDATE_CONTEXT).toBe('AT1C/mandate/v1')
    expect(jcs(standing).length).toBeGreaterThan(19000)
  })
})

describe('Conformance vectors (spec/test-vectors/approval-modes-v1.json)', () => {
  const file = path.join(__dirname, '..', '..', '..', 'spec', 'test-vectors', 'approval-modes-v1.json')
  const d = JSON.parse(fs.readFileSync(file, 'utf8'))
  const vpinned: Record<string, DualKeyRecord> = {
    [d.key.authority]: { alg: 'ML-DSA-65', public_key: d.key.ml_dsa_65, slh_dsa_sha2_192s: d.key.slh_dsa_sha2_192s,
      valid_from: '2026-01-01T00:00:00Z', valid_until: '2028-01-01T00:00:00Z', revoked: false },
  }
  const at = new Date('2026-12-11T11:00:00Z')
  for (const v of d.vectors) {
    it(`${v.name}: ${v.expect}`, () => {
      const aud = 'gate.vectors.example'
      const code = v.label === 'AT1C/mandate/v1'
        ? checkModeRecord(v.object, { audience: aud, pinned: vpinned, now: at, category: 'money' })
        : v.label === 'AT1C/mandate-cancel/v1'
          ? checkCancel(v.object, { audience: aud, pinned: vpinned, now: at })
          : checkGatePolicy(v.object, { audience: aud, pinned: vpinned, now: at })
      if (v.expect === 'valid') expect(code).toBe('OK')
      else expect(code).not.toBe('OK')
    })
  }
})
