// Identity log, format 1, batch 2 (spec/identity-log.md part 2): check-in, heirs, guardian, recover, and the
// guardian rules at the gates. The scenarios come from spec/test-vectors/identity-log-v1-batch2.json (made by
// tools/gen-identity-vectors-b2.mjs; digests, IDs, signer order and both signature halves are checked independently
// by tools/check_identity_vectors.py). Signing with SLH-DSA-SHA2-192s takes seconds, so these tests change
// ready-made entries rather than sign new ones. All keys are THROWAWAY test keys.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
  replayIdentity, identityPinnedKeys, identityAuthority, identityRoles, identityDualKeys, identityGuardians,
  dualKeygen, signStatement, entryDigest, type DualKeyPair,
  type LogEntry, type WitnessStatement, type ReplayResult,
} from '../src/identityLog'
import { ModeGate, makeModeRecord } from '../src/approvalModes'
import { LocalKeyApprover } from '../src/approver'
import { Gate, MemoryNonceStore, NO_REVOCATIONS, guardianReceiptRule } from '../src/gate'

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/identity-log-v1-batch2.json'), 'utf-8'))
const E = (n: string): LogEntry => structuredClone(V.entries[n])
const S = (n: string): WitnessStatement => structuredClone(V.statements[n])
const K = (n: string) => V.keys[n]
const nameOf = (keyId: string) => Object.keys(V.keys).find((n) => V.keys[n].key_id === keyId)
const current = (r: ReplayResult) =>
  r.state ? Object.entries(r.state.devices).filter(([, d]) => d.until === undefined).map(([k]) => nameOf(k)!).sort() : []
const scenario = (name: string) => V.scenarios.find((s: any) => s.name === name)
const logsOf = (h: any) => h && Object.fromEntries(Object.entries(h).map(([id, l]: [string, any]) => [id, { entries: l.entries.map(E), statements: l.statements.map(S) }]))
type X = { entries: LogEntry[]; statements: WitnessStatement[]; others: LogEntry[]; heirLogs?: any; now: Date }
const run = (name: string, change: (x: X) => void = () => {}) => {
  const s = scenario(name)
  const x: X = { entries: s.entries.map(E), statements: s.statements.map(S), others: (s.other_entries ?? []).map(E), heirLogs: logsOf(s.heir_logs), now: new Date(s.now) }
  change(x)
  return replayIdentity({ entries: x.entries, statements: x.statements, otherEntries: x.others, heirLogs: x.heirLogs, now: x.now })
}
const flip = (b64: string) => {
  const b = Buffer.from(b64, 'base64url')
  b[10] ^= 1
  return b.toString('base64url')
}
/** A changed entry has a new digest, so its witness statements no longer match it. Re-sign them (same witnesses,
 *  same times) so the test reaches the rule it is about, not the witness check. Slow: SLH-DSA signing. */
const pairs: Record<string, DualKeyPair> = {}
const pair = (n: string) => (pairs[n] ??= dualKeygen({
  ml_dsa_65: new Uint8Array(Buffer.from(K(n).seeds_THROWAWAY.ml_dsa_65, 'hex')),
  slh_dsa_sha2_192s: new Uint8Array(Buffer.from(K(n).seeds_THROWAWAY.slh_dsa_sha2_192s, 'hex')),
}))
const rewitness = (x: X, seq: number) => {
  const digest = entryDigest(x.entries[seq - 1])
  x.statements = x.statements.map((st) => st.seq !== seq ? st :
    signStatement({ id: st.id, kind: st.kind, seq, digest, at: new Date(st.at) }, pair(nameOf(st.signature.key)!)))
}
const LONG = 120000
const D = 86400000
const T0 = Date.parse('2026-12-01T10:00:00Z')
const day = (n: number) => new Date(T0 + n * D)

describe('identity log batch 2 vectors', () => {
  for (const s of V.scenarios) {
    it(`scenario: ${s.name}`, () => {
      const r = run(s.name)
      expect(r.code).toBe(s.expect.code)
      const x = s.expect
      if (x.current) expect(current(r)).toEqual([...x.current].sort())
      if (x.next_spare) expect(r.state!.nextSpare).toBe(K(x.next_spare).key_id)
      if (x.pending_seq) expect(r.pending?.seq).toBe(x.pending_seq)
      if (x.heirs !== undefined) expect(r.state!.heirs?.heirs.length ?? 0).toBe(x.heirs)
      if (x.guardian_setting !== undefined) expect(!!r.state!.guardianSetting).toBe(x.guardian_setting)
      if (x.succeeded !== undefined) expect(!!r.state!.succeededAt).toBe(x.succeeded)
      if (x.guardians_ever !== undefined) expect(r.state!.guardians.length).toBe(x.guardians_ever)
      if (x.guardian_active !== undefined) {
        const active = r.state!.guardians.filter((g) => g.until === undefined).map((g) => nameOf(g.keyId))
        expect(active).toEqual(x.guardian_active === null ? [] : [x.guardian_active])
      }
      if (x.roles) for (const [n, role] of Object.entries(x.roles)) expect(r.state!.devices[K(n).key_id].role).toBe(role)
    })
  }
})

describe('who may start a guardianship', () => {
  it('one trusted person is not enough (the threshold is 2)', () => {
    const r = run('guardian-starts-after-silence', (x) => { x.entries[3].body.trusted_keys = [K('t1').public]; x.entries[3].signatures.pop(); rewitness(x, 4) })
    expect(r.code).toBe('WRONG_SIGNER')
  }, LONG)
  it('someone who is not a named guardian is refused (NOT_LISTED)', () => {
    const r = run('guardian-starts-after-silence', (x) => { x.entries[3].body.guardian = K('stranger').public; rewitness(x, 4) })
    expect(r.code).toBe('NOT_LISTED')
  }, LONG)
  it('a trusted key not in the trusted list is refused', () => {
    const r = run('guardian-starts-after-silence', (x) => { x.entries[3].body.trusted_keys = [K('t1').public, K('stranger').public]; rewitness(x, 4) })
    expect(r.code).toBe('WRONG_SIGNER')
  }, LONG)
  it('a broken co-signature half fails (BAD_SIGNATURE)', () => {
    for (const half of ['ml_dsa_65', 'slh_dsa_sha2_192s'] as const) {
      const r = run('guardian-starts-after-silence', (x) => { x.entries[3].signatures[2][half] = flip(x.entries[3].signatures[2][half]) })
      expect(r.code).toBe('BAD_SIGNATURE')
    }
  })
  it('a co-signer never counts as a witness for the entry it signed', () => {
    // t1 also "witnesses" the guardian start, in place of w2: only w1 counts, so it is not witnessed.
    const r = run('guardian-starts-after-silence', (x) => {
      x.statements = x.statements.filter((s) => !(s.seq === 4 && s.signature.key === K('w2').key_id))
    })
    expect(r.code).toBe('NOT_WITNESSED')
  })
})

describe('who may claim as an heir', () => {
  it('co-signatures out of order are refused', () => {
    const r = run('heir-succeeds', (x) => { const s = x.entries[3].signatures; [s[1], s[2]] = [s[2], s[1]] })
    expect(r.code).toBe('WRONG_SIGNER')
  })
  it('a broken signature from the professional fails (BAD_SIGNATURE)', () => {
    const r = run('heir-succeeds', (x) => { x.entries[3].signatures[3].ml_dsa_65 = flip(x.entries[3].signatures[3].ml_dsa_65) })
    expect(r.code).toBe('BAD_SIGNATURE')
  })
  it('a claimant who is not the heir named at that place is refused (NOT_LISTED)', () => {
    const r = run('heir-succeeds', (x) => { x.entries[3].body.heir = 1; rewitness(x, 4) })
    expect(r.code).toBe('NOT_LISTED')
  }, LONG)
  it('a professional who is not the named one is refused (NOT_LISTED)', () => {
    const r = run('heir-succeeds', (x) => { x.entries[3].body.professional_key = K('stranger').public; rewitness(x, 4) })
    expect(r.code).toBe('NOT_LISTED')
  }, LONG)
  it('an heir must bring fresh keys: reusing an old device is refused (SCHEMA)', () => {
    const r = run('heir-succeeds', (x) => { x.entries[3].body.heir_keys = [K('phone').public]; rewitness(x, 4) })
    expect(r.code).toBe('SCHEMA')
  }, LONG)
  it('the heir log must be the named identity: another log is refused (HEIR_LOG_REFUSED)', () => {
    const r = run('heir-succeeds', (x) => {
      const [id] = Object.keys(x.heirLogs)
      x.heirLogs = { [id]: { entries: [E('create')], statements: [S('create.w1'), S('create.w2')] } }
    })
    expect(r.code).toBe('HEIR_LOG_REFUSED')
  })
  it('a stranger cannot veto a claim', () => {
    const r = run('trusted-person-vetoes-heir', (x) => { x.entries[4].body.by = K('stranger').public })
    expect(r.code).toBe('WRONG_SIGNER')
  })
  it('a later heir cannot veto an earlier heir', () => {
    // The charity (heir 2) tries to veto the first heir's claim.
    const r = run('trusted-person-vetoes-heir', (x) => { x.entries[4].body.by = K('charity').public })
    expect(r.code).toBe('WRONG_SIGNER')
  })
})

describe('the settings themselves', () => {
  const heirs = (change: (b: any) => void) => run('heirs-and-guardian-set', (x) => change(x.entries[1].body))
  it('heir silence under 90 days, or a claim window under 30 days, is refused (SCHEMA)', () => {
    expect(heirs((b) => { b.quiet_s = 86400 }).code).toBe('SCHEMA')
    expect(heirs((b) => { b.claim_window_s = 86400 }).code).toBe('SCHEMA')
  })
  it('only an identity can carry its line; a single key with line: true is refused', () => {
    expect(heirs((b) => { b.heirs[1].line = true }).code).toBe('SCHEMA')
  })
  it('at most 8 heirs, each once', () => {
    expect(heirs((b) => { b.heirs = Array.from({ length: 9 }, (_, i) => ({ who: 'k:' + String(i).repeat(64).slice(0, 64), line: false })) }).code).toBe('SCHEMA')
    expect(heirs((b) => { b.heirs = [b.heirs[1], b.heirs[1]] }).code).toBe('SCHEMA')
  })
  it('guardian silence under 7 days is refused (SCHEMA)', () => {
    expect(run('heirs-and-guardian-set', (x) => { x.entries[2].body.quiet_s = 3600; rewitness(x, 3) }).code).toBe('SCHEMA')
  }, LONG)
  it('set-heirs signed by someone other than a current device is refused', () => {
    expect(run('heirs-and-guardian-set', (x) => { x.entries[1].signatures[0].key = K('t1').key_id }).code).toBe('WRONG_SIGNER')
  })
})

describe('what a gate sees', () => {
  it('roles: the owner\'s devices, then the heir\'s after succeed', () => {
    const before = identityRoles(run('heirs-and-guardian-set'))
    expect(Object.values(before)).toEqual(['owner', 'owner'])
    const after = run('heir-succeeds')
    expect(identityRoles(after)[identityAuthority(V.identity_id, K('heir_newphone').key_id)]).toBe('heir')
  })
  it('after succeed the owner\'s old devices are ended', () => {
    const r = run('heir-succeeds')
    const phone = identityPinnedKeys(r)[identityAuthority(V.identity_id, K('phone').key_id)]
    expect(phone.valid_until).not.toBe('9999-12-31T23:59:59Z')
  })
  it('a guardian is never among the ordinary pinned keys (a gate unaware of roles refuses them)', () => {
    const r = run('guardian-starts-after-silence')
    const ga = identityAuthority(V.identity_id, K('guardian1').key_id)
    expect(identityPinnedKeys(r)[ga]).toBeUndefined()
    expect(identityDualKeys(r)[ga]).toBeUndefined()
    expect(identityGuardians(r)[ga].key.valid_until).toBe('9999-12-31T23:59:59Z')
  })
  it('when the owner is back, the guardian\'s key ends', () => {
    const r = run('owner-back-ends-guardianship')
    const g = identityGuardians(r)[identityAuthority(V.identity_id, K('guardian1').key_id)]
    expect(g.key.valid_until).toBe('2027-01-15T10:00:00Z')
  })
})

describe('guardian records at the approval-modes gate (spec B4)', () => {
  const R = V.gate.mode_records
  const ids = Object.fromEntries(Object.entries(R).map(([n, r]: [string, any]) => [n, r.record_id]))
  function gateFor(scenarioName: string, at: Date) {
    const r = run(scenarioName)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-guard-'))
    const g = new ModeGate({
      audience: V.gate.audience, pinned: identityDualKeys(r), stateDir: dir,
      records: () => Object.values(R), guardians: () => identityGuardians(r), now: () => at,
    })
    expect(g.offerPolicy(V.gate.policy)).toBe('ACCEPTED')
    return { g, dir }
  }
  const pay = (resource: string) => ({ agent_id: 'agent-1', type: 'pay-bill', resource })

  it('a standing record inside the guardian\'s scope runs; the one over the cap and the one on another bill do not', () => {
    const { g, dir } = gateFor('guardian-starts-after-silence', day(40))
    try {
      expect(g.decide(pay('electric'), { amount_pence: 12000 })).toMatchObject({ result: 'RUN_STANDING', record_id: ids.guardian_standing_in_scope })
      // The in-scope record allows 150.00 a month; the over-cap record (500.00) must not take over.
      expect(g.decide(pay('electric'), { amount_pence: 12000 })).toMatchObject({ result: 'ASK', reason: 'OVER_PERIOD_CAP' })
      expect(g.decide(pay('phone-bill'), { amount_pence: 500 }).result).toBe('ASK')
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, 120000)

  it('a guardian\'s "everyday" record never counts', () => {
    const { g, dir } = gateFor('guardian-starts-after-silence', day(40))
    try {
      expect(g.decide({ agent_id: 'agent-1', type: 'read-news', resource: 'bbc' }, {}).result).toBe('ASK')
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, 120000)

  it('a guardian\'s block works, and still works after the owner is back; their standing record stops', () => {
    const during = gateFor('guardian-starts-after-silence', day(40))
    try {
      expect(during.g.isBlocked({ agent_id: 'agent-1', type: 'close-account', resource: 'bank' })).toBe(ids.guardian_never)
    } finally { fs.rmSync(during.dir, { recursive: true, force: true }) }
    const after = gateFor('owner-back-ends-guardianship', day(46))
    try {
      expect(after.g.isBlocked({ agent_id: 'agent-1', type: 'close-account', resource: 'bank' })).toBe(ids.guardian_never)
      expect(after.g.decide(pay('electric'), { amount_pence: 12000 }).result).toBe('ASK')
    } finally { fs.rmSync(after.dir, { recursive: true, force: true }) }
  }, 120000)

  it('before the guardianship starts, nothing the guardian signed counts', () => {
    const { g, dir } = gateFor('heirs-and-guardian-set', day(40))
    try {
      expect(g.isBlocked({ agent_id: 'agent-1', type: 'close-account', resource: 'bank' })).toBe(null)
      expect(g.decide(pay('electric'), { amount_pence: 12000 }).result).toBe('ASK')
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, 120000)
})

describe('the owner\'s records after an heir takes over (spec B2.5)', () => {
  it('the owner\'s block keeps blocking; the owner\'s standing record stops (an ending never widens)', () => {
    const r = run('heir-succeeds')
    const phone = pair('phone')
    const signer = { authority: identityAuthority(V.identity_id, phone.keyId), ml_dsa_65: phone.secret.ml_dsa_65, slh_dsa_sha2_192s: phone.secret.slh_dsa_sha2_192s }
    const common = { audience: V.gate.audience, agent_id: 'agent-1', issued_at: day(100), signer }
    const never = makeModeRecord({ ...common, mode: 'never', type: 'close-account', resources: ['bank'], expires_at: day(400), category: 'higher' }).record
    const standing = makeModeRecord({ ...common, mode: 'standing', type: 'pay-bill', resources: ['electric'], limits: { period: 'month', count_per_period: 1, per_action_max: 1000, per_period_max: 1000 }, expires_at: day(180), category: 'money' }).record
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-heir-'))
    try {
      const gate = (at: Date) => new ModeGate({ audience: V.gate.audience, pinned: identityDualKeys(r), stateDir: dir, records: () => [never, standing], now: () => at })
      const alive = gate(day(120))
      expect(alive.offerPolicy(V.gate.policy)).toBe('ACCEPTED')
      expect(alive.decide({ agent_id: 'agent-1', type: 'pay-bill', resource: 'electric' }, { amount_pence: 500 }).result).toBe('RUN_STANDING')
      const after = gate(day(230))
      expect(after.isBlocked({ agent_id: 'agent-1', type: 'close-account', resource: 'bank' })).toBe(never.record_id)
      expect(after.decide({ agent_id: 'agent-1', type: 'pay-bill', resource: 'electric' }, { amount_pence: 500 }).result).toBe('ASK')
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, LONG)
})

describe('guardian one-off approvals at the receipt gate (spec B4)', () => {
  const seed = (n: string) => new Uint8Array(Buffer.from(V.keys[n].seeds_THROWAWAY.ml_dsa_65, 'hex'))
  const AUD = 'gate.test.example'
  const categories: Record<string, string> = { 'read-news': 'everyday', 'pay-bill': 'money' }
  async function check(type: string, signer: string, withRule = true) {
    const r = run('guardian-starts-after-silence')
    const now = day(40)
    const authority = identityAuthority(V.identity_id, K(signer).key_id)
    const guardians = identityGuardians(r)
    const pinned: Record<string, any> = { ...identityPinnedKeys(r) }
    for (const [a, g] of Object.entries(guardians)) pinned[a] = g.key
    const approver = new LocalKeyApprover({ authority, seed: seed(signer), prompt: async () => true, now: () => now })
    const req = { audience: AUD, agent_id: 'agent:a', agent_public_key: 'AAAA', type, class: 'compensable' as const, resource: 'r', payload: { x: 1 } }
    const bundle = await approver.approve(req)
    const gate = new Gate({
      audience: AUD, pinned, allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS, now: () => now,
      ...(withRule ? { allowAuthority: guardianReceiptRule(() => new Set(Object.keys(guardians)), (t) => categories[t] ?? 'higher') } : {}),
    })
    return gate.run({ agent_id: req.agent_id, type: req.type, resource: req.resource }, bundle, () => 'done')
  }
  it('a guardian may approve an everyday action', async () => {
    expect((await check('read-news', 'guardian1')).status).toBe('executed')
  })
  it('a guardian may not approve a money action one-off (NOT_PERMITTED)', async () => {
    expect(await check('pay-bill', 'guardian1')).toEqual({ status: 'refused', code: 'NOT_PERMITTED' })
  })
  it('the owner\'s devices are not limited by the rule', async () => {
    expect((await check('pay-bill', 'phone')).status).toBe('executed')
  })
})
