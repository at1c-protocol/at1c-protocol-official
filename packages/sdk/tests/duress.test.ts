// Stage 3, the duress code (spec/identity-log.md §12): alarm keys, protective mode, sealed notes, the approver's
// 'duress' answer, and gates pausing standing records. Scenarios come from spec/test-vectors/identity-log-v1-duress.json
// (made by tools/gen-identity-vectors-b3.mjs; checked independently by tools/check_identity_vectors.py and
// tools/check_duress_vectors.py). All keys are THROWAWAY test keys.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
  replayIdentity, identityAuthority, identityDualKeys, identityGuardians, identityProtected, identityAlarmKeys,
  identityPausedAuthorities, dualKeygen, signStatement, entryDigest,
  type LogEntry, type WitnessStatement, type DualKeyPair,
} from '../src/identityLog'
import { alarmKeygen, makeNote, sealNote, openNote, FileNoteMailbox, NOTE_SIZE } from '../src/duressNote'
import { LocalKeyApprover } from '../src/approver'
import { ModeGate } from '../src/approvalModes'
import { Gate, MemoryNonceStore, NO_REVOCATIONS } from '../src/gate'

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/identity-log-v1-duress.json'), 'utf-8'))
const E = (n: string): LogEntry => structuredClone(V.entries[n])
const S = (n: string): WitnessStatement => structuredClone(V.statements[n])
const K = (n: string) => V.keys[n]
const nameOf = (keyId: string) => Object.keys(V.keys).find((n) => V.keys[n].key_id === keyId)
const scenario = (name: string) => V.scenarios.find((s: any) => s.name === name)
type X = { entries: LogEntry[]; statements: WitnessStatement[]; now: Date }
const run = (name: string, change: (x: X) => void = () => {}) => {
  const s = scenario(name)
  const x: X = { entries: s.entries.map(E), statements: s.statements.map(S), now: new Date(s.now) }
  change(x)
  return replayIdentity({ entries: x.entries, statements: x.statements, now: x.now })
}
const current = (r: ReturnType<typeof run>) =>
  r.state ? Object.entries(r.state.devices).filter(([, d]) => d.until === undefined).map(([k]) => nameOf(k)!).sort() : []
const pairs: Record<string, DualKeyPair> = {}
const pair = (n: string) => (pairs[n] ??= dualKeygen({
  ml_dsa_65: new Uint8Array(Buffer.from(K(n).seeds_THROWAWAY.ml_dsa_65, 'hex')),
  slh_dsa_sha2_192s: new Uint8Array(Buffer.from(K(n).seeds_THROWAWAY.slh_dsa_sha2_192s, 'hex')),
}))
/** A changed entry needs its witness statements re-signed (slow: SLH-DSA) to reach the rule under test. */
const rewitness = (x: X, seq: number) => {
  const digest = entryDigest(x.entries[seq - 1])
  x.statements = x.statements.map((st) => st.seq !== seq ? st :
    signStatement({ id: st.id, kind: st.kind, seq, digest, at: new Date(st.at) }, pair(nameOf(st.signature.key)!)))
}
const alarmSecret = (t: string) => alarmKeygen(new Uint8Array(Buffer.from(V.alarm_keys[t].seed_THROWAWAY, 'hex'))).secretKey
const LONG = 120000
const T0 = Date.parse('2026-12-01T10:00:00Z')
const day = (n: number) => new Date(T0 + n * 86400000)

describe('duress vectors', () => {
  for (const s of V.scenarios) {
    it(`scenario: ${s.name}`, () => {
      const r = run(s.name)
      const x = s.expect
      expect(r.code).toBe(x.code)
      if (x.current) expect(current(r)).toEqual([...x.current].sort())
      if (x.protected !== undefined) expect(identityProtected(r)).toBe(x.protected)
      if (x.protected_by) expect(r.state!.protectedBy).toBe(K(x.protected_by).key_id)
      if (x.alarm_keys !== undefined) expect(identityAlarmKeys(r).length).toBe(x.alarm_keys)
      if (x.pending_seq) expect(r.pending?.seq).toBe(x.pending_seq)
    })
  }
})

describe('alarm keys', () => {
  const change = (f: (keys: any[]) => void) => run('alarm-keys-set', (x) => f(x.entries[1].body.keys))
  it('a proof that belongs to another key is refused (BAD_SIGNATURE)', () => {
    expect(change((k) => { [k[0].proof, k[1].proof] = [k[1].proof, k[0].proof] }).code).toBe('BAD_SIGNATURE')
  })
  it('an alarm key moved to another trusted person is refused (BAD_SIGNATURE)', () => {
    expect(change((k) => { [k[0].ml_kem_768, k[1].ml_kem_768] = [k[1].ml_kem_768, k[0].ml_kem_768] }).code).toBe('BAD_SIGNATURE')
  })
  it('someone not on the trusted list cannot hold an alarm key (NOT_LISTED)', () => {
    expect(change((k) => { k[0].trusted_key = K('stranger').public }).code).toBe('NOT_LISTED')
  })
  it('one key per person, and it must be an ML-KEM-768 public key (SCHEMA)', () => {
    expect(change((k) => { k[1] = structuredClone(k[0]) }).code).toBe('SCHEMA')
    expect(change((k) => { k[0].ml_kem_768 = k[0].ml_kem_768.slice(0, -4) }).code).toBe('SCHEMA')
  })
  it('a person removed from the trusted list no longer receives notes', () => {
    const r = run('alarm-keys-set')
    r.state!.trusted!.members = r.state!.trusted!.members.filter((m) => m !== K('t3').key_id)
    expect(identityAlarmKeys(r).map((a) => nameOf(a.trusted))).toEqual(['t1', 't2'])
  })
})

describe('protective mode', () => {
  it('only a trusted person may protect (NOT_LISTED)', () => {
    const r = run('protected-at-once', (x) => {
      x.entries[2].body.by = K('stranger').public
      x.entries[2].signatures[0].key = K('stranger').key_id
      rewitness(x, 3)
    })
    expect(r.code).toBe('NOT_LISTED')
  }, LONG)
  it('stand-down needs enough trusted people (WRONG_SIGNER)', () => {
    const r = run('stand-down-effective', (x) => { x.entries[3].body.trusted_keys = [K('t1').public]; x.entries[3].signatures.pop() })
    expect(r.code).toBe('WRONG_SIGNER')
  })
  it('stand-down must be signed first by a device, not by a trusted person alone', () => {
    const r = run('stand-down-effective', (x) => { x.entries[3].signatures[0] = { ...x.entries[3].signatures[1] } })
    expect(r.code).toBe('WRONG_SIGNER')
  })
  it('while protected, the identity\'s standing records are paused at gates; not otherwise', () => {
    const on = identityPausedAuthorities(run('protected-at-once'))
    expect(on.has(identityAuthority(V.identity_id, K('phone').key_id))).toBe(true)
    expect(on.has(identityAuthority(V.identity_id, K('laptop').key_id))).toBe(true)
    expect(identityPausedAuthorities(run('stand-down-effective')).size).toBe(0)
  })
})

describe('sealed notes', () => {
  const log = run('protected-at-once')
  const recipients = identityAlarmKeys(log)
  const phone = pair('phone')
  const rid = (c: string) => 'at1c_01KAAAAAAAAAAAAAAAAAAAAAA' + c
  it('the file\'s notes open, and say what they should', () => {
    for (const kind of ['ok', 'alarm']) {
      for (const s of V.notes[kind].sealed) {
        const t = Object.keys(V.alarm_keys).find((t) => V.alarm_keys[t].trusted === s.to)!
        const o = openNote(s, { trusted: s.to, secretKey: alarmSecret(t) }, log)
        expect(o).toMatchObject({ ok: true, status: kind, receipt_id: V.notes[kind].opened.receipt_id })
      }
    }
  })
  it('"ok" and "alarm" notes are exactly the same size, before and after sealing', () => {
    const a = makeNote({ id: V.identity_id, device: phone, status: 'ok', receipt_id: rid('C'), at: day(6) })
    const b = makeNote({ id: V.identity_id, device: phone, status: 'alarm', receipt_id: rid('D'), at: day(6) })
    expect(JSON.stringify(a).length).toBe(JSON.stringify(b).length)
    const sa = sealNote(a, recipients), sb = sealNote(b, recipients)
    expect(new Set([...sa, ...sb].map((s) => JSON.stringify(s).length)).size).toBe(1)
    expect(sa.length).toBe(3)
    expect(Buffer.from(sa[0].box, 'base64url').length).toBe(NOTE_SIZE + 16)
  })
  it('a note opens only for the person it is addressed to', () => {
    const s = sealNote(makeNote({ id: V.identity_id, device: phone, status: 'alarm', receipt_id: rid('E'), at: day(6) }), recipients)[0]
    expect(openNote(s, { trusted: K('t2').key_id, secretKey: alarmSecret('t2') }, log)).toEqual({ ok: false, code: 'NOT_FOR_ME' })
    expect(openNote(s, { trusted: s.to, secretKey: alarmSecret('t2') }, log)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
    const box = Buffer.from(s.box, 'base64url'); box[50] ^= 1
    expect(openNote({ ...s, box: box.toString('base64url') }, { trusted: s.to, secretKey: alarmSecret('t1') }, log)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
    expect(openNote({ ...s, to: K('t2').key_id }, { trusted: K('t2').key_id, secretKey: alarmSecret('t2') }, log)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
  })
  it('a note from a device that was not a device at that time is refused (UNKNOWN_DEVICE)', () => {
    const removed = run('removing-a-device-allowed-while-protected') // the laptop was removed at day 7 + 1 h
    const late = sealNote(makeNote({ id: V.identity_id, device: pair('laptop'), status: 'ok', receipt_id: rid('F'), at: day(8) }), recipients)[0]
    expect(openNote(late, { trusted: late.to, secretKey: alarmSecret('t1') }, removed)).toEqual({ ok: false, code: 'UNKNOWN_DEVICE' })
    const early = sealNote(makeNote({ id: V.identity_id, device: pair('laptop'), status: 'ok', receipt_id: rid('G'), at: day(6) }), recipients)[0]
    expect(openNote(early, { trusted: early.to, secretKey: alarmSecret('t1') }, removed)).toMatchObject({ ok: true })
    const stranger = sealNote(makeNote({ id: V.identity_id, device: pair('stranger'), status: 'ok', receipt_id: rid('H'), at: day(6) }), recipients)[0]
    expect(openNote(stranger, { trusted: stranger.to, secretKey: alarmSecret('t1') }, log)).toEqual({ ok: false, code: 'UNKNOWN_DEVICE' })
  }, LONG)
  it('a note checked against another identity\'s log is refused (WRONG_ID)', () => {
    const s = sealNote(makeNote({ id: V.identity_id, device: phone, status: 'ok', receipt_id: rid('J'), at: day(6) }), recipients)[0]
    const otherId = { ...log, id: 'at1c-id:' + '0'.repeat(64) }
    expect(openNote(s, { trusted: s.to, secretKey: alarmSecret('t1') }, otherId)).toEqual({ ok: false, code: 'WRONG_ID' })
  })
  it('sealing with no alarm keys is refused (nobody could read it)', () => {
    expect(() => sealNote(makeNote({ id: V.identity_id, device: phone, status: 'ok', receipt_id: rid('K'), at: day(6) }), [])).toThrow()
  })
  it('the file mailbox keeps notes per person until collected', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-mail-'))
    try {
      const box = new FileNoteMailbox(dir)
      const sealed = sealNote(makeNote({ id: V.identity_id, device: phone, status: 'alarm', receipt_id: rid('M'), at: day(6) }), recipients)
      for (const s of sealed) box.post(s)
      const mine = box.collect(K('t1').key_id)
      expect(mine.length).toBe(1)
      expect(openNote(mine[0].note, { trusted: K('t1').key_id, secretKey: alarmSecret('t1') }, log)).toMatchObject({ ok: true, status: 'alarm' })
      box.remove(K('t1').key_id, mine[0].name)
      expect(box.collect(K('t1').key_id).length).toBe(0)
      expect(box.collect(K('t2').key_id).length).toBe(1)
      expect(() => box.collect('../etc')).toThrow()
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  })
})

describe('the approver\'s duress answer', () => {
  const req = { audience: 'gate.test', agent_id: 'agent:a', agent_public_key: 'AAAA', type: 'pay-bill', class: 'compensable' as const, resource: 'electric', payload: { amount_pence: 100 } }
  const seed = new Uint8Array(Buffer.from(K('phone').seeds_THROWAWAY.ml_dsa_65, 'hex'))
  const authority = identityAuthority(V.identity_id, K('phone').key_id)
  async function approveWith(answer: boolean | 'duress', hook?: (n: any) => void) {
    const seen: any[] = []
    const a = new LocalKeyApprover({ authority, seed, prompt: async () => answer, now: () => day(6), onNote: hook ?? ((n) => { seen.push(n) }) })
    return { bundle: await a.approve(req), seen }
  }
  it('a duress answer approves exactly like a yes; only the note differs', async () => {
    const normal = await approveWith(true)
    const duress = await approveWith('duress')
    expect(duress.bundle.receipt.decision).toBe('approved')
    expect(Object.keys(duress.bundle.receipt).sort()).toEqual(Object.keys(normal.bundle.receipt).sort())
    expect(JSON.stringify(duress.bundle.receipt).length).toBe(JSON.stringify(normal.bundle.receipt).length)
    expect(normal.seen).toEqual([{ status: 'ok', receipt_id: normal.bundle.receipt.receipt_id, decision: 'approved', at: day(6) }])
    expect(duress.seen).toEqual([{ status: 'alarm', receipt_id: duress.bundle.receipt.receipt_id, decision: 'approved', at: day(6) }])
    const pinned = { [authority]: { alg: 'ML-DSA-65' as const, public_key: K('phone').public.ml_dsa_65, valid_from: '2026-01-01T00:00:00Z', valid_until: '2027-12-31T00:00:00Z', revoked: false } }
    // A gate cannot tell them apart: both run.
    for (const b of [normal.bundle, duress.bundle]) {
      const gate = new Gate({ audience: 'gate.test', pinned, allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS, now: () => day(6) })
      expect(await gate.run({ agent_id: req.agent_id, type: req.type, resource: req.resource }, b, () => 'done')).toMatchObject({ status: 'executed' })
    }
  })
  it('a denial also sends a note, so whether a note goes out says nothing', async () => {
    const r = await approveWith(false)
    expect(r.bundle.receipt.decision).toBe('denied')
    expect(r.seen.map((n) => n.status)).toEqual(['ok'])
  })
  it('a note that fails to send does not change the approval', async () => {
    const r = await approveWith('duress', () => { throw new Error('offline') })
    expect(r.bundle.receipt.decision).toBe('approved')
  })
  it('only true or "duress" approves; any other answer denies', async () => {
    const r = await approveWith('yes' as any)
    expect(r.bundle.receipt.decision).toBe('denied')
  })
})

describe('gates pause standing records while protected (spec §12.4)', () => {
  // The guardian records from the batch 2 file: a paused authority's standing record no longer runs.
  const B = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/identity-log-v1-batch2.json'), 'utf-8'))
  const s = B.scenarios.find((x: any) => x.name === 'guardian-starts-after-silence')
  const r = replayIdentity({ entries: s.entries.map((n: string) => B.entries[n]), statements: s.statements.map((n: string) => B.statements[n]), now: new Date(s.now) })
  const guardian = identityAuthority(B.identity_id, B.keys.guardian1.key_id)
  const recs = Object.values(B.gate.mode_records)
  const make = (paused: Set<string>) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-pause-'))
    const g = new ModeGate({ audience: B.gate.audience, pinned: identityDualKeys(r), stateDir: dir, records: () => recs as any,
      guardians: () => identityGuardians(r), paused: () => paused, now: () => new Date(T0 + 40 * 86400000) })
    expect(g.offerPolicy(B.gate.policy)).toBe('ACCEPTED')
    return { g, dir }
  }
  it('paused: the standing record asks (PROTECTED); the block still blocks', () => {
    const { g, dir } = make(new Set([guardian]))
    try {
      expect(g.decide({ agent_id: 'agent-1', type: 'pay-bill', resource: 'electric' }, { amount_pence: 12000 })).toMatchObject({ result: 'ASK', reason: 'PROTECTED' })
      expect(g.isBlocked({ agent_id: 'agent-1', type: 'close-account', resource: 'bank' })).toBe(B.gate.mode_records.guardian_never.record_id)
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, LONG)
  it('not paused: the same record runs', () => {
    const { g, dir } = make(new Set())
    try {
      expect(g.decide({ agent_id: 'agent-1', type: 'pay-bill', resource: 'electric' }, { amount_pence: 12000 }).result).toBe('RUN_STANDING')
    } finally { fs.rmSync(dir, { recursive: true, force: true }) }
  }, LONG)
})
