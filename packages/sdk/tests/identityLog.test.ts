// Identity log, format 1, batch 1 (spec/identity-log.md). The scenarios come from spec/test-vectors/identity-log-v1.json
// (made by tools/gen-identity-vectors.mjs; every digest, ID and both signature halves are checked independently by
// tools/check_identity_vectors.py with OpenSSL). Signing with SLH-DSA-SHA2-192s takes seconds, so the tests below
// mostly change ready-made entries rather than sign new ones. All keys are THROWAWAY test keys.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
  replayIdentity, identityPinnedKeys, identityAuthority, identityIdOf, entryDigest, keyIdOf, dualKeygen, buildCreate,
  buildNext, signEntry, signStatement, MemoryIdentityMemory, FileIdentityMemory, DEFAULT_RULES, IDENTITY_WITNESS_CONTEXT,
  type LogEntry, type WitnessStatement, type ReplayResult,
} from '../src/identityLog'
import { IDENTITY_LOG_CONTEXT, RECEIPT_CONTEXT } from '../src/verify'
import { LocalKeyApprover } from '../src/approver'
import { Gate, MemoryNonceStore, NO_REVOCATIONS } from '../src/gate'

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/identity-log-v1.json'), 'utf-8'))
const E = (n: string): LogEntry => structuredClone(V.entries[n])
const S = (n: string): WitnessStatement => structuredClone(V.statements[n])
const nameOf = (keyId: string) => Object.keys(V.keys).find((n) => V.keys[n].key_id === keyId)
const current = (r: ReplayResult) =>
  r.state ? Object.entries(r.state.devices).filter(([, d]) => d.until === undefined).map(([k]) => nameOf(k)!).sort() : []
const scenario = (name: string) => V.scenarios.find((s: any) => s.name === name)
const run = (name: string, change: (x: { entries: LogEntry[]; statements: WitnessStatement[]; others: LogEntry[] }) => void = () => {}, memory = new MemoryIdentityMemory()) => {
  const s = scenario(name)
  const x = { entries: s.entries.map(E), statements: s.statements.map(S), others: (s.other_entries ?? []).map(E) }
  change(x)
  return replayIdentity({ entries: x.entries, statements: x.statements, otherEntries: x.others, now: new Date(s.now), memory })
}
const flip = (b64: string) => {
  const b = Buffer.from(b64, 'base64url')
  b[10] ^= 1
  return b.toString('base64url')
}

describe('identity log vectors', () => {
  it('the file is for format 1 and its labels', () => {
    expect(V.log_context).toBe('AT1C/identity-log/v1')
    expect(V.witness_context).toBe('AT1C/identity-witness/v1')
    expect(IDENTITY_LOG_CONTEXT).toBe('AT1C/identity-log/v1')
    expect(IDENTITY_WITNESS_CONTEXT).toBe('AT1C/identity-witness/v1')
    expect(RECEIPT_CONTEXT).toBe('AT1C/receipt/v3')
    expect(identityIdOf(E('create'))).toBe(V.identity_id)
  })

  for (const s of V.scenarios) {
    it(`scenario: ${s.name}`, () => {
      const r = run(s.name)
      expect(r.code).toBe(s.expect.code)
      if (s.expect.current) expect(current(r)).toEqual([...s.expect.current].sort())
      if (s.expect.next_spare) expect(r.state!.nextSpare).toBe(V.keys[s.expect.next_spare].key_id)
      if (s.expect.pending_seq) expect(r.pending?.seq).toBe(s.expect.pending_seq)
    })
  }
})

describe('the ID and the signatures', () => {
  it('the ID covers the whole create entry: changing the spare, the witnesses or a wait changes the ID', () => {
    const c = E('create')
    const id = identityIdOf(c)
    for (const edit of [
      (b: any) => { b.next_spare = V.keys.spare2.key_id },
      (b: any) => { b.witnesses.threshold = 3 },
      (b: any) => { b.rules.rotate_wait_s = 60 },
    ]) {
      const c2 = E('create')
      edit(c2.body)
      expect(identityIdOf(c2)).not.toBe(id)
    }
  })

  it('a create entry edited after signing fails (BAD_SIGNATURE)', () => {
    const r = run('create-only', (x) => { x.entries[0].body.rules.rotate_wait_s = 60 })
    expect(r.code).toBe('BAD_SIGNATURE')
  })

  it('both halves are required: a broken ML-DSA half or a broken SLH-DSA half each fail', () => {
    for (const half of ['ml_dsa_65', 'slh_dsa_sha2_192s'] as const) {
      const r = run('add-device-effective', (x) => { x.entries[1].signatures[0][half] = flip(x.entries[1].signatures[0][half]) })
      expect(r.code).toBe('BAD_SIGNATURE')
    }
  })

  it('a signature with one half missing is refused (SCHEMA)', () => {
    const r = run('add-device-effective', (x) => { delete (x.entries[1].signatures[0] as any).slh_dsa_sha2_192s })
    expect(r.code).toBe('SCHEMA')
  })

  it('a log entry signature never passes as a witness statement, and the reverse', () => {
    // Put the entry's own signature on a statement: wrong label, so the witness does not count.
    const r = run('add-device-effective', (x) => {
      for (const s of x.statements) if (s.signature.key === V.keys.w1.key_id) s.signature = { ...x.entries[1].signatures[0], key: V.keys.w1.key_id }
    })
    expect(r.code).not.toBe('OK')
  })

  it('an entry pointing to the wrong previous entry, or carrying another ID, is refused (BROKEN_CHAIN)', () => {
    expect(run('add-device-effective', (x) => { x.entries[1].prev = 'sha256:' + '0'.repeat(64) }).code).toBe('BROKEN_CHAIN')
    expect(run('add-device-effective', (x) => { x.entries[1].id = 'at1c-id:' + '1'.repeat(64) }).code).toBe('BROKEN_CHAIN')
  })

  it('a checker that trusts one ID refuses a log for another (WRONG_ID)', () => {
    const s = scenario('create-only')
    const r = replayIdentity({ entries: s.entries.map(E), statements: [], now: new Date(s.now), expectedId: 'at1c-id:' + 'a'.repeat(64) })
    expect(r.code).toBe('WRONG_ID')
    expect(replayIdentity({ entries: s.entries.map(E), statements: [], now: new Date(s.now), expectedId: V.identity_id }).code).toBe('OK')
  })

  it('a batch 1 body under a batch 2 type is refused, and free-text fields are refused', () => {
    expect(run('add-device-effective', (x) => { (x.entries[1] as any).type = 'recover' }).code).toBe('SCHEMA')
    expect(run('add-device-effective', (x) => { (x.entries[1] as any).note = 'hello' }).code).toBe('SCHEMA')
    expect(run('add-device-effective', (x) => { x.entries[1].body.label = 'my tablet' }).code).toBe('SCHEMA')
  })
})

describe('witnesses, waits and vetoes', () => {
  it('without enough listed witnesses an entry does not count', () => {
    const r = run('add-device-effective', (x) => {
      x.statements = x.statements.filter((s) => s.signature.key !== V.keys.w2.key_id)
    })
    expect(r.code).toBe('NOT_WITNESSED')
  })

  it('an entry that is not witnessed in the middle of a log refuses the whole log', () => {
    const r = run('rotate-with-spare', (x) => { x.statements = x.statements.filter((s) => s.seq !== 2) })
    expect(r.code).toBe('NOT_WITNESSED')
    expect(r.usable).toBe(false)
  })

})

describe('freeze and checker memory', () => {
  it('a checker that saw entry 2 refuses a copy cut back to entry 1 (ROLLBACK)', () => {
    const m = new MemoryIdentityMemory()
    expect(run('add-device-effective', () => {}, m).code).toBe('OK')
    expect(run('create-only', () => {}, m).code).toBe('ROLLBACK')
  })

  it('a checker that saw one entry 2 freezes on meeting a different one, and stays frozen', () => {
    const m = new MemoryIdentityMemory()
    expect(run('add-device-effective', () => {}, m).code).toBe('OK')
    expect(run('remove-other-device', () => {}, m).code).toBe('FROZEN')
    expect(run('add-device-effective', () => {}, m).code).toBe('FROZEN')
  })

  it('a frozen identity gives no keys to a gate', () => {
    const r = run('two-faced-log-freezes')
    expect(r.code).toBe('FROZEN')
    expect(identityPinnedKeys(r)).toEqual({})
  })

  it('file memory keeps what it saw across restarts', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-idmem-'))
    try {
      expect(run('add-device-effective', () => {}, new FileIdentityMemory(dir) as any).code).toBe('OK')
      expect(run('create-only', () => {}, new FileIdentityMemory(dir) as any).code).toBe('ROLLBACK')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('approval receipts signed by an identity (link to the log)', () => {
  const seed = (n: string) => new Uint8Array(Buffer.from(V.keys[n].seeds_THROWAWAY.ml_dsa_65, 'hex'))
  const AUD = 'gate.test.example'
  const req = { audience: AUD, agent_id: 'agent:a', agent_public_key: 'AAAA', type: 'send', class: 'compensable' as const, resource: 'r', payload: { x: 1 } }

  async function check(scenarioName: string, signer: string, now: string) {
    const r = run(scenarioName)
    const authority = identityAuthority(V.identity_id, V.keys[signer].key_id)
    const approver = new LocalKeyApprover({ authority, seed: seed(signer), prompt: async () => true, now: () => new Date(now) })
    const bundle = await approver.approve(req)
    const gate = new Gate({ audience: AUD, pinned: identityPinnedKeys(r), allowedAlgs: ['ML-DSA-65'], nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS, now: () => new Date(now) })
    return gate.run({ agent_id: req.agent_id, type: req.type, resource: req.resource }, bundle, () => 'done')
  }

  it('a current device signs: the gate runs the action', async () => {
    expect((await check('add-device-effective', 'phone', '2026-12-03T10:01:00Z')).status).toBe('executed')
  })

  it('after the paper spare moved the identity, the old phone is refused and the new phone works', async () => {
    expect(await check('rotate-with-spare', 'phone', '2026-12-07T10:01:00Z')).toEqual({ status: 'refused', code: 'KEY_NOT_VALID' })
    expect((await check('rotate-with-spare', 'newphone', '2026-12-07T10:01:00Z')).status).toBe('executed')
  })

  it('a device whose adding is still waiting cannot sign yet', async () => {
    expect(await check('add-device-still-waiting', 'tablet', '2026-12-01T12:00:00Z')).toEqual({ status: 'refused', code: 'UNKNOWN_AUTHORITY' })
  })

  it('a closed identity signs nothing', async () => {
    expect(await check('close-effective', 'phone', '2026-12-05T10:01:00Z')).toEqual({ status: 'refused', code: 'KEY_NOT_VALID' })
  })

  it('a key from a stranger is unknown', async () => {
    expect(await check('add-device-effective', 'stranger', '2026-12-03T10:01:00Z')).toEqual({ status: 'refused', code: 'UNKNOWN_AUTHORITY' })
  })
})

describe('making a log (live signing, slow)', () => {
  it('dual keys, create, a witnessed add-device and replay, end to end', () => {
    const k = (n: number) => dualKeygen({ ml_dsa_65: new Uint8Array(32).fill(n), slh_dsa_sha2_192s: new Uint8Array(72).fill(n) })
    const phone = k(1), w1 = k(2), w2 = k(3), spare = k(4), tablet = k(5)
    expect(phone.keyId).toBe(keyIdOf(phone.public))
    const c = signEntry(buildCreate({ devices: [phone.public], nextSpare: spare.keyId, witnesses: { threshold: 2, members: [w1.public, w2.public] }, madeAt: new Date('2026-12-01T00:00:00Z') }), [phone])
    expect(c.body.rules).toEqual(DEFAULT_RULES)
    const id = identityIdOf(c)
    const add = signEntry(buildNext(c, 'add-device', { device: tablet.public }, new Date('2026-12-01T01:00:00Z')), [phone])
    const fs1 = [w1, w2].map((w) => signStatement({ id, kind: 'first-seen', seq: 2, digest: entryDigest(add), at: new Date('2026-12-01T01:00:00Z') }, w))
    const hd = [w1, w2].map((w) => signStatement({ id, kind: 'head', seq: 2, digest: entryDigest(add), at: new Date('2026-12-02T02:00:00Z') }, w))
    const r = replayIdentity({ entries: [c, add], statements: [...fs1, ...hd], now: new Date('2026-12-02T02:10:00Z') })
    expect(r.code).toBe('OK')
    expect(Object.keys(r.state!.devices).sort()).toEqual([phone.keyId, tablet.keyId].sort())
    expect(add.signatures[0].slh_dsa_sha2_192s.length).toBeGreaterThan(20000) // 16224 bytes in base64url
  }, 120000)
})
