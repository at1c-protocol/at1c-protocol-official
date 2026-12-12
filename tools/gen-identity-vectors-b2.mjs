// Writes spec/test-vectors/identity-log-v1-batch2.json: identity log batch 2 scenarios (heirs, guardian, recover,
// check-in) for the SDK tests and for independent checking (tools/check_identity_vectors.py checks every digest,
// ID, key ID and both signature halves with OpenSSL, for this file too).
//
//   node tools/gen-identity-vectors-b2.mjs [out.json]
//
// Needs the built SDK (cd packages/sdk && npm run build). AT1C_SDK overrides where it is loaded from (tests).
// Every key here comes from a fixed THROWAWAY seed so the file can be re-made. Never use these keys for anything.
// Slow on purpose: each SLH-DSA-SHA2-192s signature takes seconds.
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const sdk = require(process.env.AT1C_SDK || path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
const out = process.argv[2] || path.join(here, '..', 'spec', 'test-vectors', 'identity-log-v1-batch2.json')

const seed = (label, n) => {
  const b = Buffer.alloc(n)
  let i = 0, c = 0
  while (i < n) { const h = createHash('sha256').update(`AT1C identity-log batch 2 test vector THROWAWAY ${label} ${c++}`).digest(); h.copy(b, i); i += h.length }
  return new Uint8Array(b)
}
let randN = 0
const rand = (n) => seed('rand ' + randN++, n) // fixed "randomness" for record ids and nonces, so the file can be re-made
const keys = {}
const key = (name) => {
  if (!keys[name]) {
    const s = { ml_dsa_65: seed(name + ' ml', 32), slh_dsa_sha2_192s: seed(name + ' slh', 72) }
    keys[name] = { pair: sdk.dualKeygen(s), seeds: s }
    process.stderr.write(`key ${name}\n`)
  }
  return keys[name].pair
}

const T0 = Date.parse('2026-12-01T10:00:00Z')
const H = 3600 * 1000, D = 24 * H
const at = (msFromT0) => new Date(T0 + msFromT0)

const entries = {}
const statements = {}
const sign = (name, unsigned, signers) => {
  process.stderr.write(`entry ${name}\n`)
  entries[name] = sdk.signEntry(unsigned, signers.map(key))
  return entries[name]
}
const seen = (name, entry, id, kind, t, witnessNames) => {
  for (const w of witnessNames) {
    process.stderr.write(`statement ${name}.${w}\n`)
    statements[`${name}.${w}`] = sdk.signStatement({ id, kind, seq: entry.seq, digest: sdk.entryDigest(entry), at: at(t) }, key(w))
  }
  return witnessNames.map((w) => `${name}.${w}`)
}
const WS = ['w1', 'w2']

// ── Keys ──
const P = key('phone'), L = key('laptop'), W1 = key('w1'), W2 = key('w2'), W3 = key('w3'), S1 = key('spare1'), S2 = key('spare2')
const T1 = key('t1'), T2 = key('t2'), T3 = key('t3'), G1 = key('guardian1'), PRO = key('notary'), CH = key('charity')
const BP = key('bphone'), BS = key('bspare'), HN = key('heir_newphone'), HS = key('heir_spare'), CN = key('charity_device')
const CS = key('charity_spare'), RP = key('recovered_phone'), TAB = key('tablet'), X = key('stranger')
const witnesses = { threshold: 2, members: [W1.public, W2.public, W3.public] }

// ── The heir's line: identity C (one phone) is the heir of identity B. ──
const CP = key('cphone'), CSP = key('cspare'), CHD = key('c_heir_device'), CBS = key('c_b_spare'), LN = key('line_newphone'), LS = key('line_spare')
const createC = sign('c_create', sdk.buildCreate({ devices: [CP.public], nextSpare: CSP.keyId, witnesses, madeAt: at(0) }), ['cphone'])
const idC = sdk.identityIdOf(createC)
const sCreateC = seen('c_create', createC, idC, 'first-seen', 0, WS)

// ── The heir's own identity (B): one phone, same witnesses and trusted people. Shown beside the owner's log (spec B3). ──
const createB = sign('b_create', sdk.buildCreate({ devices: [BP.public], nextSpare: BS.keyId, witnesses, trusted: { threshold: 2, members: [T1.keyId, T2.keyId, T3.keyId] }, madeAt: at(0) }), ['bphone'])
const idB = sdk.identityIdOf(createB)
const sCreateB = seen('b_create', createB, idB, 'first-seen', 0, WS)
// B names C as heir; B then falls silent; at day 190 C claims B (30-day wait); B's identity passes to C's new device.
const bHeirs = sign('b_set_heirs', sdk.buildNext(createB, 'set-heirs', { heirs: [{ who: idC, line: false }], quiet_s: sdk.DEFAULT_HEIR_QUIET_S, claim_window_s: sdk.DEFAULT_CLAIM_WINDOW_S, wait_s: sdk.DEFAULT_SUCCEED_WAIT_S }, at(H)), ['bphone'])
const sBHeirs = seen('b_set_heirs', bHeirs, idB, 'first-seen', H, WS)
const bSucc = sign('b_succeed_by_c', sdk.buildNext(bHeirs, 'succeed', { heir: 0, claimant: CP.public, heir_keys: [CHD.public], next_spare: CBS.keyId, trusted_keys: [T1.public, T2.public] }, at(190 * D)), ['cphone', 't1', 't2'])
const sBSucc = seen('b_succeed_by_c', bSucc, idB, 'first-seen', 190 * D, WS)
const hBSucc = seen('b_succeed_by_c_head', bSucc, idB, 'head', 261 * D, WS)

// ── The owner's identity (A): phone and laptop; paper spare; trusted t1, t2, t3 (2 of 3). ──
const create = sign('create', sdk.buildCreate({
  devices: [P.public, L.public], nextSpare: S1.keyId, witnesses,
  trusted: { threshold: 2, members: [T1.keyId, T2.keyId, T3.keyId] }, madeAt: at(0),
}), ['phone', 'laptop'])
const id = sdk.identityIdOf(create)
const sCreate = seen('create', create, id, 'first-seen', 0, WS)

// set-heirs at +1 h (waits 72 h): first the heir's identity B (its line may claim), then a charity's single key.
const paper = 'sha256:' + createHash('sha256').update('THROWAWAY salt || letter of wishes').digest('hex')
const heirsBody = {
  heirs: [{ who: idB, line: true }, { who: CH.keyId, line: false }],
  quiet_s: sdk.DEFAULT_HEIR_QUIET_S, claim_window_s: sdk.DEFAULT_CLAIM_WINDOW_S, wait_s: sdk.DEFAULT_SUCCEED_WAIT_S,
  paper, professional: { key: PRO.keyId, required: false },
}
const setHeirs = sign('set_heirs', sdk.buildNext(create, 'set-heirs', heirsBody, at(H)), ['phone'])
const sSetHeirs = seen('set_heirs', setHeirs, id, 'first-seen', H, WS)

// set-guardian at +5 days (waits 72 h): guardian1 may pay the electric bill, twice a month, 200.00 each, 400.00 a month.
const scope = [{ type: 'pay-bill', resources: ['electric'], limits: { period: 'month', count_per_period: 2, per_action_max: 20000, per_period_max: 40000 } }]
const setG = sign('set_guardian', sdk.buildNext(setHeirs, 'set-guardian', {
  guardians: [G1.keyId], quiet_s: sdk.DEFAULT_GUARDIAN_QUIET_S, wait_s: sdk.DEFAULT_GUARDIAN_WAIT_S, scope,
}, at(5 * D)), ['phone'])
const sSetG = seen('set_guardian', setG, id, 'first-seen', 5 * D, WS)
const hSetG = seen('set_guardian_head', setG, id, 'head', 9 * D, WS)
const base = ['create', 'set_heirs', 'set_guardian']
const sBase = [...sCreate, ...sSetHeirs, ...sSetG]

// ── Guardian route: after 14 days of silence, guardian1 and two trusted people (waits 7 days). ──
const gStart = sign('guardian_start', sdk.buildNext(setG, 'guardian-start', { guardian: G1.public, trusted_keys: [T1.public, T2.public] }, at(30 * D)), ['guardian1', 't1', 't2'])
const sGStart = seen('guardian_start', gStart, id, 'first-seen', 30 * D, WS)
const sGStartEarly = seen('guardian_start_early', gStart, id, 'first-seen', 10 * D, WS) // only 5 days after set-guardian
const hGStart = seen('guardian_start_head', gStart, id, 'head', 38 * D, WS)
// The owner is back: a check-in at day 45 ends the guardianship at once.
const back = sign('check_in_back', sdk.buildNext(gStart, 'check-in', {}, at(45 * D)), ['phone'])
const sBack = seen('check_in_back', back, id, 'first-seen', 45 * D, WS)
// The laptop vetoes the guardian while it waits.
const vetoG = sign('veto_guardian_by_laptop', sdk.buildNext(gStart, 'veto', { vetoes: sdk.entryDigest(gStart) }, at(31 * D)), ['laptop'])
const sVetoG = seen('veto_guardian_by_laptop', vetoG, id, 'first-seen', 31 * D, WS)

// ── Heir route. First heir (identity B): silence of 180 days needed; claims at day 190 with a professional. ──
const deathRecord = 'sha256:' + createHash('sha256').update('THROWAWAY death record copy').digest('hex')
const succB = sign('succeed_b', sdk.buildNext(setG, 'succeed', {
  heir: 0, claimant: BP.public, heir_keys: [HN.public], next_spare: HS.keyId,
  trusted_keys: [T1.public, T2.public], professional_key: PRO.public, death_record: deathRecord,
}, at(190 * D)), ['bphone', 't1', 't2', 'notary'])
const sSuccB = seen('succeed_b', succB, id, 'first-seen', 190 * D, WS)
const sSuccBEarly = seen('succeed_b_early', succB, id, 'first-seen', 100 * D, WS)
const hSuccB = seen('succeed_b_head', succB, id, 'head', 221 * D, WS)
const vetoSuccP = sign('veto_succeed_by_phone', sdk.buildNext(succB, 'veto', { vetoes: sdk.entryDigest(succB) }, at(195 * D)), ['phone'])
const sVetoSuccP = seen('veto_succeed_by_phone', vetoSuccP, id, 'first-seen', 195 * D, WS)
const vetoSuccT3 = sign('veto_succeed_by_t3', sdk.buildNext(succB, 'veto', { vetoes: sdk.entryDigest(succB), by: T3.public }, at(195 * D)), ['t3'])
const sVetoSuccT3 = seen('veto_succeed_by_t3', vetoSuccT3, id, 'first-seen', 195 * D, WS)

// Second heir (the charity, a single key): waits 180 + 90 days; at day 200 it is too early, at day 280 it may claim.
const succC = sign('succeed_charity', sdk.buildNext(setG, 'succeed', {
  heir: 1, claimant: CH.public, heir_keys: [CN.public], next_spare: CS.keyId, trusted_keys: [T2.public, T3.public],
}, at(280 * D)), ['charity', 't2', 't3'])
const sSuccC = seen('succeed_charity', succC, id, 'first-seen', 280 * D, WS)
const sSuccCEarly = seen('succeed_charity_early', succC, id, 'first-seen', 200 * D, WS)
const hSuccC = seen('succeed_charity_head', succC, id, 'head', 311 * D, WS)
// The first heir, signing with a device of identity B, vetoes the charity's claim.
const vetoByHeir = sign('veto_charity_by_first_heir', sdk.buildNext(succC, 'veto', { vetoes: sdk.entryDigest(succC), by: BP.public }, at(285 * D)), ['bphone'])
const sVetoByHeir = seen('veto_charity_by_first_heir', vetoByHeir, id, 'first-seen', 285 * D, WS)

// ── B's line claims the owner's identity in B's place (B named with line: true): C's device of B, at day 230. ──
const succLine = sign('succeed_by_line', sdk.buildNext(setG, 'succeed', {
  heir: 0, claimant: CHD.public, heir_keys: [LN.public], next_spare: LS.keyId, trusted_keys: [T1.public, T2.public],
}, at(230 * D)), ['c_heir_device', 't1', 't2'])
const sSuccLine = seen('succeed_by_line', succLine, id, 'first-seen', 230 * D, WS)
const hSuccLine = seen('succeed_by_line_head', succLine, id, 'head', 261 * D, WS)
// The same claim where the owner named B with line: false: refused.
const heirsNoLine = sign('set_heirs_no_line', sdk.buildNext(create, 'set-heirs', { ...heirsBody, heirs: [{ who: idB, line: false }] }, at(H)), ['phone'])
const sHeirsNoLine = seen('set_heirs_no_line', heirsNoLine, id, 'first-seen', H, WS)
const succNoLine = sign('succeed_by_line_not_allowed', sdk.buildNext(heirsNoLine, 'succeed', {
  heir: 0, claimant: CHD.public, heir_keys: [LN.public], next_spare: LS.keyId, trusted_keys: [T1.public, T2.public],
}, at(230 * D)), ['c_heir_device', 't1', 't2'])
const sSuccNoLine = seen('succeed_by_line_not_allowed', succNoLine, id, 'first-seen', 230 * D, WS)
const lineLogs = { [idB]: { entries: ['b_create', 'b_set_heirs', 'b_succeed_by_c'], statements: [...sCreateB, ...sBHeirs, ...sBSucc, ...hBSucc] }, [idC]: { entries: ['c_create'], statements: sCreateC } }

// ── Recover: lost everything, two trusted people bring a new phone (waits 7 days). ──
const rec = sign('recover', sdk.buildNext(create, 'recover', { devices: [RP.public], next_spare: S2.keyId, trusted_keys: [T1.public, T2.public] }, at(2 * D)), ['t1', 't2'])
const sRec = seen('recover', rec, id, 'first-seen', 2 * D, WS)
const hRec = seen('recover_head', rec, id, 'head', 10 * D, WS)
const vetoRec = sign('veto_recover_by_phone', sdk.buildNext(rec, 'veto', { vetoes: sdk.entryDigest(rec) }, at(3 * D)), ['phone'])
const sVetoRec = seen('veto_recover_by_phone', vetoRec, id, 'first-seen', 3 * D, WS)

// ── A freeze settled by recover: two versions of entry 2, then the trusted people say which one is real. ──
const addTab = sign('add_tablet', sdk.buildNext(create, 'add-device', { device: TAB.public }, at(H)), ['phone'])
const sAddTab = seen('add_tablet', addTab, id, 'first-seen', H, WS)
const fork = sign('fork_add_stranger', sdk.buildNext(create, 'add-device', { device: X.public }, at(H)), ['phone'])
const recSettle = sign('recover_settles', sdk.buildNext(addTab, 'recover', {
  devices: [RP.public], next_spare: S2.keyId, trusted_keys: [T1.public, T3.public], settles: sdk.entryDigest(addTab),
}, at(3 * D)), ['t1', 't3'])
const sRecSettle = seen('recover_settles', recSettle, id, 'first-seen', 3 * D, WS)
const hRecSettle = seen('recover_settles_head', recSettle, id, 'head', 11 * D, WS)

// ── Approval-mode records for the gate tests (spec B4). Owner's policy; guardian's records made at day 38. ──
const auth = (k) => sdk.identityAuthority(id, k.keyId)
const signer = (k) => ({ authority: auth(k), ml_dsa_65: k.secret.ml_dsa_65, slh_dsa_sha2_192s: k.secret.slh_dsa_sha2_192s })
const AUD = 'gate.example'
process.stderr.write('policy\n')
const policy = sdk.makeGatePolicy({ audience: AUD, seq: 1, at: at(37 * D), categories: { 'pay-bill': 'money', 'read-news': 'everyday', 'close-account': 'higher' }, amount_fields: { 'pay-bill': 'amount_pence' }, signer: signer(P) })
const rec4 = (name, o) => {
  process.stderr.write(`record ${name}\n`)
  return sdk.makeModeRecord({ audience: AUD, agent_id: 'agent-1', issued_at: at(38 * D), rand, ...o }).record
}
const modeRecords = {
  guardian_standing_in_scope: rec4('guardian_standing_in_scope', { mode: 'standing', type: 'pay-bill', resources: ['electric'], limits: { period: 'month', count_per_period: 1, per_action_max: 15000, per_period_max: 15000 }, expires_at: at(68 * D), signer: signer(G1), category: 'money' }),
  guardian_standing_over_cap: rec4('guardian_standing_over_cap', { mode: 'standing', type: 'pay-bill', resources: ['electric'], limits: { period: 'month', count_per_period: 2, per_action_max: 50000, per_period_max: 50000 }, expires_at: at(68 * D), signer: signer(G1), category: 'money' }),
  guardian_standing_other_resource: rec4('guardian_standing_other_resource', { mode: 'standing', type: 'pay-bill', resources: ['phone-bill'], limits: { period: 'month', count_per_period: 1, per_action_max: 1000, per_period_max: 1000 }, expires_at: at(68 * D), signer: signer(G1), category: 'money' }),
  guardian_everyday: rec4('guardian_everyday', { mode: 'everyday', type: 'read-news', resources: ['bbc'], expires_at: at(68 * D), signer: signer(G1), category: 'everyday' }),
  guardian_never: rec4('guardian_never', { mode: 'never', type: 'close-account', resources: ['bank'], expires_at: at(300 * D), signer: signer(G1), category: 'higher' }),
}

const now = (t) => new Date(T0 + t).toISOString().replace(/\.\d{3}Z$/, 'Z')
const heirLogB = { [idB]: { entries: ['b_create'], statements: sCreateB } }
const scenarios = [
  { name: 'heirs-and-guardian-set', entries: base, statements: [...sBase, ...hSetG], now: now(9 * D + 60000), expect: { code: 'OK', current: ['phone', 'laptop'], heirs: 2, guardian_setting: true } },
  { name: 'guardian-starts-after-silence', entries: [...base, 'guardian_start'], statements: [...sBase, ...sGStart, ...hGStart], now: now(38 * D + 60000), expect: { code: 'OK', current: ['phone', 'laptop'], guardian_active: 'guardian1' } },
  { name: 'guardian-start-waiting', entries: [...base, 'guardian_start'], statements: [...sBase, ...sGStart], now: now(32 * D), expect: { code: 'PENDING', pending_seq: 4 } },
  { name: 'guardian-start-too-early', entries: [...base, 'guardian_start'], statements: [...sBase, ...sGStartEarly], now: now(20 * D), expect: { code: 'NOT_SILENT' } },
  { name: 'owner-back-ends-guardianship', entries: [...base, 'guardian_start', 'check_in_back'], statements: [...sBase, ...sGStart, ...hGStart, ...sBack], now: now(46 * D), expect: { code: 'OK', current: ['phone', 'laptop'], guardian_active: null, guardians_ever: 1 } },
  { name: 'guardian-vetoed-by-device', entries: [...base, 'guardian_start', 'veto_guardian_by_laptop'], statements: [...sBase, ...sGStart, ...sVetoG], now: now(40 * D), expect: { code: 'OK', guardian_active: null, guardians_ever: 0 } },
  { name: 'heir-succeeds', entries: [...base, 'succeed_b'], statements: [...sBase, ...sSuccB, ...hSuccB], heir_logs: heirLogB, now: now(221 * D + 60000), expect: { code: 'OK', current: ['heir_newphone'], roles: { heir_newphone: 'heir' }, next_spare: 'heir_spare', heirs: 0, guardian_setting: false, succeeded: true } },
  { name: 'heir-claim-waiting', entries: [...base, 'succeed_b'], statements: [...sBase, ...sSuccB], heir_logs: heirLogB, now: now(200 * D), expect: { code: 'PENDING', current: ['phone', 'laptop'], pending_seq: 4 } },
  { name: 'heir-claim-too-early', entries: [...base, 'succeed_b'], statements: [...sBase, ...sSuccBEarly], heir_logs: heirLogB, now: now(150 * D), expect: { code: 'NOT_SILENT' } },
  { name: 'heir-claim-without-heir-log', entries: [...base, 'succeed_b'], statements: [...sBase, ...sSuccB], now: now(200 * D), expect: { code: 'HEIR_LOG_REFUSED' } },
  { name: 'owner-alive-vetoes-heir', entries: [...base, 'succeed_b', 'veto_succeed_by_phone'], statements: [...sBase, ...sSuccB, ...sVetoSuccP], heir_logs: heirLogB, now: now(230 * D), expect: { code: 'OK', current: ['phone', 'laptop'], heirs: 2, succeeded: false } },
  { name: 'trusted-person-vetoes-heir', entries: [...base, 'succeed_b', 'veto_succeed_by_t3'], statements: [...sBase, ...sSuccB, ...sVetoSuccT3], heir_logs: heirLogB, now: now(230 * D), expect: { code: 'OK', current: ['phone', 'laptop'], succeeded: false } },
  { name: 'second-heir-too-early', entries: [...base, 'succeed_charity'], statements: [...sBase, ...sSuccCEarly], now: now(210 * D), expect: { code: 'NOT_SILENT' }, note: 'the second heir needs 180 + 90 days of silence; at day 200 there were 195' },
  { name: 'second-heir-succeeds', entries: [...base, 'succeed_charity'], statements: [...sBase, ...sSuccC, ...hSuccC], now: now(311 * D + 60000), expect: { code: 'OK', current: ['charity_device'], roles: { charity_device: 'heir' }, next_spare: 'charity_spare', succeeded: true } },
  { name: 'first-heir-vetoes-second-heir', entries: [...base, 'succeed_charity', 'veto_charity_by_first_heir'], statements: [...sBase, ...sSuccC, ...sVetoByHeir], heir_logs: heirLogB, now: now(320 * D), expect: { code: 'OK', current: ['phone', 'laptop'], succeeded: false } },
  { name: 'first-heir-veto-needs-heir-log', entries: [...base, 'succeed_charity', 'veto_charity_by_first_heir'], statements: [...sBase, ...sSuccC, ...sVetoByHeir], now: now(320 * D), expect: { code: 'WRONG_SIGNER' } },
  { name: 'heir-line-succeeds', entries: [...base, 'succeed_by_line'], statements: [...sBase, ...sSuccLine, ...hSuccLine], heir_logs: lineLogs, now: now(261 * D + 60000), expect: { code: 'OK', current: ['line_newphone'], roles: { line_newphone: 'heir' }, next_spare: 'line_spare', succeeded: true }, note: 'B (named with line: true) passed to C; C claims through its device of B' },
  { name: 'heir-line-not-allowed', entries: ['create', 'set_heirs_no_line', 'succeed_by_line_not_allowed'], statements: [...sCreate, ...sHeirsNoLine, ...sSuccNoLine], heir_logs: lineLogs, now: now(261 * D + 60000), expect: { code: 'NOT_LISTED' }, note: 'B was named with line: false, so only B itself may claim' },
  { name: 'heir-line-needs-every-log', entries: [...base, 'succeed_by_line'], statements: [...sBase, ...sSuccLine, ...hSuccLine], heir_logs: { [idB]: lineLogs[idB] }, now: now(261 * D + 60000), expect: { code: 'HEIR_LOG_REFUSED' }, note: "without C's log, B's handover to C cannot be checked" },
  { name: 'recover-effective', entries: ['create', 'recover'], statements: [...sCreate, ...sRec, ...hRec], now: now(10 * D + 60000), expect: { code: 'OK', current: ['recovered_phone'], next_spare: 'spare2' } },
  { name: 'recover-vetoed-by-device', entries: ['create', 'recover', 'veto_recover_by_phone'], statements: [...sCreate, ...sRec, ...sVetoRec], now: now(10 * D), expect: { code: 'OK', current: ['phone', 'laptop'] } },
  { name: 'freeze-holds-while-recover-waits', entries: ['create', 'add_tablet', 'recover_settles'], other_entries: ['fork_add_stranger'], statements: [...sCreate, ...sAddTab, ...sRecSettle], now: now(5 * D), expect: { code: 'FROZEN' } },
  { name: 'recover-settles-freeze', entries: ['create', 'add_tablet', 'recover_settles'], other_entries: ['fork_add_stranger'], statements: [...sCreate, ...sAddTab, ...sRecSettle, ...hRecSettle], now: now(11 * D + 60000), expect: { code: 'OK', current: ['recovered_phone'], next_spare: 'spare2' } },
]

const keyOut = {}
for (const [n, k] of Object.entries(keys)) {
  keyOut[n] = {
    key_id: k.pair.keyId,
    public: k.pair.public,
    seeds_THROWAWAY: { ml_dsa_65: Buffer.from(k.seeds.ml_dsa_65).toString('hex'), slh_dsa_sha2_192s: Buffer.from(k.seeds.slh_dsa_sha2_192s).toString('hex') },
  }
}
const doc = {
  description: 'AT1C identity log format 1, batch 2 test vectors (spec/identity-log.md, part 2). THROWAWAY keys from fixed seeds: never use them for anything real.',
  log_context: sdk.IDENTITY_LOG_CONTEXT ?? 'AT1C/identity-log/v1',
  witness_context: sdk.IDENTITY_WITNESS_CONTEXT,
  identity_id: id,
  heir_identity_id: idB,
  heir_line_identity_id: idC,
  keys: keyOut,
  entries,
  statements,
  gate: { audience: AUD, policy, mode_records: modeRecords },
  scenarios,
}
fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n')
console.log(`wrote ${out}: ${Object.keys(entries).length} entries, ${Object.keys(statements).length} statements, ${scenarios.length} scenarios`)
