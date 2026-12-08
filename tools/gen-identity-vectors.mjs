// Writes spec/test-vectors/identity-log-v1.json: identity log scenarios for the SDK tests and for independent
// checking (tools/check_identity_vectors.py checks every digest, ID, key ID and both signature halves with OpenSSL).
//
//   node tools/gen-identity-vectors.mjs [out.json]
//
// Needs the built SDK (cd packages/sdk && npm run build). AT1C_SDK overrides where it is loaded from (tests).
// Every key here comes from a fixed THROWAWAY seed so the file can be re-made. Never use these keys for anything.
// Slow on purpose: each SLH-DSA-SHA2-192s signature takes about two seconds.
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const sdk = require(process.env.AT1C_SDK || path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
const out = process.argv[2] || path.join(here, '..', 'spec', 'test-vectors', 'identity-log-v1.json')

const seed = (label, n) => {
  const b = Buffer.alloc(n)
  let i = 0, c = 0
  while (i < n) { const h = createHash('sha256').update(`AT1C identity-log test vector THROWAWAY ${label} ${c++}`).digest(); h.copy(b, i); i += h.length }
  return new Uint8Array(b)
}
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

// ── The identity: phone + laptop; witnesses w1, w2 and the laptop (2 of 3); paper spare s1; trusted t1, t2, t3 ──
const P = key('phone'), L = key('laptop'), W1 = key('w1'), W2 = key('w2'), S1 = key('spare1'), S2 = key('spare2')
const T = key('tablet'), N = key('newphone'), X = key('stranger'), T1 = key('t1'), T2 = key('t2'), T3 = key('t3')

const create = sign('create', sdk.buildCreate({
  devices: [P.public, L.public],
  nextSpare: S1.keyId,
  witnesses: { threshold: 2, members: [W1.public, W2.public, L.public] },
  trusted: { threshold: 2, members: [T1.keyId, T2.keyId, T3.keyId] },
  madeAt: at(0),
}), ['phone', 'laptop'])
const id = sdk.identityIdOf(create)

// add-device: phone adds the tablet; witnessed at +1 h; waits 24 h.
const addT = sign('add_tablet', sdk.buildNext(create, 'add-device', { device: T.public }, at(H)), ['phone'])
const sAddT = seen('add_tablet', addT, id, 'first-seen', H, ['w1', 'w2'])
const hAddT = seen('add_tablet_head', addT, id, 'head', 2 * D, ['w1', 'w2'])

// The laptop vetoes the tablet at +3 h; a late veto at +30 h comes after the wait ended.
const vetoL = sign('veto_by_laptop', sdk.buildNext(addT, 'veto', { vetoes: sdk.entryDigest(addT) }, at(3 * H)), ['laptop'])
const sVetoL = seen('veto_by_laptop', vetoL, id, 'first-seen', 3 * H, ['w1', 'w2'])
const sVetoLate = seen('veto_late', vetoL, id, 'first-seen', 30 * H, ['w1', 'w2'])

// The phone is lost: the paper spare moves the identity to a new phone, witnessed at +2 days; waits 72 h.
const rot = sign('rotate', sdk.buildNext(addT, 'rotate', { spare: S1.public, devices: [N.public], next_spare: S2.keyId }, at(2 * D)), ['spare1'])
const sRot = seen('rotate', rot, id, 'first-seen', 2 * D, ['w1', 'w2'])
const hRot = seen('rotate_head', rot, id, 'head', 6 * D, ['w1', 'w2'])
const hRotOne = seen('rotate_head_one', rot, id, 'head', 6 * D, ['w1'])
const vetoT1 = sign('veto_rotate_by_t1', sdk.buildNext(rot, 'veto', { vetoes: sdk.entryDigest(rot), by: T1.public }, at(2 * D + H)), ['t1'])
const sVetoT1 = seen('veto_rotate_by_t1', vetoT1, id, 'first-seen', 2 * D + H, ['w1', 'w2'])
const vetoP = sign('veto_rotate_by_phone', sdk.buildNext(rot, 'veto', { vetoes: sdk.entryDigest(rot) }, at(2 * D + H)), ['phone'])
const sVetoP = seen('veto_rotate_by_phone', vetoP, id, 'first-seen', 2 * D + H, ['w1', 'w2'])

// A second, different entry 2 signed by the phone: a two-faced log. w1 also "first-saw" it: a two-faced witness.
const fork = sign('fork_add_stranger', sdk.buildNext(create, 'add-device', { device: X.public }, at(H)), ['phone'])
const sForkW1 = seen('fork_add_stranger', fork, id, 'first-seen', H, ['w1'])

// The spare's rotate witnessed at +2 h, while the add-device before it still waits (24 h): not allowed.
const sRotEarly = seen('rotate_early', rot, id, 'first-seen', 2 * H, ['w1', 'w2'])

// A trusted person tries to veto an add-device: trusted people may veto only rotate, close and set-rules.
const vetoAddT1 = sign('veto_add_by_t1', sdk.buildNext(addT, 'veto', { vetoes: sdk.entryDigest(addT), by: T1.public }, at(3 * H)), ['t1'])
const sVetoAddT1 = seen('veto_add_by_t1', vetoAddT1, id, 'first-seen', 3 * H, ['w1', 'w2'])

// The phone removes the laptop (waits 24 h); the laptop could veto.
const rmL = sign('remove_laptop', sdk.buildNext(create, 'remove-device', { device: L.keyId }, at(H)), ['phone'])
const sRmL = seen('remove_laptop', rmL, id, 'first-seen', H, ['w1', 'w2'])
const hRmL = seen('remove_laptop_head', rmL, id, 'head', 2 * D, ['w1', 'w2'])

// The laptop removes itself: no wait.
const rmSelf = sign('remove_self', sdk.buildNext(create, 'remove-device', { device: L.keyId }, at(H)), ['laptop'])
const sRmSelf = seen('remove_self', rmSelf, id, 'first-seen', H, ['w1', 'w2'])

// set-rules: shorter wait for adding devices. Its own wait follows the old rules (72 h).
const rules2 = { ...sdk.DEFAULT_RULES, add_device_wait_s: 3600 }
const setR = sign('set_rules', sdk.buildNext(create, 'set-rules', { rules: rules2 }, at(H)), ['phone'])
const sSetR = seen('set_rules', setR, id, 'first-seen', H, ['w1', 'w2'])
const addT2 = sign('add_tablet_after_rules', sdk.buildNext(setR, 'add-device', { device: T.public }, at(4 * D)), ['phone'])
const sAddT2 = seen('add_tablet_after_rules', addT2, id, 'first-seen', 4 * D, ['w1', 'w2'])
const hAddT2 = seen('add_tablet_after_rules_head', addT2, id, 'head', 4 * D + 2 * H, ['w1', 'w2'])

// close: waits 72 h; a trusted person can veto it.
const close = sign('close', sdk.buildNext(create, 'close', {}, at(H)), ['phone'])
const sClose = seen('close', close, id, 'first-seen', H, ['w1', 'w2'])
const hClose = seen('close_head', close, id, 'head', 4 * D, ['w1', 'w2'])
const vetoClose = sign('veto_close_by_t2', sdk.buildNext(close, 'veto', { vetoes: sdk.entryDigest(close), by: T2.public }, at(2 * H)), ['t2'])
const sVetoClose = seen('veto_close_by_t2', vetoClose, id, 'first-seen', 2 * H, ['w1', 'w2'])

// The laptop signs an entry and also "witnesses" it: its own statement must not count.
const addByL = sign('add_tablet_by_laptop', sdk.buildNext(create, 'add-device', { device: T.public }, at(H)), ['laptop'])
const sAddByL = seen('add_tablet_by_laptop', addByL, id, 'first-seen', H, ['laptop', 'w1'])

const now = (t) => new Date(T0 + t).toISOString().replace(/\.\d{3}Z$/, 'Z')
const scenarios = [
  { name: 'create-only', entries: ['create'], statements: [], now: now(H), expect: { code: 'OK', current: ['phone', 'laptop'], next_spare: 'spare1' } },
  { name: 'add-device-effective', entries: ['create', 'add_tablet'], statements: [...sAddT, ...hAddT], now: now(2 * D + 60000), expect: { code: 'OK', current: ['phone', 'laptop', 'tablet'] } },
  { name: 'add-device-still-waiting', entries: ['create', 'add_tablet'], statements: [...sAddT], now: now(2 * H), expect: { code: 'PENDING', current: ['phone', 'laptop'], pending_seq: 2 } },
  { name: 'add-device-wait-over-but-no-fresh-head', entries: ['create', 'add_tablet'], statements: [...sAddT], now: now(2 * D), expect: { code: 'PENDING', current: ['phone', 'laptop'], pending_seq: 2 }, note: 'cut-off log rule: without witnesses confirming the newest entry, a waiting change does not take effect' },
  { name: 'add-device-not-witnessed-yet', entries: ['create', 'add_tablet'], statements: [sAddT[0]], now: now(2 * H), expect: { code: 'NOT_WITNESSED', current: ['phone', 'laptop'] } },
  { name: 'add-device-vetoed', entries: ['create', 'add_tablet', 'veto_by_laptop'], statements: [...sAddT, ...sVetoL], now: now(3 * D), expect: { code: 'OK', current: ['phone', 'laptop'] } },
  { name: 'veto-too-late', entries: ['create', 'add_tablet', 'veto_by_laptop'], statements: [...sAddT, ...sVetoLate], now: now(3 * D), expect: { code: 'OK', current: ['phone', 'laptop', 'tablet'] } },
  { name: 'rotate-with-spare', entries: ['create', 'add_tablet', 'rotate'], statements: [...sAddT, ...sRot, ...hRot], now: now(6 * D + 60000), expect: { code: 'OK', current: ['newphone'], next_spare: 'spare2' } },
  { name: 'rotate-waiting', entries: ['create', 'add_tablet', 'rotate'], statements: [...sAddT, ...sRot], now: now(3 * D), expect: { code: 'PENDING', current: ['phone', 'laptop', 'tablet'], pending_seq: 3 } },
  { name: 'rotate-one-head-is-not-enough', entries: ['create', 'add_tablet', 'rotate'], statements: [...sAddT, ...sRot, ...hRotOne], now: now(6 * D + 60000), expect: { code: 'PENDING', current: ['phone', 'laptop', 'tablet'], pending_seq: 3 } },
  { name: 'rotate-vetoed-by-trusted-person', entries: ['create', 'add_tablet', 'rotate', 'veto_rotate_by_t1'], statements: [...sAddT, ...sRot, ...sVetoT1], now: now(6 * D), expect: { code: 'OK', current: ['phone', 'laptop', 'tablet'], next_spare: 'spare1' } },
  { name: 'rotate-vetoed-by-phone', entries: ['create', 'add_tablet', 'rotate', 'veto_rotate_by_phone'], statements: [...sAddT, ...sRot, ...sVetoP], now: now(6 * D), expect: { code: 'OK', current: ['phone', 'laptop', 'tablet'] } },
  { name: 'two-faced-log-freezes', entries: ['create', 'add_tablet'], other_entries: ['fork_add_stranger'], statements: [...sAddT, ...hAddT], now: now(2 * D + 60000), expect: { code: 'FROZEN' } },
  { name: 'remove-other-device', entries: ['create', 'remove_laptop'], statements: [...sRmL, ...hRmL], now: now(2 * D + 60000), expect: { code: 'OK', current: ['phone'] } },
  { name: 'remove-self-no-wait', entries: ['create', 'remove_self'], statements: [...sRmSelf], now: now(2 * H), expect: { code: 'OK', current: ['phone'] } },
  { name: 'set-rules-then-shorter-add-wait', entries: ['create', 'set_rules', 'add_tablet_after_rules'], statements: [...sSetR, ...sAddT2, ...hAddT2], now: now(4 * D + 2 * H + 60000), expect: { code: 'OK', current: ['phone', 'laptop', 'tablet'] } },
  { name: 'close-effective', entries: ['create', 'close'], statements: [...sClose, ...hClose], now: now(4 * D + 60000), expect: { code: 'CLOSED', current: [] } },
  { name: 'close-vetoed-by-trusted-person', entries: ['create', 'close', 'veto_close_by_t2'], statements: [...sClose, ...sVetoClose], now: now(4 * D), expect: { code: 'OK', current: ['phone', 'laptop'] } },
  { name: 'two-faced-witness-counts-for-nobody', entries: ['create', 'add_tablet'], statements: [...sAddT, ...hAddT, ...sForkW1], now: now(2 * D + 60000), expect: { code: 'NOT_WITNESSED', current: ['phone', 'laptop'] }, note: 'w1 signed first-seen for two different entry 2s, so only w2 counts' },
  { name: 'only-a-veto-may-follow-a-waiting-entry', entries: ['create', 'add_tablet', 'rotate'], statements: [...sAddT, ...sRotEarly], now: now(6 * D), expect: { code: 'BROKEN_CHAIN' } },
  { name: 'trusted-person-cannot-veto-add-device', entries: ['create', 'add_tablet', 'veto_add_by_t1'], statements: [...sAddT, ...sVetoAddT1], now: now(6 * H), expect: { code: 'WRONG_SIGNER' } },
  { name: 'signer-is-not-its-own-witness', entries: ['create', 'add_tablet_by_laptop'], statements: [...sAddByL], now: now(2 * H), expect: { code: 'NOT_WITNESSED', current: ['phone', 'laptop'] } },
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
  description: 'AT1C identity log format 1 test vectors (spec/identity-log.md). THROWAWAY keys from fixed seeds: never use them for anything real.',
  log_context: sdk.IDENTITY_LOG_CONTEXT ?? 'AT1C/identity-log/v1',
  witness_context: sdk.IDENTITY_WITNESS_CONTEXT,
  identity_id: id,
  keys: keyOut,
  entries,
  statements,
  scenarios,
}
fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n')
console.log(`wrote ${out}: ${Object.keys(entries).length} entries, ${Object.keys(statements).length} statements, ${scenarios.length} scenarios`)
