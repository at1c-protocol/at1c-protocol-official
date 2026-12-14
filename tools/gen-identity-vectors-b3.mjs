// Writes spec/test-vectors/identity-log-v1-duress.json: identity log stage 3 scenarios (alarm keys, protect,
// stand-down) and sealed duress notes, for the SDK tests and for independent checking:
//   - tools/check_identity_vectors.py: every digest, ID, key ID and both signature halves of entries and statements;
//   - tools/check_duress_vectors.py: the trusted people's alarm-key proofs, and opening every sealed note.
//
//   node tools/gen-identity-vectors-b3.mjs [out.json]
//
// Needs the built SDK (cd packages/sdk && npm run build). AT1C_SDK overrides where it is loaded from (tests).
// Every key here comes from a fixed THROWAWAY seed so the file can be re-made. Never use these keys for anything.
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const sdk = require(process.env.AT1C_SDK || path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
const out = process.argv[2] || path.join(here, '..', 'spec', 'test-vectors', 'identity-log-v1-duress.json')

const seed = (label, n) => {
  const b = Buffer.alloc(n)
  let i = 0, c = 0
  while (i < n) { const h = createHash('sha256').update(`AT1C identity-log duress test vector THROWAWAY ${label} ${c++}`).digest(); h.copy(b, i); i += h.length }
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
const at = (t) => new Date(T0 + t)
const now = (t) => new Date(T0 + t).toISOString().replace(/\.\d{3}Z$/, 'Z')

const entries = {}
const statements = {}
const sign = (name, unsigned, signers) => {
  process.stderr.write(`entry ${name}\n`)
  entries[name] = sdk.signEntry(unsigned, signers.map(key))
  return entries[name]
}
const WS = ['w1', 'w2']
const seen = (name, entry, id, kind, t) => WS.map((w) => {
  process.stderr.write(`statement ${name}.${w}\n`)
  statements[`${name}.${w}`] = sdk.signStatement({ id, kind, seq: entry.seq, digest: sdk.entryDigest(entry), at: at(t) }, key(w))
  return `${name}.${w}`
})

// ── Keys ──
const P = key('phone'), L = key('laptop'), S1 = key('spare1'), X = key('stranger'), ATK = key('attacker_device')
const W1 = key('w1'), W2 = key('w2'), W3 = key('w3'), T1 = key('t1'), T2 = key('t2'), T3 = key('t3')
const witnesses = { threshold: 2, members: [W1.public, W2.public, W3.public] }
// Trusted people's alarm keys (ML-KEM-768) from fixed THROWAWAY 64-byte seeds.
const alarm = {}
for (const t of ['t1', 't2', 't3']) alarm[t] = { seed: seed(t + ' alarm kem', 64), ...sdk.alarmKeygen(seed(t + ' alarm kem', 64)) }

// ── The identity: phone and laptop; trusted t1, t2, t3 (2 of 3). ──
const create = sign('create', sdk.buildCreate({ devices: [P.public, L.public], nextSpare: S1.keyId, witnesses,
  trusted: { threshold: 2, members: [T1.keyId, T2.keyId, T3.keyId] }, madeAt: at(0) }), ['phone', 'laptop'])
const id = sdk.identityIdOf(create)
const sCreate = seen('create', create, id, 'first-seen', 0)

// set-alarm-keys at +1 h (waits 72 h): each trusted person proves their alarm key.
process.stderr.write('alarm-key proofs\n')
const alarmItems = ['t1', 't2', 't3'].map((t) => ({ trusted_key: key(t).public, ml_kem_768: alarm[t].publicKey, proof: sdk.alarmKeyProof(id, alarm[t].publicKey, key(t)) }))
const setAlarm = sign('set_alarm_keys', sdk.buildNext(create, 'set-alarm-keys', { keys: alarmItems }, at(H)), ['phone'])
const sSetAlarm = seen('set_alarm_keys', setAlarm, id, 'first-seen', H)
const hSetAlarm = seen('set_alarm_keys_head', setAlarm, id, 'head', 4 * D)
const base = ['create', 'set_alarm_keys']
const sBase = [...sCreate, ...sSetAlarm]

// t1 reads an alarm and protects the identity at day 5.
const protect = sign('protect_by_t1', sdk.buildNext(setAlarm, 'protect', { by: T1.public }, at(5 * D)), ['t1'])
const sProtect = seen('protect_by_t1', protect, id, 'first-seen', 5 * D)
// While protected: adding a device is refused; removing the laptop is allowed; a check-in is allowed.
const addWhile = sign('add_device_while_protected', sdk.buildNext(protect, 'add-device', { device: ATK.public }, at(6 * D)), ['phone'])
const sAddWhile = seen('add_device_while_protected', addWhile, id, 'first-seen', 6 * D)
const rmWhile = sign('remove_laptop_while_protected', sdk.buildNext(protect, 'remove-device', { device: L.keyId }, at(6 * D)), ['phone'])
const sRmWhile = seen('remove_laptop_while_protected', rmWhile, id, 'first-seen', 6 * D)
const hRmWhile = seen('remove_laptop_while_protected_head', rmWhile, id, 'head', 7 * D + H)
const ciWhile = sign('check_in_while_protected', sdk.buildNext(protect, 'check-in', {}, at(6 * D)), ['phone'])
const sCiWhile = seen('check_in_while_protected', ciWhile, id, 'first-seen', 6 * D)
// Stand-down at day 8: the phone, then t1 and t2; waits 24 h.
const standDown = sign('stand_down', sdk.buildNext(protect, 'stand-down', { trusted_keys: [T1.public, T2.public] }, at(8 * D)), ['phone', 't1', 't2'])
const sStandDown = seen('stand_down', standDown, id, 'first-seen', 8 * D)
const hStandDown = seen('stand_down_head', standDown, id, 'head', 9 * D + H)
const vetoSD = sign('veto_stand_down_by_t3', sdk.buildNext(standDown, 'veto', { vetoes: sdk.entryDigest(standDown), by: T3.public }, at(8 * D + 6 * H)), ['t3'])
const sVetoSD = seen('veto_stand_down_by_t3', vetoSD, id, 'first-seen', 8 * D + 6 * H)
// Protect cancels whatever is waiting: an attacker forces an add-device at day 5; t2 protects 2 hours later.
const forced = sign('forced_add_device', sdk.buildNext(setAlarm, 'add-device', { device: ATK.public }, at(5 * D)), ['phone'])
const sForced = seen('forced_add_device', forced, id, 'first-seen', 5 * D)
const protect2 = sign('protect_by_t2_cancels', sdk.buildNext(forced, 'protect', { by: T2.public }, at(5 * D + 2 * H)), ['t2'])
const sProtect2 = seen('protect_by_t2_cancels', protect2, id, 'first-seen', 5 * D + 2 * H)
// Stand-down when nothing is protected: refused.
const sdNot = sign('stand_down_not_protected', sdk.buildNext(setAlarm, 'stand-down', { trusted_keys: [T1.public, T2.public] }, at(5 * D)), ['phone', 't1', 't2'])
const sSdNot = seen('stand_down_not_protected', sdNot, id, 'first-seen', 5 * D)

const scenarios = [
  { name: 'alarm-keys-set', entries: base, statements: [...sBase, ...hSetAlarm], now: now(4 * D + 60000), expect: { code: 'OK', alarm_keys: 3, protected: false } },
  { name: 'alarm-keys-waiting', entries: base, statements: sBase, now: now(2 * D), expect: { code: 'PENDING', alarm_keys: 0 } },
  { name: 'protected-at-once', entries: [...base, 'protect_by_t1'], statements: [...sBase, ...sProtect], now: now(5 * D + 60000), expect: { code: 'OK', protected: true, protected_by: 't1' } },
  { name: 'no-new-device-while-protected', entries: [...base, 'protect_by_t1', 'add_device_while_protected'], statements: [...sBase, ...sProtect, ...sAddWhile], now: now(6 * D + 60000), expect: { code: 'PROTECTED' } },
  { name: 'removing-a-device-allowed-while-protected', entries: [...base, 'protect_by_t1', 'remove_laptop_while_protected'], statements: [...sBase, ...sProtect, ...sRmWhile, ...hRmWhile], now: now(7 * D + H + 60000), expect: { code: 'OK', current: ['phone'], protected: true } },
  { name: 'check-in-allowed-while-protected', entries: [...base, 'protect_by_t1', 'check_in_while_protected'], statements: [...sBase, ...sProtect, ...sCiWhile], now: now(6 * D + 60000), expect: { code: 'OK', protected: true } },
  { name: 'stand-down-waiting', entries: [...base, 'protect_by_t1', 'stand_down'], statements: [...sBase, ...sProtect, ...sStandDown], now: now(8 * D + 12 * H), expect: { code: 'PENDING', protected: true, pending_seq: 4 } },
  { name: 'stand-down-effective', entries: [...base, 'protect_by_t1', 'stand_down'], statements: [...sBase, ...sProtect, ...sStandDown, ...hStandDown], now: now(9 * D + H + 60000), expect: { code: 'OK', protected: false } },
  { name: 'stand-down-vetoed-by-one-trusted-person', entries: [...base, 'protect_by_t1', 'stand_down', 'veto_stand_down_by_t3'], statements: [...sBase, ...sProtect, ...sStandDown, ...sVetoSD], now: now(10 * D), expect: { code: 'OK', protected: true } },
  { name: 'protect-cancels-a-forced-change', entries: [...base, 'forced_add_device', 'protect_by_t2_cancels'], statements: [...sBase, ...sForced, ...sProtect2], now: now(7 * D), expect: { code: 'OK', current: ['laptop', 'phone'], protected: true, protected_by: 't2' } },
  { name: 'stand-down-needs-protection', entries: [...base, 'stand_down_not_protected'], statements: [...sBase, ...sSdNot], now: now(6 * D), expect: { code: 'SCHEMA' } },
]

// ── Sealed notes: one "ok" and one "alarm", from the phone, sealed to all three trusted people. ──
process.stderr.write('notes\n')
const receiptOk = 'at1c_01KAAAAAAAAAAAAAAAAAAAAAAA'
const receiptAlarm = 'at1c_01KAAAAAAAAAAAAAAAAAAAAAAB'
const alarmKeys = ['t1', 't2', 't3'].map((t) => ({ trusted: key(t).keyId, ml_kem_768: alarm[t].publicKey }))
const noteOk = sdk.makeNote({ id, device: P, status: 'ok', receipt_id: receiptOk, at: at(5 * D + H) })
const noteAlarm = sdk.makeNote({ id, device: P, status: 'alarm', receipt_id: receiptAlarm, at: at(5 * D + 2 * H) })
const notes = {
  ok: { opened: { status: 'ok', receipt_id: receiptOk, device: 'phone', at: noteOk.at }, sealed: sdk.sealNote(noteOk, alarmKeys) },
  alarm: { opened: { status: 'alarm', receipt_id: receiptAlarm, device: 'phone', at: noteAlarm.at }, sealed: sdk.sealNote(noteAlarm, alarmKeys) },
}
for (const n of Object.values(notes)) for (const s of n.sealed) if (JSON.stringify(s).length !== JSON.stringify(notes.ok.sealed[0]).length) throw new Error('sealed notes differ in size')

const keyOut = {}
for (const [n, k] of Object.entries(keys)) {
  keyOut[n] = {
    key_id: k.pair.keyId,
    public: k.pair.public,
    seeds_THROWAWAY: { ml_dsa_65: Buffer.from(k.seeds.ml_dsa_65).toString('hex'), slh_dsa_sha2_192s: Buffer.from(k.seeds.slh_dsa_sha2_192s).toString('hex') },
  }
}
const alarmOut = {}
for (const t of ['t1', 't2', 't3']) alarmOut[t] = { trusted: key(t).keyId, ml_kem_768: alarm[t].publicKey, seed_THROWAWAY: Buffer.from(alarm[t].seed).toString('hex') }

const doc = {
  description: 'AT1C identity log format 1, stage 3 (duress) test vectors (spec/identity-log.md §12). THROWAWAY keys from fixed seeds: never use them for anything real.',
  log_context: sdk.IDENTITY_LOG_CONTEXT ?? 'AT1C/identity-log/v1',
  witness_context: sdk.IDENTITY_WITNESS_CONTEXT,
  alarm_key_context: sdk.ALARM_KEY_CONTEXT,
  note_context: sdk.DURESS_NOTE_CONTEXT,
  note_size: sdk.NOTE_SIZE,
  identity_id: id,
  keys: keyOut,
  alarm_keys: alarmOut,
  entries,
  statements,
  scenarios,
  notes,
}
fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n')
console.log(`wrote ${out}: ${Object.keys(entries).length} entries, ${Object.keys(statements).length} statements, ${scenarios.length} scenarios, ${notes.ok.sealed.length + notes.alarm.sealed.length} sealed notes`)
