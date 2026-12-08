// AT1C identity log, format 1 (spec/identity-log.md). Batch 1: create, add-device, remove-device, rotate (paper
// spare), veto, close, set-rules; witnesses (first seen wins), waiting periods with veto, freeze on conflict,
// checker memory, and the link from approval receipts to the log. Batch 2 types (recover, set-heir, succeed) are
// part of the format but refused by this version.
//
// Every key is a dual key (ML-DSA-65 + SLH-DSA-SHA2-192s) and every signature is a dual signature: both halves must
// verify (AND, never OR). Log entries are signed under 'AT1C/identity-log/v1', witness statements under
// 'AT1C/identity-witness/v1', so neither can pass as the other or as an approval receipt ('AT1C/receipt/v3').
import { createHash, randomBytes } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa.js'
import { jcs, IDENTITY_LOG_CONTEXT, type KeyRecord } from './verify'

export const IDENTITY_WITNESS_CONTEXT = 'AT1C/identity-witness/v1'
export { IDENTITY_LOG_CONTEXT }

// ── Shapes ──────────────────────────────────────────────────────────────────────────────────────────────────────

/** Public half of a dual key, both base64url without padding. */
export interface DualPublicKey {
  ml_dsa_65: string // 1952 bytes
  slh_dsa_sha2_192s: string // 48 bytes
}

/** A dual key pair. The secret half never goes into a log or a statement. */
export interface DualKeyPair {
  keyId: string
  public: DualPublicKey
  secret: { ml_dsa_65: Uint8Array; slh_dsa_sha2_192s: Uint8Array }
}

export interface DualSignature {
  key: string // key ID, "k:<64 hex>"
  ml_dsa_65: string // 3309 bytes
  slh_dsa_sha2_192s: string // 16224 bytes
}

export interface Rules {
  add_device_wait_s: number
  remove_other_wait_s: number
  rotate_wait_s: number
  close_wait_s: number
  set_rules_wait_s: number
  recover_wait_s: number
  head_fresh_s: number
}

/** Safe defaults (owner, 8 Dec 2026): 24 h, 24 h, 72 h, 72 h, 72 h, 7 days; head statements fresh within 1 hour. */
export const DEFAULT_RULES: Rules = {
  add_device_wait_s: 86400,
  remove_other_wait_s: 86400,
  rotate_wait_s: 259200,
  close_wait_s: 259200,
  set_rules_wait_s: 259200,
  recover_wait_s: 604800,
  head_fresh_s: 3600,
}

export interface WitnessSet {
  threshold: number
  members: DualPublicKey[]
}

export interface TrustedSet {
  threshold: number
  members: string[] // key IDs only, for privacy
}

export type EntryType =
  | 'create' | 'add-device' | 'remove-device' | 'rotate' | 'veto' | 'close' | 'set-rules'
  | 'recover' | 'set-heir' | 'succeed'

export interface LogEntry {
  log: string
  id?: string
  seq: number
  prev?: string
  type: EntryType
  made_at: string
  body: any
  signatures: DualSignature[]
}

export interface WitnessStatement {
  witness: string
  id: string
  kind: 'first-seen' | 'head'
  seq: number
  digest: string
  at: string
  signature: DualSignature
}

export type IdentityCode =
  | 'OK' | 'SCHEMA' | 'BAD_SIGNATURE' | 'WRONG_SIGNER' | 'BROKEN_CHAIN' | 'NOT_WITNESSED' | 'PENDING'
  | 'FROZEN' | 'ROLLBACK' | 'CLOSED' | 'WRONG_ID'

export interface DeviceRecord {
  key: DualPublicKey
  since: string // when it took effect
  until?: string // when its removal took effect
}

export interface IdentityState {
  id: string
  devices: Record<string, DeviceRecord> // every device ever on the list, keyed by key ID
  nextSpare: string
  witnesses: WitnessSet
  rules: Rules
  trusted?: TrustedSet
  closedAt?: string
}

export interface ReplayResult {
  code: IdentityCode
  /** true when the state below may be used (OK, PENDING, NOT_WITNESSED on the newest entry only, CLOSED). */
  usable: boolean
  id?: string
  detail?: string
  state?: IdentityState
  /** Newest entry that was validly signed and witnessed (pending ones included). */
  head?: { seq: number; digest: string }
  /** Set when the newest entry is waiting: when it would take effect. */
  pending?: { seq: number; type: EntryType; effect_at: string }
}

// ── Small helpers ───────────────────────────────────────────────────────────────────────────────────────────────

const RE_KEYID = /^k:[0-9a-f]{64}$/
const RE_DIGEST = /^sha256:[0-9a-f]{64}$/
const RE_ID = /^at1c-id:[0-9a-f]{64}$/
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
const RE_B64U = /^[A-Za-z0-9_-]+$/
const FAR_FUTURE = '9999-12-31T23:59:59Z'
const MAX_ENTRIES = 10000
const MAX_STATEMENTS = 200000
const MAX_LIST = 16
const MAX_WAIT_S = 315360000 // 10 years
const CLOCK_SKEW_MS = 300000 // a witness time may run at most 5 minutes ahead of the checker's clock
const RULE_KEYS = Object.keys(DEFAULT_RULES) as (keyof Rules)[]

const LOG_CTX = new TextEncoder().encode(IDENTITY_LOG_CONTEXT)
const WITNESS_CTX = new TextEncoder().encode(IDENTITY_WITNESS_CONTEXT)

const b64u = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'))
const enc = (u: Uint8Array): string => Buffer.from(u).toString('base64url')
const sha256hex = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const ms = (t: string): number => Date.parse(t)
const iso = (n: number): string => new Date(n).toISOString().replace(/\.\d{3}Z$/, 'Z')
const isObj = (x: unknown): x is Record<string, any> => x !== null && typeof x === 'object' && !Array.isArray(x)
const exactKeys = (o: Record<string, any>, required: string[], optional: string[] = []): boolean => {
  const ks = Object.keys(o)
  return required.every((k) => ks.includes(k)) && ks.every((k) => required.includes(k) || optional.includes(k))
}
const isInt = (n: unknown, lo: number, hi: number): n is number => Number.isInteger(n) && (n as number) >= lo && (n as number) <= hi
const isTime = (t: unknown): t is string => typeof t === 'string' && RE_TIME.test(t) && !Number.isNaN(ms(t))
const b64uLen = (s: unknown, n: number): boolean => typeof s === 'string' && RE_B64U.test(s) && b64u(s).length === n && enc(b64u(s)) === s

/** Key ID of a dual public key: "k:" + sha256 of its JCS form. */
export function keyIdOf(pub: DualPublicKey): string {
  return 'k:' + sha256hex(jcs({ ml_dsa_65: pub.ml_dsa_65, slh_dsa_sha2_192s: pub.slh_dsa_sha2_192s }))
}

export function isDualPublicKey(p: unknown): p is DualPublicKey {
  return isObj(p) && exactKeys(p, ['ml_dsa_65', 'slh_dsa_sha2_192s']) && b64uLen(p.ml_dsa_65, 1952) && b64uLen(p.slh_dsa_sha2_192s, 48)
}

function isDualSignature(s: unknown): s is DualSignature {
  return isObj(s) && exactKeys(s, ['key', 'ml_dsa_65', 'slh_dsa_sha2_192s']) && typeof s.key === 'string' &&
    RE_KEYID.test(s.key) && b64uLen(s.ml_dsa_65, 3309) && b64uLen(s.slh_dsa_sha2_192s, 16224)
}

// ── Keys and signatures ─────────────────────────────────────────────────────────────────────────────────────────

/** Makes a dual key. Seeds are for tests and for restoring a key: ML-DSA-65 32 bytes, SLH-DSA-SHA2-192s 72 bytes. */
export function dualKeygen(
  seeds: { ml_dsa_65?: Uint8Array; slh_dsa_sha2_192s?: Uint8Array } = {},
  rand: (n: number) => Uint8Array = randomBytes,
): DualKeyPair {
  const mlSeed = seeds.ml_dsa_65 ?? rand(32)
  const slhSeed = seeds.slh_dsa_sha2_192s ?? rand(72)
  if (mlSeed.length !== 32 || slhSeed.length !== 72) throw new Error('dual key seeds must be 32 and 72 bytes')
  const ml = ml_dsa65.keygen(Uint8Array.from(mlSeed))
  const slh = slh_dsa_sha2_192s.keygen(Uint8Array.from(slhSeed))
  const pub: DualPublicKey = { ml_dsa_65: enc(ml.publicKey), slh_dsa_sha2_192s: enc(slh.publicKey) }
  return { keyId: keyIdOf(pub), public: pub, secret: { ml_dsa_65: ml.secretKey, slh_dsa_sha2_192s: slh.secretKey } }
}

function dualSign(msg: Uint8Array, key: DualKeyPair, context: Uint8Array): DualSignature {
  return {
    key: key.keyId,
    ml_dsa_65: enc(ml_dsa65.sign(msg, key.secret.ml_dsa_65, { context })),
    slh_dsa_sha2_192s: enc(slh_dsa_sha2_192s.sign(msg, key.secret.slh_dsa_sha2_192s, { context })),
  }
}

/** Both halves must verify, and the signature must name this key. Never throws. */
function dualVerify(sig: DualSignature, msg: Uint8Array, pub: DualPublicKey, context: Uint8Array): boolean {
  try {
    if (!isDualSignature(sig) || !isDualPublicKey(pub) || sig.key !== keyIdOf(pub)) return false
    if (!ml_dsa65.verify(b64u(sig.ml_dsa_65), msg, b64u(pub.ml_dsa_65), { context })) return false
    return slh_dsa_sha2_192s.verify(b64u(sig.slh_dsa_sha2_192s), msg, b64u(pub.slh_dsa_sha2_192s), { context })
  } catch {
    return false
  }
}

// ── Entries ─────────────────────────────────────────────────────────────────────────────────────────────────────

const unsignedBytes = (o: Record<string, any>, field: string): Uint8Array => {
  const copy: Record<string, any> = { ...o }
  delete copy[field]
  return new TextEncoder().encode(jcs(copy))
}

/** sha256 over the JCS form of the entry without its signatures. */
export function entryDigest(entry: Omit<LogEntry, 'signatures'> | LogEntry): string {
  const copy: Record<string, any> = { ...entry }
  delete copy.signatures
  return 'sha256:' + sha256hex(jcs(copy))
}

/** The identity's ID: the digest of its create entry. */
export function identityIdOf(create: Omit<LogEntry, 'signatures'> | LogEntry): string {
  return 'at1c-id:' + entryDigest(create).slice('sha256:'.length)
}

/** Unsigned create entry. Sign it with every listed device (signEntry). */
export function buildCreate(o: {
  devices: DualPublicKey[]
  nextSpare: string
  witnesses: WitnessSet
  rules?: Partial<Rules>
  trusted?: TrustedSet
  madeAt: Date
}): Omit<LogEntry, 'signatures'> {
  const body: Record<string, any> = {
    devices: o.devices,
    next_spare: o.nextSpare,
    witnesses: o.witnesses,
    rules: { ...DEFAULT_RULES, ...(o.rules ?? {}) },
  }
  if (o.trusted) body.trusted = o.trusted
  return { log: IDENTITY_LOG_CONTEXT, seq: 1, type: 'create', made_at: iso(o.madeAt.getTime()), body }
}

/** Unsigned entry that follows `prev`. */
export function buildNext(prev: LogEntry, type: EntryType, body: any, madeAt: Date): Omit<LogEntry, 'signatures'> {
  const id = prev.seq === 1 ? identityIdOf(prev) : prev.id!
  return { log: IDENTITY_LOG_CONTEXT, id, seq: prev.seq + 1, prev: entryDigest(prev), type, made_at: iso(madeAt.getTime()), body }
}

/** Adds dual signatures (one per signer) under the identity-log label. */
export function signEntry(entry: Omit<LogEntry, 'signatures'>, signers: DualKeyPair[]): LogEntry {
  const msg = unsignedBytes(entry as any, 'signatures')
  return { ...(entry as any), signatures: signers.map((k) => dualSign(msg, k, LOG_CTX)) }
}

/** A witness statement, signed under the identity-witness label. */
export function signStatement(
  s: { id: string; kind: 'first-seen' | 'head'; seq: number; digest: string; at: Date },
  witness: DualKeyPair,
): WitnessStatement {
  const unsigned = { witness: IDENTITY_WITNESS_CONTEXT, id: s.id, kind: s.kind, seq: s.seq, digest: s.digest, at: iso(s.at.getTime()) }
  return { ...unsigned, signature: dualSign(new TextEncoder().encode(jcs(unsigned)), witness, WITNESS_CTX) } as WitnessStatement
}

// ── Checker memory (fork 3, layer 1) ────────────────────────────────────────────────────────────────────────────

export interface IdentityMemoryRecord {
  seq: number
  digest: string
  frozen?: boolean
}

/** Remembers, per identity, the newest entry this checker has accepted, and whether it is frozen. */
export interface IdentityMemory {
  get(id: string): IdentityMemoryRecord | undefined
  set(id: string, rec: IdentityMemoryRecord): void
}

export class MemoryIdentityMemory implements IdentityMemory {
  private m = new Map<string, IdentityMemoryRecord>()
  get(id: string) {
    const r = this.m.get(id)
    return r ? { ...r } : undefined
  }
  set(id: string, rec: IdentityMemoryRecord) {
    this.m.set(id, { ...rec })
  }
}

/** One small JSON file per identity in `dir`. Written to a temporary file and renamed, so a crash leaves the old one. */
export class FileIdentityMemory implements IdentityMemory {
  constructor(private dir: string) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  }
  private file(id: string) {
    if (!RE_ID.test(id)) throw new Error('bad identity id')
    return path.join(this.dir, id.slice('at1c-id:'.length) + '.json')
  }
  get(id: string) {
    try {
      const r = JSON.parse(fs.readFileSync(this.file(id), 'utf8'))
      return isInt(r.seq, 1, MAX_ENTRIES) && typeof r.digest === 'string' ? r : undefined
    } catch {
      return undefined
    }
  }
  set(id: string, rec: IdentityMemoryRecord) {
    const f = this.file(id)
    const tmp = f + '.' + randomBytes(6).toString('hex') + '.tmp'
    fs.writeFileSync(tmp, JSON.stringify(rec) + '\n', { mode: 0o600 })
    fs.renameSync(tmp, f)
  }
}

// ── Body checks ─────────────────────────────────────────────────────────────────────────────────────────────────

function witnessesOk(w: any): w is WitnessSet {
  if (!isObj(w) || !exactKeys(w, ['threshold', 'members']) || !Array.isArray(w.members)) return false
  if (w.members.length < 2 || w.members.length > MAX_LIST || !w.members.every(isDualPublicKey)) return false
  const ids = new Set(w.members.map(keyIdOf))
  if (ids.size !== w.members.length) return false
  return isInt(w.threshold, 1, w.members.length) && w.threshold * 2 > w.members.length // a majority
}

function rulesOk(r: any): r is Rules {
  if (!isObj(r) || !exactKeys(r, RULE_KEYS as string[])) return false
  return RULE_KEYS.every((k) => isInt(r[k], k === 'head_fresh_s' ? 60 : 0, MAX_WAIT_S))
}

function trustedOk(t: any): t is TrustedSet {
  if (!isObj(t) || !exactKeys(t, ['threshold', 'members']) || !Array.isArray(t.members)) return false
  if (t.members.length < 1 || t.members.length > MAX_LIST || !t.members.every((k: unknown) => typeof k === 'string' && RE_KEYID.test(k))) return false
  return new Set(t.members).size === t.members.length && isInt(t.threshold, 1, t.members.length)
}

function entryShapeOk(e: any): e is LogEntry {
  if (!isObj(e)) return false
  const first = e.seq === 1
  const req = first ? ['log', 'seq', 'type', 'made_at', 'body', 'signatures'] : ['log', 'id', 'seq', 'prev', 'type', 'made_at', 'body', 'signatures']
  if (!exactKeys(e, req)) return false
  if (e.log !== IDENTITY_LOG_CONTEXT || !isInt(e.seq, 1, MAX_ENTRIES) || !isTime(e.made_at) || !isObj(e.body)) return false
  if (!first && (typeof e.id !== 'string' || !RE_ID.test(e.id) || typeof e.prev !== 'string' || !RE_DIGEST.test(e.prev))) return false
  if (!Array.isArray(e.signatures) || e.signatures.length < 1 || e.signatures.length > MAX_LIST || !e.signatures.every(isDualSignature)) return false
  try {
    jcs(e) // floats or other values the canonical form refuses
  } catch {
    return false
  }
  return true
}

function statementShapeOk(s: any): s is WitnessStatement {
  return isObj(s) && exactKeys(s, ['witness', 'id', 'kind', 'seq', 'digest', 'at', 'signature']) &&
    s.witness === IDENTITY_WITNESS_CONTEXT && typeof s.id === 'string' && RE_ID.test(s.id) &&
    (s.kind === 'first-seen' || s.kind === 'head') && isInt(s.seq, 1, MAX_ENTRIES) &&
    typeof s.digest === 'string' && RE_DIGEST.test(s.digest) && isTime(s.at) && isDualSignature(s.signature)
}

// ── Replay ──────────────────────────────────────────────────────────────────────────────────────────────────────

export interface ReplayOptions {
  entries: LogEntry[]
  statements: WitnessStatement[]
  now: Date
  /** The identity this checker chose to trust. A log for any other ID is refused (WRONG_ID). */
  expectedId?: string
  /** Checker memory. Strongly recommended: without it a rolled-back copy cannot be noticed. */
  memory?: IdentityMemory
  /** Entries learned from other copies. Two validly signed entries with the same number freeze the identity. */
  otherEntries?: LogEntry[]
}

interface Pending {
  entry: LogEntry
  digest: string
  signer: string
  effectAt: number
  apply: (at: number) => void
  witnesses: WitnessSet // the witness set in force for this entry
}

const ERRORS: IdentityCode[] = ['SCHEMA', 'BAD_SIGNATURE', 'WRONG_SIGNER', 'BROKEN_CHAIN', 'FROZEN', 'ROLLBACK', 'WRONG_ID']

function cloneState(s: IdentityState): IdentityState {
  return JSON.parse(JSON.stringify(s))
}

function restore(target: IdentityState, from: IdentityState): void {
  for (const k of Object.keys(target)) delete (target as any)[k]
  Object.assign(target, from)
}

const currentDevices = (s: IdentityState): string[] => Object.keys(s.devices).filter((k) => s.devices[k].until === undefined)

/** Replays a log from its first entry and returns which keys count now (spec/identity-log.md section 6). */
export function replayIdentity(o: ReplayOptions): ReplayResult {
  const now = o.now.getTime()
  const out = (code: IdentityCode, extra: Partial<ReplayResult> = {}): ReplayResult => ({
    code,
    usable: !ERRORS.includes(code),
    ...extra,
  })
  const entries = o.entries
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_ENTRIES) return out('SCHEMA', { detail: 'no entries', usable: false })
  if (!Array.isArray(o.statements) || o.statements.length > MAX_STATEMENTS) return out('SCHEMA', { detail: 'statements must be a list' })
  for (const e of entries) if (!entryShapeOk(e)) return out('SCHEMA', { detail: `entry ${(e as any)?.seq ?? '?'} is malformed` })

  // 1. create
  const c = entries[0]
  if (c.seq !== 1 || c.type !== 'create') return out('SCHEMA', { detail: 'the first entry must be create' })
  const cb = c.body
  if (!exactKeys(cb, ['devices', 'next_spare', 'witnesses', 'rules'], ['trusted']) || !Array.isArray(cb.devices) ||
    cb.devices.length < 1 || cb.devices.length > MAX_LIST || !cb.devices.every(isDualPublicKey) ||
    typeof cb.next_spare !== 'string' || !RE_KEYID.test(cb.next_spare) || !witnessesOk(cb.witnesses) || !rulesOk(cb.rules) ||
    (cb.trusted !== undefined && !trustedOk(cb.trusted))) {
    return out('SCHEMA', { detail: 'create body is malformed' })
  }
  const createIds = cb.devices.map(keyIdOf)
  if (new Set(createIds).size !== createIds.length || createIds.includes(cb.next_spare)) {
    return out('SCHEMA', { detail: 'create lists a key twice' })
  }
  const id = identityIdOf(c)
  if (o.expectedId !== undefined && o.expectedId !== id) return out('WRONG_ID', { id })
  const createMsg = unsignedBytes(c, 'signatures')
  const signedBy = c.signatures.map((s) => s.key)
  if (signedBy.length !== createIds.length || new Set(signedBy).size !== signedBy.length || !createIds.every((k: string) => signedBy.includes(k))) {
    return out('WRONG_SIGNER', { id, detail: 'create must be signed by every device it lists, and only by them' })
  }
  for (const s of c.signatures) {
    const pub = cb.devices[createIds.indexOf(s.key)]
    if (!dualVerify(s, createMsg, pub, LOG_CTX)) return out('BAD_SIGNATURE', { id, detail: 'entry 1' })
  }
  const state: IdentityState = {
    id,
    devices: {},
    nextSpare: cb.next_spare,
    witnesses: cb.witnesses,
    rules: cb.rules,
    ...(cb.trusted ? { trusted: cb.trusted } : {}),
  }
  for (let i = 0; i < createIds.length; i++) state.devices[createIds[i]] = { key: cb.devices[i], since: c.made_at }
  const everUsed = new Set<string>([...createIds, cb.next_spare])

  // Statements for this identity, valid shape only (signatures are checked when counted).
  const stmts = o.statements.filter((s) => statementShapeOk(s) && s.id === id)

  /** First-seen time per §5.1, or undefined if fewer than threshold counting witnesses. Duplicity is excluded. */
  const seenTime = (seq: number, digest: string, witnesses: WitnessSet, excluded: string): number | undefined => {
    const times: number[] = []
    for (const w of witnesses.members) {
      const wid = keyIdOf(w)
      if (wid === excluded) continue
      const mine = stmts.filter((s) => s.kind === 'first-seen' && s.seq === seq && s.signature.key === wid)
      const valid = mine.filter((s) => dualVerify(s.signature, unsignedBytes(s, 'signature'), w, WITNESS_CTX))
      if (new Set(valid.map((s) => s.digest)).size > 1) continue // a two-faced witness counts for nobody
      const hit = valid.find((s) => s.digest === digest)
      if (hit && ms(hit.at) <= now + CLOCK_SKEW_MS) times.push(ms(hit.at))
    }
    if (times.length < witnesses.threshold) return undefined
    times.sort((a, b) => a - b)
    return times[witnesses.threshold - 1]
  }

  /** True if threshold counting witnesses say, recently, that this entry is the newest (§5.3). */
  const freshHead = (seq: number, digest: string, witnesses: WitnessSet, excluded: string, notBefore: number): boolean => {
    let n = 0
    for (const w of witnesses.members) {
      const wid = keyIdOf(w)
      if (wid === excluded) continue
      const ok = stmts.some((s) => s.kind === 'head' && s.seq === seq && s.digest === digest && s.signature.key === wid &&
        ms(s.at) >= notBefore && ms(s.at) <= now + CLOCK_SKEW_MS && now - ms(s.at) <= state.rules.head_fresh_s * 1000 &&
        dualVerify(s.signature, unsignedBytes(s, 'signature'), w, WITNESS_CTX))
      if (ok) n++
    }
    return n >= witnesses.threshold
  }

  const digests: string[] = [entryDigest(c)]
  const before: IdentityState[] = [cloneState(state)] // state just before entry seq (index seq-1)
  let pending: Pending | undefined
  let accepted = 1
  let tailCode: IdentityCode = 'OK'
  let tailDetail: string | undefined

  for (let i = 1; i < entries.length; i++) {
    const e = entries[i]
    const seq = i + 1
    const fail = (code: IdentityCode, detail: string) => out(code, { id, detail: `entry ${seq}: ${detail}`, usable: false })
    if (e.seq !== seq) return fail('BROKEN_CHAIN', 'numbers must run 1, 2, 3 without gaps')
    if (e.id !== id) return fail('BROKEN_CHAIN', 'belongs to another identity')
    if (e.prev !== digests[i - 1]) return fail('BROKEN_CHAIN', 'does not point to the entry before it')
    if (state.closedAt !== undefined) return fail('CLOSED', 'the identity was closed')
    if (e.type === 'create') return fail('SCHEMA', 'create can only be entry 1')
    if (e.type === 'recover' || e.type === 'set-heir' || e.type === 'succeed') return fail('SCHEMA', `${e.type} is not supported by this version (batch 2)`)
    if (e.signatures.length !== 1) return fail('WRONG_SIGNER', 'exactly one signature expected')
    const digest = entryDigest(e)
    const msg = unsignedBytes(e, 'signatures')
    const sig = e.signatures[0]
    const b = e.body
    const cur = currentDevices(state)

    // Who may sign, the signer's public key, and the change it makes (applied now or after the wait).
    let signerPub: DualPublicKey | undefined
    let wait = 0
    let apply: (at: number) => void = () => {}

    if (e.type === 'veto') {
      if (!exactKeys(b, ['vetoes'], ['by']) || typeof b.vetoes !== 'string' || !RE_DIGEST.test(b.vetoes)) return fail('SCHEMA', 'veto body')
      if (!pending || b.vetoes !== pending.digest) return fail('BROKEN_CHAIN', 'a veto must name the waiting entry just before it')
      if (b.by !== undefined) {
        const trustedVeto = ['rotate', 'close', 'set-rules'].includes(pending.entry.type)
        if (!isDualPublicKey(b.by) || !state.trusted || !state.trusted.members.includes(keyIdOf(b.by)) || !trustedVeto) {
          return fail('WRONG_SIGNER', 'a trusted person may veto only rotate, close or set-rules')
        }
        signerPub = b.by
      } else {
        if (!cur.includes(sig.key) || sig.key === pending.signer) return fail('WRONG_SIGNER', 'veto must come from another current device')
        signerPub = state.devices[sig.key].key
      }
    } else {
      if (pending) {
        // While an entry waits, only its veto may follow. Anything else must come after the wait ended, so the
        // waiting entry has taken effect by then (and its witness set, if it changed them, counts for this one).
        const snap = cloneState(state)
        const usedSnap = new Set(everUsed)
        pending.apply(pending.effectAt)
        const t = seenTime(seq, digest, state.witnesses, sig.key)
        if (t === undefined) {
          if (i === entries.length - 1) {
            restore(state, snap)
            everUsed.clear(); usedSnap.forEach((k) => everUsed.add(k))
            tailCode = 'NOT_WITNESSED'; tailDetail = `entry ${seq}: not enough witnesses yet`
            break
          }
          return fail('NOT_WITNESSED', 'not enough witnesses')
        }
        if (t < pending.effectAt) return fail('BROKEN_CHAIN', 'only a veto may follow an entry that is still waiting')
        pending = undefined
      }
      const curNow = currentDevices(state)
      if (e.type === 'add-device') {
        if (!exactKeys(b, ['device']) || !isDualPublicKey(b.device)) return fail('SCHEMA', 'add-device body')
        const nid = keyIdOf(b.device)
        if (everUsed.has(nid)) return fail('SCHEMA', 'a key can be added only once; use a new key')
        if (curNow.length >= MAX_LIST) return fail('SCHEMA', 'too many devices')
        if (!curNow.includes(sig.key)) return fail('WRONG_SIGNER', 'must be signed by a current device')
        signerPub = state.devices[sig.key].key
        wait = state.rules.add_device_wait_s
        const dev = b.device
        apply = (at) => { state.devices[nid] = { key: dev, since: iso(at) }; everUsed.add(nid) }
      } else if (e.type === 'remove-device') {
        if (!exactKeys(b, ['device']) || typeof b.device !== 'string' || !RE_KEYID.test(b.device)) return fail('SCHEMA', 'remove-device body')
        if (!curNow.includes(b.device)) return fail('SCHEMA', 'that device is not on the list')
        if (curNow.length === 1) return fail('SCHEMA', 'cannot remove the last device')
        if (!curNow.includes(sig.key)) return fail('WRONG_SIGNER', 'must be signed by a current device')
        signerPub = state.devices[sig.key].key
        wait = sig.key === b.device ? 0 : state.rules.remove_other_wait_s
        const gone = b.device
        apply = (at) => { state.devices[gone].until = iso(at) }
      } else if (e.type === 'rotate') {
        if (!exactKeys(b, ['spare', 'devices', 'next_spare']) || !isDualPublicKey(b.spare) || !Array.isArray(b.devices) ||
          b.devices.length < 1 || b.devices.length > MAX_LIST || !b.devices.every(isDualPublicKey) ||
          typeof b.next_spare !== 'string' || !RE_KEYID.test(b.next_spare)) return fail('SCHEMA', 'rotate body')
        const spareId = keyIdOf(b.spare)
        if (spareId !== state.nextSpare) return fail('WRONG_SIGNER', 'that is not the recorded spare')
        if (sig.key !== spareId) return fail('WRONG_SIGNER', 'rotate must be signed by the spare')
        const newIds: string[] = b.devices.map(keyIdOf)
        if (new Set(newIds).size !== newIds.length || newIds.some((k) => everUsed.has(k)) || newIds.includes(b.next_spare) ||
          everUsed.has(b.next_spare)) return fail('SCHEMA', 'rotate must bring fresh keys and a fresh spare')
        signerPub = b.spare
        wait = state.rules.rotate_wait_s
        const devs = b.devices
        const ns = b.next_spare
        apply = (at) => {
          for (const k of currentDevices(state)) state.devices[k].until = iso(at)
          newIds.forEach((k, j) => { state.devices[k] = { key: devs[j], since: iso(at) }; everUsed.add(k) })
          state.nextSpare = ns
          everUsed.add(ns)
        }
      } else if (e.type === 'close') {
        if (!exactKeys(b, [])) return fail('SCHEMA', 'close body must be empty')
        if (!curNow.includes(sig.key)) return fail('WRONG_SIGNER', 'must be signed by a current device')
        signerPub = state.devices[sig.key].key
        wait = state.rules.close_wait_s
        apply = (at) => {
          state.closedAt = iso(at)
          for (const k of currentDevices(state)) state.devices[k].until = iso(at)
        }
      } else if (e.type === 'set-rules') {
        const ks = Object.keys(b)
        if (ks.length < 1 || !exactKeys(b, [], ['witnesses', 'rules', 'trusted']) ||
          (b.witnesses !== undefined && !witnessesOk(b.witnesses)) || (b.rules !== undefined && !rulesOk(b.rules)) ||
          (b.trusted !== undefined && !trustedOk(b.trusted))) return fail('SCHEMA', 'set-rules body')
        if (!curNow.includes(sig.key)) return fail('WRONG_SIGNER', 'must be signed by a current device')
        signerPub = state.devices[sig.key].key
        wait = state.rules.set_rules_wait_s // the rules in force before this entry decide its own wait
        const nb = b
        apply = () => {
          if (nb.witnesses) state.witnesses = nb.witnesses
          if (nb.rules) state.rules = nb.rules
          if (nb.trusted) state.trusted = nb.trusted
        }
      } else {
        return fail('SCHEMA', 'unknown entry type')
      }
    }

    if (!signerPub || sig.key !== keyIdOf(signerPub)) return fail('WRONG_SIGNER', 'signature names another key')
    if (!dualVerify(sig, msg, signerPub, LOG_CTX)) return fail('BAD_SIGNATURE', 'signature does not verify')

    // Witnesses in force for this entry; the signer never counts for its own entry (fork 6).
    const witnesses = state.witnesses
    const t = seenTime(seq, digest, witnesses, sig.key)
    if (t === undefined) {
      if (i === entries.length - 1) { tailCode = 'NOT_WITNESSED'; tailDetail = `entry ${seq}: not enough witnesses yet`; break }
      return fail('NOT_WITNESSED', 'not enough witnesses')
    }

    before.push(cloneState(state))
    digests.push(digest)
    accepted = seq

    if (e.type === 'veto') {
      if (t < pending!.effectAt) {
        pending = undefined // the waiting entry is void; it stays in the log and changes nothing
      } else {
        pending!.apply(pending!.effectAt) // too late: the wait had already ended
        pending = undefined
      }
      continue
    }
    if (wait === 0) {
      apply(t)
    } else {
      pending = { entry: e, digest, signer: sig.key, effectAt: t + wait * 1000, apply, witnesses }
    }
  }

  let pendingInfo: ReplayResult['pending']
  if (pending) {
    const lastSeq = pending.entry.seq
    if (lastSeq === accepted && freshHead(lastSeq, pending.digest, pending.witnesses, pending.signer, pending.effectAt)) {
      pending.apply(pending.effectAt)
    } else {
      pendingInfo = { seq: pending.entry.seq, type: pending.entry.type, effect_at: iso(pending.effectAt) }
      if (tailCode === 'OK') tailCode = 'PENDING'
    }
  }

  // 2. Conflicts learned from other copies (fork 3, layer 3): two validly signed entries with one number.
  for (const x of o.otherEntries ?? []) {
    if (!entryShapeOk(x) || x.seq < 2 || x.seq > accepted || x.id !== id) continue
    const xd = entryDigest(x)
    if (xd === digests[x.seq - 1] || x.prev !== digests[x.seq - 2]) continue
    const st = before[x.seq - 1]
    const s = x.signatures[0]
    const pub: DualPublicKey | undefined =
      st.devices[s.key] && st.devices[s.key].until === undefined ? st.devices[s.key].key
        : x.type === 'rotate' && isObj(x.body) && isDualPublicKey(x.body.spare) && keyIdOf(x.body.spare) === st.nextSpare ? x.body.spare
          : undefined
    if (pub && x.signatures.length === 1 && dualVerify(s, unsignedBytes(x, 'signatures'), pub, LOG_CTX)) {
      o.memory?.set(id, { seq: accepted, digest: digests[accepted - 1], frozen: true })
      return out('FROZEN', { id, detail: `two signed versions of entry ${x.seq}` })
    }
  }

  // 3. Checker memory (fork 3, layer 1).
  if (o.memory) {
    const m = o.memory.get(id)
    if (m?.frozen) return out('FROZEN', { id, detail: 'this checker has seen two versions of this log' })
    if (m) {
      if (m.seq > accepted) return out('ROLLBACK', { id, detail: `this checker has already seen entry ${m.seq}` })
      if (digests[m.seq - 1] !== m.digest) {
        o.memory.set(id, { ...m, frozen: true })
        return out('FROZEN', { id, detail: `entry ${m.seq} differs from the one this checker saw before` })
      }
    }
    if (!m || accepted > m.seq) o.memory.set(id, { seq: accepted, digest: digests[accepted - 1] })
  }

  const head = { seq: accepted, digest: digests[accepted - 1] }
  if (state.closedAt !== undefined) return out('CLOSED', { id, state, head, detail: `closed at ${state.closedAt}` })
  return out(tailCode, { id, state, head, pending: pendingInfo, detail: tailDetail })
}

// ── Link to approval receipts (spec section 7) ──────────────────────────────────────────────────────────────────

/** The authority string a receipt uses for a device key of an identity: "at1c-id:<hex>#k:<hex>". */
export const identityAuthority = (id: string, keyId: string): string => `${id}#${keyId}`

/**
 * Turns a replayed log into pinned key records a Gate or verifyReceiptV3 can use, one per device ever listed, each
 * valid only while that device was on the list. Merge them with any other pinned keys. A frozen or refused log gives
 * nothing, so its receipts fail as UNKNOWN_AUTHORITY.
 */
export function identityPinnedKeys(r: ReplayResult): Record<string, KeyRecord> {
  const out: Record<string, KeyRecord> = {}
  if (!r.usable || !r.state || !r.id) return out
  for (const [k, d] of Object.entries(r.state.devices)) {
    out[identityAuthority(r.id, k)] = {
      alg: 'ML-DSA-65',
      public_key: d.key.ml_dsa_65,
      valid_from: d.since,
      valid_until: d.until ?? FAR_FUTURE,
      revoked: false,
    }
  }
  return out
}
