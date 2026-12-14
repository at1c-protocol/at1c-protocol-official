// AT1C duress notes (spec/identity-log.md §12). Every approval and every denial sends one small sealed note to each
// trusted person. It says "ok" or "alarm"; nobody else can tell which, or even read it. The receipt never changes.
//
// Inside: a note of fixed size (NOTE_SIZE bytes of JCS), signed by the device's ML-DSA-65 half under its own label.
// Sealing, per trusted person: ML-KEM-768 (FIPS 203) agrees a one-time secret; HKDF-SHA-256 turns it into an
// AES-256-GCM key; AES-256-GCM locks the note. This is the usual KEM + key derivation + AEAD pattern (as in HPKE,
// RFC 9180), with a post-quantum KEM. Every sealed note has the same size, whatever it says.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { jcs } from './verify'
import type { AlarmKey, DualKeyPair, ReplayResult } from './identityLog'

export const DURESS_NOTE_CONTEXT = 'AT1C/duress-note/v1'
/** Every note, before sealing, is exactly this many bytes of JCS. */
export const NOTE_SIZE = 6144

export type NoteStatus = 'ok' | 'alarm'

export interface DuressNote {
  note: typeof DURESS_NOTE_CONTEXT
  id: string // the identity
  device: string // key ID of the device that made the approval
  status: NoteStatus
  receipt_id: string // the receipt this note goes with (approved or denied)
  at: string // whole seconds, UTC
  pad: string // "A" repeated, so every note has the same size
  signature: { key: string; ml_dsa_65: string }
}

/** What travels and what witnesses hold. Readable only by `to`. */
export interface SealedNote {
  sealed: typeof DURESS_NOTE_CONTEXT
  id: string
  to: string // key ID of the trusted person
  kem: string // ML-KEM-768 ciphertext, base64url (1088 bytes)
  nonce: string // 12 bytes, base64url
  box: string // AES-256-GCM ciphertext and tag, base64url (NOTE_SIZE + 16 bytes)
}

export type OpenResult =
  | { ok: true; status: NoteStatus; id: string; device: string; receipt_id: string; at: string }
  | { ok: false; code: 'SCHEMA' | 'NOT_FOR_ME' | 'CANNOT_OPEN' | 'UNKNOWN_DEVICE' | 'BAD_SIGNATURE' | 'WRONG_ID' }

const CTX = new TextEncoder().encode(DURESS_NOTE_CONTEXT)
const RE_KEYID = /^k:[0-9a-f]{64}$/
const RE_ID = /^at1c-id:[0-9a-f]{64}$/
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
const RE_RECEIPT = /^at1c_[0-9A-HJKMNP-TV-Z]{26}$/
const RE_B64U = /^[A-Za-z0-9_-]*$/
const SIG_BYTES = 3309
const KEM_CT_BYTES = 1088
const KEM_PUBLIC_BYTES = 1184
const TAG_BYTES = 16
const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64url')
const unb64 = (s: string, n: number): Uint8Array | undefined => {
  if (typeof s !== 'string' || !RE_B64U.test(s)) return undefined
  const u = new Uint8Array(Buffer.from(s, 'base64url'))
  return u.length === n && b64(u) === s ? u : undefined
}
const isObj = (x: unknown): x is Record<string, any> => typeof x === 'object' && x !== null && !Array.isArray(x)
const keysAre = (o: Record<string, unknown>, keys: string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k))
const iso = (d: Date): string => d.toISOString().slice(0, 19) + 'Z'

/** A trusted person's alarm key pair. Keep `secretKey` as safe as a signing key; publish only `publicKey`, with
 *  `alarmKeyProof` (identityLog.ts), in the owner's set-alarm-keys entry. `seed` (64 bytes) is for tests only. */
export function alarmKeygen(seed?: Uint8Array): { publicKey: string; secretKey: Uint8Array } {
  const kp = ml_kem768.keygen(seed ?? new Uint8Array(randomBytes(64)))
  return { publicKey: b64(kp.publicKey), secretKey: kp.secretKey }
}

/** Builds and signs a note of exactly NOTE_SIZE bytes. `device` is the device's dual key pair (its ML-DSA half signs). */
export function makeNote(o: { id: string; device: DualKeyPair; status: NoteStatus; receipt_id: string; at: Date }): DuressNote {
  if (!RE_ID.test(o.id)) throw new Error('identity ID')
  if (o.status !== 'ok' && o.status !== 'alarm') throw new Error('status must be ok or alarm')
  if (!RE_RECEIPT.test(o.receipt_id)) throw new Error('receipt_id')
  const unsigned = { note: DURESS_NOTE_CONTEXT, id: o.id, device: o.device.keyId, status: o.status, receipt_id: o.receipt_id, at: iso(o.at), pad: '' }
  // The signature always has the same length, so the pad can be worked out before signing.
  const probe = jcs({ ...unsigned, signature: { key: o.device.keyId, ml_dsa_65: 'A'.repeat(Math.ceil((SIG_BYTES * 4) / 3)) } })
  const padLen = NOTE_SIZE - Buffer.byteLength(probe, 'utf8')
  if (padLen < 0) throw new Error('note too large')
  const body = { ...unsigned, pad: 'A'.repeat(padLen) }
  const sig = ml_dsa65.sign(new TextEncoder().encode(jcs(body)), o.device.secret.ml_dsa_65, { context: CTX })
  const note: DuressNote = { ...body, note: DURESS_NOTE_CONTEXT, status: o.status, signature: { key: o.device.keyId, ml_dsa_65: b64(sig) } }
  if (Buffer.byteLength(jcs(note), 'utf8') !== NOTE_SIZE) throw new Error('note size mismatch')
  return note
}

const aad = (id: string, to: string): Buffer => Buffer.from(jcs({ sealed: DURESS_NOTE_CONTEXT, id, to }), 'utf8')
const deriveKey = (sharedSecret: Uint8Array, kemCt: Uint8Array, id: string, to: string): Buffer =>
  Buffer.from(hkdfSync('sha256', sharedSecret, kemCt, Buffer.from(`${DURESS_NOTE_CONTEXT}|${id}|${to}`, 'utf8'), 32))

/** Seals one note to every trusted person given (use `identityAlarmKeys(log)`), one sealed copy each. */
export function sealNote(note: DuressNote, recipients: AlarmKey[]): SealedNote[] {
  const plain = Buffer.from(jcs(note), 'utf8')
  if (plain.length !== NOTE_SIZE) throw new Error('note size mismatch')
  if (!Array.isArray(recipients) || recipients.length === 0) throw new Error('no alarm keys: nobody could read the note')
  const out: SealedNote[] = []
  for (const r of recipients) {
    if (!isObj(r) || typeof r.trusted !== 'string' || !RE_KEYID.test(r.trusted)) throw new Error('alarm key: trusted')
    const pub = unb64(r.ml_kem_768, KEM_PUBLIC_BYTES)
    if (!pub) throw new Error('alarm key: not an ML-KEM-768 public key')
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(pub)
    const key = deriveKey(sharedSecret, cipherText, note.id, r.trusted)
    const nonce = randomBytes(12)
    const c = createCipheriv('aes-256-gcm', key, nonce)
    c.setAAD(aad(note.id, r.trusted))
    const box = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])
    out.push({ sealed: DURESS_NOTE_CONTEXT, id: note.id, to: r.trusted, kem: b64(cipherText), nonce: b64(nonce), box: b64(box) })
  }
  return out
}

/** Opens a sealed note with the trusted person's alarm secret key, and checks the device signature against the
 *  identity log: the device must have been a device of this identity at the note's time. */
export function openNote(sealed: unknown, me: { trusted: string; secretKey: Uint8Array }, log: ReplayResult): OpenResult {
  if (!isObj(sealed) || !keysAre(sealed, ['sealed', 'id', 'to', 'kem', 'nonce', 'box']) || sealed.sealed !== DURESS_NOTE_CONTEXT ||
    typeof sealed.id !== 'string' || !RE_ID.test(sealed.id) || typeof sealed.to !== 'string') return { ok: false, code: 'SCHEMA' }
  if (sealed.to !== me.trusted) return { ok: false, code: 'NOT_FOR_ME' }
  if (!log.usable || !log.state || log.id !== sealed.id) return { ok: false, code: 'WRONG_ID' }
  const kemCt = unb64(sealed.kem, KEM_CT_BYTES)
  const nonce = unb64(sealed.nonce, 12)
  const box = unb64(sealed.box, NOTE_SIZE + TAG_BYTES)
  if (!kemCt || !nonce || !box) return { ok: false, code: 'SCHEMA' }
  let plain: Buffer
  try {
    const ss = ml_kem768.decapsulate(kemCt, new Uint8Array(me.secretKey)) // a copy: the library may wipe what it is given
    const d = createDecipheriv('aes-256-gcm', deriveKey(ss, kemCt, sealed.id, sealed.to), Buffer.from(nonce))
    d.setAAD(aad(sealed.id, sealed.to))
    d.setAuthTag(Buffer.from(box.subarray(NOTE_SIZE)))
    plain = Buffer.concat([d.update(Buffer.from(box.subarray(0, NOTE_SIZE))), d.final()])
  } catch {
    return { ok: false, code: 'CANNOT_OPEN' }
  }
  let n: any
  try { n = JSON.parse(plain.toString('utf8')) } catch { return { ok: false, code: 'SCHEMA' } }
  if (!isObj(n) || !keysAre(n, ['note', 'id', 'device', 'status', 'receipt_id', 'at', 'pad', 'signature']) || n.note !== DURESS_NOTE_CONTEXT ||
    n.id !== sealed.id || typeof n.device !== 'string' || !RE_KEYID.test(n.device) || (n.status !== 'ok' && n.status !== 'alarm') ||
    typeof n.receipt_id !== 'string' || !RE_RECEIPT.test(n.receipt_id) || typeof n.at !== 'string' || !RE_TIME.test(n.at) ||
    typeof n.pad !== 'string' || !/^A*$/.test(n.pad) || !isObj(n.signature) || !keysAre(n.signature, ['key', 'ml_dsa_65']) ||
    n.signature.key !== n.device || Buffer.byteLength(jcs(n), 'utf8') !== NOTE_SIZE || jcs(n) !== plain.toString('utf8')) {
    return { ok: false, code: 'SCHEMA' }
  }
  const dev = log.state.devices[n.device]
  const at = Date.parse(n.at)
  if (!dev || Date.parse(dev.since) > at || (dev.until !== undefined && Date.parse(dev.until) <= at)) return { ok: false, code: 'UNKNOWN_DEVICE' }
  const sig = unb64(n.signature.ml_dsa_65, SIG_BYTES)
  const { signature: _s, ...body } = n
  if (!sig || !ml_dsa65.verify(sig, new TextEncoder().encode(jcs(body)), new Uint8Array(Buffer.from(dev.key.ml_dsa_65, 'base64url')), { context: CTX })) {
    return { ok: false, code: 'BAD_SIGNATURE' }
  }
  return { ok: true, status: n.status, id: n.id, device: n.device, receipt_id: n.receipt_id, at: n.at }
}

/** The witness "post office" in its simplest form (spec §12.5): a folder per trusted person. A witness keeps notes
 *  here until the person they are addressed to collects them; it cannot read them. Files are private (0600). */
export class FileNoteMailbox {
  constructor(private readonly dir: string) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  }
  private box(to: string): string {
    if (!RE_KEYID.test(to)) throw new Error('bad key ID')
    return path.join(this.dir, to.slice(2))
  }
  post(n: SealedNote): string {
    if (!isObj(n) || n.sealed !== DURESS_NOTE_CONTEXT) throw new Error('not a sealed note')
    const d = this.box(n.to)
    fs.mkdirSync(d, { recursive: true, mode: 0o700 })
    const name = randomBytes(16).toString('hex') + '.json'
    fs.writeFileSync(path.join(d, name), JSON.stringify(n), { mode: 0o600, flag: 'wx' })
    return name
  }
  /** Notes waiting for `to`, with their file names (to remove them once read). */
  collect(to: string): { name: string; note: SealedNote }[] {
    const d = this.box(to)
    if (!fs.existsSync(d)) return []
    return fs.readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).sort()
      .map((name) => ({ name, note: JSON.parse(fs.readFileSync(path.join(d, name), 'utf8')) as SealedNote }))
  }
  remove(to: string, name: string): void {
    if (!/^[0-9a-f]{32}\.json$/.test(name)) throw new Error('bad note name')
    fs.rmSync(path.join(this.box(to), name), { force: true })
  }
}

