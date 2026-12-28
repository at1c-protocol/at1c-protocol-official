// AT1C key cards, format 1 (spec/key-card.md). One human has one home key (a dual key, kept at home and rarely used)
// and a separate everyday key for each use: Royalty, Keys of Life, approving agents. A card says "this everyday key
// is also mine, for this purpose". Two signatures, both required:
//   - the HOME key signs the card (ML-DSA-65 AND SLH-DSA-SHA2-192s), so nobody else can hand out cards in its name;
//   - the EVERYDAY key signs it back, so nobody can claim a key that belongs to another human.
// Each uses its own label, so a card can never pass as a receipt, a log entry or a mode record. A card gives no
// authority over any action: receipts and gates work as before.
import { createHash } from 'crypto'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { jcs } from './verify'
import { dualSign, dualVerify, isDualPublicKey, keyIdOf, type DualKeyPair, type DualPublicKey, type DualSignature } from './identityLog'

export const KEY_CARD_CONTEXT = 'AT1C/key-card/v1'
export const KEY_CARD_ACCEPT_CONTEXT = 'AT1C/key-card-accept/v1'
/** Fixed list, no free text: a card must not be able to carry a hidden message. */
export const KEY_CARD_PURPOSES = ['keys-of-life', 'royalty', 'agent-approval'] as const
export type CardPurpose = (typeof KEY_CARD_PURPOSES)[number]
export const DEFAULT_CARD_DAYS = 730
export const MAX_CARD_DAYS = 3653

export interface KeyCard {
  card: string
  home: DualPublicKey
  key: { alg: 'ML-DSA-65'; public_key: string }
  purpose: CardPurpose
  made_at: string
  ends_at: string
  /** Card key ID of an earlier everyday key that this one takes over from. */
  replaces?: string
  signatures: { home: DualSignature; key: string }
}

export type CardCode = 'OK' | 'SCHEMA' | 'WRONG_HOME' | 'WRONG_PURPOSE' | 'BAD_SIGNATURE' | 'NOT_YET' | 'ENDED' | 'REPLACED'

export interface CardCheck {
  ok: boolean
  code: CardCode
  /** Set only when both signatures are good. */
  home?: string
  key?: string
}

export interface VerifyKeyCardOptions {
  /** What the checker is using the key for. Always the checker's own choice, never read from the card. */
  purpose: CardPurpose
  /** The checker's own clock. */
  now: Date
  /** The home key ID the checker expects ("k:..."), when it already knows one. */
  home?: string
  /** Other cards the checker has seen. A good one from the same home and purpose that replaces this key ends it. */
  others?: KeyCard[]
}

const DAY_MS = 86400000
const SKEW_MS = 300000
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
const RE_CARD_KEY = /^m:[0-9a-f]{64}$/
const ACCEPT = new TextEncoder().encode(KEY_CARD_ACCEPT_CONTEXT)
const HOME = new TextEncoder().encode(KEY_CARD_CONTEXT)
const bytes = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'))
const text = (u: Uint8Array): string => Buffer.from(u).toString('base64url')
const iso = (n: number): string => new Date(n).toISOString().replace(/\.\d{3}Z$/, 'Z')
const isObj = (x: unknown): x is Record<string, any> => x !== null && typeof x === 'object' && !Array.isArray(x)
const keys = (o: Record<string, any>, want: string[]): boolean => jcs(Object.keys(o).sort()) === jcs([...want].sort())
const isB64 = (s: unknown, n: number): s is string => typeof s === 'string' && /^[A-Za-z0-9_-]+$/.test(s) && bytes(s).length === n && text(bytes(s)) === s
const isTime = (t: unknown): t is string => typeof t === 'string' && RE_TIME.test(t) && !Number.isNaN(Date.parse(t)) && iso(Date.parse(t)) === t
const isPurpose = (p: unknown): p is CardPurpose => (KEY_CARD_PURPOSES as readonly unknown[]).includes(p)

/** ID of an everyday key: "m:" + sha256 of the raw ML-DSA-65 public key. "k:" is kept for dual keys. */
export function cardKeyId(publicKey: string): string {
  if (!isB64(publicKey, 1952)) throw new Error('not an ML-DSA-65 public key')
  return 'm:' + createHash('sha256').update(bytes(publicKey)).digest('hex')
}

/** What both keys sign: the whole card without its signatures. The home key is inside, so an acceptance cannot be moved to another home. */
function message(card: Omit<KeyCard, 'signatures'> | KeyCard): Uint8Array {
  const { signatures: _drop, ...rest } = card as KeyCard
  return new TextEncoder().encode(jcs(rest))
}

/** Makes a card. Needs both secrets, so it runs only on the human's own device. */
export function buildKeyCard(o: {
  home: DualKeyPair
  key: { publicKey: Uint8Array; secretKey: Uint8Array }
  purpose: CardPurpose
  now: Date
  days?: number
  replaces?: string
}): KeyCard {
  const days = o.days ?? DEFAULT_CARD_DAYS
  if (!isPurpose(o.purpose)) throw new Error('unknown card purpose')
  if (!Number.isInteger(days) || days < 1 || days > MAX_CARD_DAYS) throw new Error(`a card lasts 1 to ${MAX_CARD_DAYS} days`)
  const start = Math.floor(o.now.getTime() / 1000) * 1000
  const body: Omit<KeyCard, 'signatures'> = {
    card: KEY_CARD_CONTEXT,
    home: o.home.public,
    key: { alg: 'ML-DSA-65', public_key: text(o.key.publicKey) },
    purpose: o.purpose,
    made_at: iso(start),
    ends_at: iso(start + days * DAY_MS),
    ...(o.replaces === undefined ? {} : { replaces: o.replaces }),
  }
  const m = message(body)
  const made: KeyCard = { ...body, signatures: { home: dualSign(m, o.home, HOME), key: text(ml_dsa65.sign(m, o.key.secretKey, { context: ACCEPT })) } }
  if (!shapeOk(made)) throw new Error('this card would not be valid')
  if (!signaturesOk(made)) throw new Error('the keys given do not match their public halves')
  return made
}

function shapeOk(c: unknown): c is KeyCard {
  try {
    if (!isObj(c) || !keys(c, ['card', 'home', 'key', 'purpose', 'made_at', 'ends_at', 'signatures', ...('replaces' in c ? ['replaces'] : [])])) return false
    if (c.card !== KEY_CARD_CONTEXT || !isDualPublicKey(c.home) || !isPurpose(c.purpose)) return false
    if (!isObj(c.key) || !keys(c.key, ['alg', 'public_key']) || c.key.alg !== 'ML-DSA-65' || !isB64(c.key.public_key, 1952)) return false
    // The home key stays at home: it can never be handed out as an everyday key.
    if (c.key.public_key === c.home.ml_dsa_65) return false
    if (!isTime(c.made_at) || !isTime(c.ends_at)) return false
    const life = Date.parse(c.ends_at) - Date.parse(c.made_at)
    if (life <= 0 || life > MAX_CARD_DAYS * DAY_MS) return false
    if ('replaces' in c && (typeof c.replaces !== 'string' || !RE_CARD_KEY.test(c.replaces) || c.replaces === cardKeyId(c.key.public_key))) return false
    return isObj(c.signatures) && keys(c.signatures, ['home', 'key']) && isObj(c.signatures.home) && isB64(c.signatures.key, 3309)
  } catch {
    return false
  }
}

function signaturesOk(c: KeyCard): boolean {
  try {
    const m = message(c)
    return ml_dsa65.verify(bytes(c.signatures.key), m, bytes(c.key.public_key), { context: ACCEPT }) && dualVerify(c.signatures.home, m, c.home, HOME)
  } catch {
    return false
  }
}

/** Checks a card. Never throws. `ok` means: whoever holds this home key also held this everyday key and meant it for this purpose. */
export function verifyKeyCard(card: unknown, o: VerifyKeyCardOptions): CardCheck {
  const no = (code: CardCode, ids: { home?: string; key?: string } = {}): CardCheck => ({ ok: false, code, ...ids })
  const now = o.now instanceof Date ? o.now.getTime() : NaN
  if (Number.isNaN(now) || !isPurpose(o.purpose) || !shapeOk(card)) return no('SCHEMA')
  const home = keyIdOf(card.home), key = cardKeyId(card.key.public_key)
  if (o.home !== undefined && o.home !== home) return no('WRONG_HOME')
  if (card.purpose !== o.purpose) return no('WRONG_PURPOSE')
  if (!signaturesOk(card)) return no('BAD_SIGNATURE')
  const ids = { home, key }
  if (Date.parse(card.made_at) > now + SKEW_MS) return no('NOT_YET', ids)
  if (Date.parse(card.ends_at) <= now) return no('ENDED', ids)
  // A replaced key never comes back, even after the newer card has ended.
  for (const other of o.others ?? []) {
    if (shapeOk(other) && other.replaces === key && other.purpose === card.purpose && keyIdOf(other.home) === home && signaturesOk(other)) return no('REPLACED', ids)
  }
  return { ok: true, code: 'OK', ...ids }
}
