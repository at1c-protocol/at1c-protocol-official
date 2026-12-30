// AT1C door: meeting somebody once, and asking them for a yes. PRACTICE VERSION, not outside reviewed; labels end in -draft.
//   invitation   16 random bytes in a link. They open one parcel at the sorting station: the inviter's card.
//   meeting      the newcomer answers with their own card and an ML-KEM-768 secret. Both sides then hold the same keys, and
//                the same 12-digit number, which covers both cards. They compare it on a call.
//   joining      each signs the meeting with their own ML-DSA-65 key (an AT1C receipt, format 3)
//   after that   requests and answers travel through the station, encrypted, one key for each direction. A yes is a receipt.
import { sha256 } from '@noble/hashes/sha2.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { scryptAsync } from '@noble/hashes/scrypt.js'
import { gcm } from '@noble/ciphers/aes.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { LocalKeyApprover } from '../../packages/sdk/src/approver'
import { verifyReceiptV3, attachmentHashOf, jcs } from '../../packages/sdk/src/verify'
const enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: true })
const hex = (u) => Array.from(u, (x) => x.toString(16).padStart(2, '0')).join('')
export const b64 = (u) => { let s = ''; for (const c of u) s += String.fromCharCode(c); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }
export const un = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
export const isB64 = (s, n) => { try { return typeof s === 'string' && /^[A-Za-z0-9_-]+$/.test(s) && (!n || un(s).length === n) && b64(un(s)) === s } catch { return false } }
const isHex = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s)
export const rnd = (n) => crypto.getRandomValues(new Uint8Array(n))
export const hash = (o) => 'sha256:' + hex(sha256(enc.encode(jcs(o))))
const exact = (o, ks) => !!o && typeof o === 'object' && !Array.isArray(o) && jcs(Object.keys(o).sort()) === jcs([...ks].sort())
/** Plain text a human can trust the look of: no hidden or direction-changing characters. */
export const text = (s, max) => typeof s === 'string' && s === s.trim() && s.length <= max && !/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/.test(s)
const need = (ok, why) => { if (!ok) throw new Error(why) }
const L = 'AT1C/circle/v1-draft '
const derive = (secret, what, n = 32, salt) => hkdf(sha256, secret, salt, enc.encode(L + what), n)

// ── Who I am ──
export const idOf = (pub) => 'at1c#' + hex(sha256(un(pub))).slice(0, 32)
export const keyFrom = (seed) => { const pub = b64(ml_dsa65.keygen(seed).publicKey); return { seed, pub, id: idOf(pub) } }

// ── Boxes and parcels. Every parcel is the same size, so its size says nothing. ──
const SIZE = 24576
export const newBox = () => hex(rnd(32))
export const addressOf = (secret) => hex(sha256(enc.encode('AT1C/box/v1 ' + secret)))
export function seal(key, o) {
  const j = enc.encode(JSON.stringify(o)); need(j.length + 4 <= SIZE, 'too long')
  const p = new Uint8Array(SIZE), nonce = rnd(12); new DataView(p.buffer).setUint32(0, j.length); p.set(j, 4)
  const box = gcm(key, nonce, enc.encode(L + 'parcel')).encrypt(p), out = new Uint8Array(12 + box.length); out.set(nonce); out.set(box, 12); return b64(out)
}
export function open(key, parcel) {
  try { const u = un(parcel), p = gcm(key, u.slice(0, 12), enc.encode(L + 'parcel')).decrypt(u.slice(12)); return p.length === SIZE ? JSON.parse(dec.decode(p.subarray(4, 4 + new DataView(p.buffer, p.byteOffset).getUint32(0)))) : null } catch { return null }
}

// ── Signing: always an AT1C receipt ──
async function sign(key, audience, type, resource, payload) {
  const a = new LocalKeyApprover({ authority: key.id, seed: key.seed, prompt: async () => true })
  return a.approve({ audience, agent_id: audience, agent_public_key: '', type, class: 'compensable', resource, payload })
}
function good(pub, s, audience, type, resource, payload) {
  try {
    const r = s.receipt, at = new Date(r.issued_at), day = 864e5
    return r.decision === 'approved' && jcs(s.attachment.payload) === jcs(payload) && verifyReceiptV3(r, {
      now: at, allowedAlgs: ['ML-DSA-65'], nonces: { checkAndRecord: () => true }, revoked: new Set(),
      pinned: { [idOf(pub)]: { alg: 'ML-DSA-65', public_key: pub, valid_from: new Date(+at - day).toISOString(), valid_until: new Date(+at + day).toISOString(), revoked: false } },
      expected: { audience, agent_id: audience, type, resource, payload_hash: attachmentHashOf(s.attachment) },
    }).ok
  } catch { return false }
}

// ── Meeting ──
const opener = (s) => ({ box: hex(derive(un(s), 'invitation box')), key: derive(un(s), 'invitation key') })
export const isInvite = (s) => isB64(s, 16)
const cardA = (c) => exact(c, ['v', 'name', 'key', 'kem', 'box', 'note']) && c.v === L && text(c.name, 60) && c.name && isB64(c.key, 1952) && isB64(c.kem, 1184) && isHex(c.box) && text(c.note, 300)
const cardB = (c) => exact(c, ['v', 'name', 'key', 'ct', 'box']) && c.v === L && text(c.name, 60) && c.name && isB64(c.key, 1952) && isB64(c.ct, 1088) && isHex(c.box)
/** The inviter. Returns the link's secret, the parcel to drop, and what to keep until the answer comes. */
export function invite(me, note) {
  const s = b64(rnd(16)), kem = rnd(64), box = newBox(), o = opener(s)
  const card = { v: L, name: me.name, key: me.pub, kem: b64(ml_kem768.keygen(kem).publicKey), box: addressOf(box), note }
  need(cardA(card), 'this cannot be sent')
  return { s, drop: { to: addressOf(o.box), parcel: seal(o.key, card) }, keep: { s, kem: b64(kem), box, card } }
}
export const inviteBox = (s) => opener(s).box
/** The newcomer reads the inviter's card. null if it is not one. */
export const readInvite = (s, parcel) => { const c = open(opener(s).key, parcel); return cardA(c) ? c : null }
function both(s, a, b, shared, inviter) {
  const meeting = hash({ a, b }), t = enc.encode(meeting), secret = new Uint8Array(48); secret.set(shared); secret.set(un(s), 32)
  const k1 = b64(derive(secret, 'from inviter', 32, t)), k2 = b64(derive(secret, 'from newcomer', 32, t)), o = inviter ? b : a
  return { name: o.name, key: o.key, id: idOf(o.key), box: o.box, meeting, out: inviter ? k1 : k2, in: inviter ? k2 : k1 }
}
/** The newcomer says yes. Returns the parcel to drop and the new person, still to be checked on a call. */
export function answerInvite(me, s, card) {
  need(cardA(card) && card.key !== me.pub, 'this is your own invitation')
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(un(card.kem)), box = newBox()
  const b = { v: L, name: me.name, key: me.pub, ct: b64(cipherText), box: addressOf(box) }
  return { drop: { to: card.box, parcel: seal(opener(s).key, b) }, person: { ...both(s, card, b, sharedSecret, false), mybox: box, note: card.note } }
}
/** The inviter reads the answer. null if it is not one. */
export function readAnswer(keep, parcel) {
  const b = open(opener(keep.s).key, parcel); if (!cardB(b) || b.key === keep.card.key) return null
  const shared = ml_kem768.decapsulate(un(b.ct), ml_kem768.keygen(un(keep.kem)).secretKey)
  return { ...both(keep.s, keep.card, b, shared, true), mybox: keep.box, note: keep.card.note }
}
/** Twelve digits over both cards. scrypt makes each guess slow. */
export async function number(p) { let x = 0n; for (const c of await scryptAsync(enc.encode(p.meeting), enc.encode(L + 'number'), { N: 131072, r: 8, p: 1, dkLen: 32, asyncTick: 20 })) x = x * 256n + BigInt(c); return (x % 10n ** 12n).toString().padStart(12, '0') }
const JOIN = 'circle.join', where = (m) => 'Meeting ' + m.slice(7, 23)
export const join = async (key, p) => ({ t: 'joined', proof: await sign(key, p.id, JOIN, where(p.meeting), { meeting: p.meeting }) })
export const joinOk = (me, p, m) => good(p.key, m.proof, me.id, JOIN, where(p.meeting), { meeting: p.meeting })

// ── Asking, and answering ──
export function request(me, p, what, why) { const r = { id: b64(rnd(12)), from: me.id, to: p.id, what, why }; need(requestOk(r, me.id, p.id), 'this cannot be sent'); return r }
export const requestOk = (r, from, to) => exact(r, ['id', 'from', 'to', 'what', 'why']) && isB64(r.id, 12) && r.from === from && r.to === to && text(r.what, 140) && r.what.length > 0 && text(r.why, 400)
const YES = 'circle.yes', on = (r) => 'Request ' + r.id
/** A yes: signed over the exact request, and over the last link of my own chain. */
export const yes = async (key, r, chain) => ({ t: 'answer', id: r.id, yes: true, chain, proof: await sign(key, r.from, YES, on(r), { request: r, chain }) })
export const no = (r) => ({ t: 'answer', id: r.id, yes: false })
/** 'yes', 'no', or '' if it does not hold. */
export function answered(r, pub, m) {
  if (m.id !== r.id) return ''
  if (m.yes === false) return 'no'
  return m.yes === true && typeof m.chain === 'string' && good(pub, m.proof, r.from, YES, on(r), { request: r, chain: m.chain }) ? 'yes' : ''
}

// ── The chain: everything I have said. Each link holds the one before it. ──
export const START = 'sha256:' + '0'.repeat(64)
export const head = (chain) => (chain.length ? hash(chain.at(-1)) : START)
export const link = (chain, said, about) => [...chain, { n: chain.length + 1, prev: head(chain), when: new Date().toISOString(), said, about }]
export const chainOk = (chain) => chain.every((c, i) => c.n === i + 1 && c.prev === (i ? hash(chain[i - 1]) : START))

// ── Six digits lock my key on this device. On top, where the browser allows, a key that cannot be copied out of it. ──
const pinKey = (digits, salt) => scryptAsync(enc.encode(digits), un(salt), { N: 131072, r: 8, p: 1, dkLen: 32, asyncTick: 20 })
export async function lockKey(seed, digits, device) {
  const salt = b64(rnd(16)), n = rnd(12); let u = gcm(await pinKey(digits, salt), n, enc.encode(L + 'my key')).encrypt(seed)
  const o = { salt, nonce: b64(n) }
  if (device) { const d = rnd(12); u = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: d }, device, u)); o.device = b64(d) }
  return { ...o, box: b64(u) }
}
export async function unlockKey(l, digits, device) {
  let u = un(l.box); if (l.device) { need(device, 'NO_DEVICE_KEY'); u = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un(l.device) }, device, u)) }
  try { return keyFrom(gcm(await pinKey(digits, l.salt), un(l.nonce), enc.encode(L + 'my key')).decrypt(u)) } catch { return null }
}
