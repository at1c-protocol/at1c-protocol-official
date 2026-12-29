// AT1C Royalty for two people on two computers. PRACTICE VERSION, not outside reviewed; formats end in -draft and will change.
// No server and no account: messages go back and forth.
//   agreement   the terms and BOTH public keys; its fingerprint is its ID
//   signed      one AT1C receipt from each side over that ID
//   payments    a chain only the payer can add to
//   receipts    a chain only the maker can add to; each names one payment, accepts a new payer,
//               seals who should have it after a death, or says "I am here"
//   moves       one chain for each side: who took that side over. The one leaving and the newcomer both sign, over the
//               ORIGINAL agreement's ID, so the terms cannot change on the way. From then on only the newcomer's key counts.
// Two chains, so both sides can work at the same time and their copies can be joined again. A side that shows two different
// histories is caught when the copies meet. Every signature is an AT1C receipt (format 3), made and checked by the SDK's code.
import { sha256 } from '@noble/hashes/sha2.js'
import { scryptAsync } from '@noble/hashes/scrypt.js'
import { gcm } from '@noble/ciphers/aes.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { LocalKeyApprover } from '../../packages/sdk/src/approver'
import { verifyReceiptV3, attachmentHashOf, jcs } from '../../packages/sdk/src/verify'
import { WORDS } from '../../packages/sdk/src/wordlist'
import { word } from '../../keys-of-life/src/kind-words.js'
const enc = new TextEncoder(), dec = new TextDecoder()
const hex = (u) => Array.from(u, (x) => x.toString(16).padStart(2, '0')).join('')
const b64 = (u) => { let s = ''; for (const c of u) s += String.fromCharCode(c); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }
const un = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const isB64 = (s, n) => { try { return typeof s === 'string' && /^[A-Za-z0-9_-]+$/.test(s) && (!n || un(s).length === n) && b64(un(s)) === s } catch { return false } }
export const rnd = (n) => crypto.getRandomValues(new Uint8Array(n))
export const hash = (o) => 'sha256:' + hex(sha256(enc.encode(jcs(o))))
export const V = 'AT1C/royalty-agreement/v3-draft', AUDIENCE = 'AT1C Royalty'
export const other = (role) => (role === 'creator' ? 'payer' : 'creator')

// ── Keys and signatures ──
const idOf = (pub) => 'royalty#' + hex(sha256(un(pub))).slice(0, 32)
export const keyFrom = (seed) => { const pub = b64(ml_dsa65.keygen(seed).publicKey); return { seed, pub, id: idOf(pub) } }
async function sign(key, type, id, payload) {
  const a = new LocalKeyApprover({ authority: key.id, seed: key.seed, prompt: async () => true })
  return a.approve({ audience: AUDIENCE, agent_id: 'royalty', agent_public_key: '', type, class: 'compensable', resource: 'Royalty agreement ' + id.slice(7, 23), payload })
}
function good(pub, s, type, id, payload) {
  try {
    const r = s.receipt, at = new Date(r.issued_at), day = 864e5
    return r.decision === 'approved' && jcs(s.attachment.payload) === jcs(payload) && verifyReceiptV3(r, {
      now: at, allowedAlgs: ['ML-DSA-65'], nonces: { checkAndRecord: () => true }, revoked: new Set(),
      pinned: { [idOf(pub)]: { alg: 'ML-DSA-65', public_key: pub, valid_from: new Date(+at - day).toISOString(), valid_until: new Date(+at + day).toISOString(), revoked: false } },
      expected: { audience: AUDIENCE, agent_id: 'royalty', type, resource: 'Royalty agreement ' + id.slice(7, 23), payload_hash: attachmentHashOf(s.attachment) },
    }).ok
  } catch { return false }
}

// ── The agreement ──
const exact = (o, ks) => !!o && typeof o === 'object' && !Array.isArray(o) && jcs(Object.keys(o).sort()) === jcs([...ks].sort())
const text = (s) => typeof s === 'string' && s === s.trim() && s.length > 0 && s.length <= 120 && !/[\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/.test(s)
const whole = (n, max = 1e14) => Number.isSafeInteger(n) && n >= 0 && n <= max
const month = (s) => typeof s === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(s)
export const STEP = { month: 1, quarter: 3, year: 12 }
function termsOk(t) {
  if (t && t.kind === 'fixed') return exact(t, ['kind', 'amount']) && whole(t.amount) && t.amount > 0
  if (!t || t.kind !== 'percent' || !['sales', 'profit', 'income'].includes(t.of)) return false
  return exact(t, t.of === 'sales' ? ['kind', 'rate', 'of', 'vat'] : ['kind', 'rate', 'of']) && whole(t.rate, 10000) && t.rate > 0 && (t.of !== 'sales' || ['before', 'including'].includes(t.vat))
}
/** `until`: 'sells' (no end date, for as long as the work sells) or the month it ends. `passes`: after the maker, it is owed to whoever they leave it to.
 *  `follows`: whoever takes over the payer's side takes on this royalty with the same terms; the old payer still owes it until they
 *  have signed and the maker has accepted them.
 *  `open`: the role whose key is not known yet (a proposal), or undefined for a full agreement. */
export function agreementOk(a, open) {
  try {
    return exact(a, ['v', 'work', 'creator', 'payer', 'terms', 'currency', 'every', 'starts', 'until', 'passes', 'follows', 'nonce']) && a.v === V && text(a.work) && termsOk(a.terms) && ['GBP', 'EUR', 'USD'].includes(a.currency) &&
      Object.hasOwn(STEP, a.every) && month(a.starts) && (a.until === 'sells' || (month(a.until) && a.until > a.starts)) && typeof a.passes === 'boolean' && a.follows === true && isB64(a.nonce, 16) && a.creator.key !== a.payer.key &&
      ['creator', 'payer'].every((r) => exact(a[r], ['name', 'key']) && text(a[r].name) && (r === open ? a[r].key === '' : isB64(a[r].key, 1952)))
  } catch { return false }
}
export function propose(t, role, key) {
  const who = (r) => ({ name: t[r], key: r === role ? key.pub : '' })
  const p = { v: V, work: t.work, creator: who('creator'), payer: who('payer'), terms: t.terms, currency: t.currency, every: t.every, starts: t.starts, until: t.until, passes: t.passes, follows: true, nonce: b64(rnd(16)) }
  if (!agreementOk(p, other(role))) throw new Error('something in the agreement cannot be used')
  return p
}
export function complete(proposal, role, key) {
  const agreement = { ...proposal, [role]: { ...proposal[role], key: key.pub } }
  if (!agreementOk(proposal, role) || !agreementOk(agreement)) throw new Error('this proposal is not complete')
  return { agreement, id: hash(agreement), signed: {}, payments: [], receipts: [], moves: { creator: [], payer: [] } }
}
/** The agreement that came back is the one that was proposed, with only the other side's key added. */
export const matches = (agreement, proposal, openRole) => jcs({ ...agreement, [openRole]: { ...agreement[openRole], key: '' } }) === jcs(proposal)
export async function agree(d, role, key) { if (d.agreement[role].key !== key.pub) throw new Error('this is not your side'); d.signed[role] = await sign(key, 'royalty.agree', d.id, { agreement: d.id, role }) }

// ── Who holds each side now ──
const MINE = { payer: 'payments', creator: 'receipts' }
export const own = (role) => MINE[role]
/** Who holds `role`. With `i`: who held it when entry i of its own chain was made. */
export function holder(d, role, i = Infinity) { let h = d.agreement[role], hop = 0; d.moves[role].forEach((m, j) => { if (m.body.at <= i) { h = m.body; hop = j + 1 } }); return { name: h.name, key: h.key, hop } }
const lastMove = (d, role, i = d.moves[role].length) => (i ? hash(d.moves[role][i - 1].body) : d.id)
/** What the newcomer signs. It names the agreement and the exact place in the record, and holds no terms: there is nothing to change. */
export const moveBody = (d, role, name, pub) => ({ kind: 'moved', agreement: d.id, role, n: d.moves[role].length + 1, prev: lastMove(d, role), at: d[MINE[role]].length, after: prev(d, MINE[role]), knows: d[MINE[other(role)]].length, name, key: pub })
export async function take(d, role, name, key) { if (!check(d).complete) throw new Error('not agreed yet'); const body = moveBody(d, role, name, key.pub); if (!text(name) || everKey(d, key.pub)) throw new Error('this cannot be passed on'); return { body, to: await sign(key, 'royalty.take', d.id, { entry: hash(body) }) } }
const everKey = (d, pub) => ['creator', 'payer'].some((r) => d.agreement[r].key === pub || d.moves[r].some((m) => m.body.key === pub))
/** Is this what a newcomer called `name` would sign for the record as it stands now? */
export const takeOk = (d, role, name, m) => { try { return exact(m, ['body', 'to']) && isB64(m.body.key, 1952) && !everKey(d, m.body.key) && jcs({ ...m.body, knows: 0 }) === jcs({ ...moveBody(d, role, name, m.body.key), knows: 0 }) && whole(m.body.knows, d[MINE[other(role)]].length) && good(m.body.key, m.to, 'royalty.take', d.id, { entry: hash(m.body) }) } catch { return false } }
export async function passOn(d, role, name, key, m) { if (holder(d, role).key !== key.pub || !takeOk(d, role, name, m)) throw new Error('this cannot be passed on'); d.moves[role].push({ ...m, from: await sign(key, 'royalty.pass', d.id, { entry: hash(m.body) }) }) }

// ── After a death ──
// The maker's side may seal who should have it next. The record shows that a choice was made, never the name. Six words on a
// paper letter, kept with the will, open it: they make a single-use key that can do one thing, name the heir's own new key.
export const WAIT_DAYS = 30
const fromLetter = async (w, id) => { const u = await scryptAsync(enc.encode(w.join(' ')), enc.encode('AT1C/royalty-letter/v1 ' + id), { ...KDF, dkLen: 96, asyncTick: 20 }); return { key: keyFrom(u.slice(0, 32)), box: u.slice(32, 64), salt: b64(u.slice(64)) } }
const markOf = (d, name, pub, salt) => hash({ agreement: d.id, name, key: pub, salt })
const start = (d) => (d.moves.creator.length ? d.moves.creator.at(-1).body.at : 0)
/** The choice that counts for a claim made at place `at`: the newest by whoever held it then, unless they later said "I am here". */
function sealAt(d, from, at) { let x = null; d.receipts.slice(from, at).forEach((e) => { if (e.body.kind === 'sealed') x = e.body; if (e.body.kind === 'here') x = null }); return x }
export const sealed = (d) => !!sealAt(d, start(d), d.receipts.length)
async function add(d, key, type, extra) {
  both(d); if (holder(d, 'creator').key !== key.pub) throw new Error('only the holder can do this')
  const body = { ...extra, agreement: d.id, n: d.receipts.length + 1, prev: prev(d, 'receipts') }
  d.receipts.push({ body, by: await sign(key, type, d.id, { entry: hash(body) }) })
}
export async function choose(d, key, name, w) {
  if (!text(name) || !d.agreement.passes) throw new Error('this choice cannot be made')
  const l = await fromLetter(w, d.id); await add(d, key, 'royalty.choose', { kind: 'sealed', mark: markOf(d, name, l.key.pub, l.salt), note: await lock(l.box, 'letter ' + d.id, { name }) })
}
/** "I am here": ends any claim that is waiting, and the letter it came from stops working. */
export const here = (d, key) => add(d, key, 'royalty.here', { kind: 'here' })
/** Opens the letter. Returns { name, letter } or null. */
export async function openLetter(d, w) {
  const x = sealAt(d, start(d), d.receipts.length); if (!x) return null
  const l = await fromLetter(w, d.id), o = await unlock(l.box, 'letter ' + d.id, x.note)
  return o && x.mark === markOf(d, o.name, l.key.pub, l.salt) ? { name: o.name, letter: l } : null
}
export async function claim(d, { name, letter }, key) {
  const body = { ...moveBody(d, 'creator', name, key.pub), kind: 'inherited', letter: letter.key.pub, salt: letter.salt }
  if (everKey(d, key.pub)) throw new Error('this cannot be passed on')
  return { body, to: await sign(key, 'royalty.take', d.id, { entry: hash(body) }), from: await sign(letter.key, 'royalty.inherit', d.id, { entry: hash(body) }) }
}
/** Still good? Anything the holder signs after it, such as confirming a payment, ends it. */
export function inherit(d, m) { const n = structuredClone({ ...d, moves: { ...d.moves, creator: [...d.moves.creator, m] } }); if (m.body.kind !== 'inherited' || m.body.at !== d.receipts.length || !check(n).ok) throw new Error('ALTERED'); return n }
export const claimOk = (d, m) => { try { inherit(d, m); return true } catch { return false } }

export const accepted = (d, i) => { const h = hash(d.moves.payer[i].body); return d.receipts.some((x) => x.body.move === h) }
export async function accept(d, key, i) {
  const m = d.moves.payer[i]; if (!m || holder(d, 'creator').key !== key.pub || accepted(d, i)) throw new Error('this cannot be accepted')
  const body = { kind: 'accepted', agreement: d.id, n: d.receipts.length + 1, prev: prev(d, 'receipts'), move: hash(m.body) }
  d.receipts.push({ body, by: await sign(key, 'royalty.accept', d.id, { entry: hash(body) }) })
}

// ── Payments and receipts ──
export const due = (t, sales) => (t.kind === 'fixed' ? t.amount : Number((BigInt(sales) * BigInt(t.rate) + 5000n) / 10000n))
const prev = (d, list, i = d[list].length) => (i ? hash(d[list][i - 1].body) : d.id)
const both = (d) => { if (!d.signed.creator || !d.signed.payer) throw new Error('both sides sign first') }
export const isPeriod = (a, p) => { if (!month(p)) return false; const n = (s) => Number(s.slice(0, 4)) * 12 + Number(s.slice(5)) - 1, k = n(p) - n(a.starts); return k >= 0 && (a.until === 'sells' || p < a.until) && k % STEP[a.every] === 0 }
export async function pay(d, key, period, sales, paid) {
  both(d)
  const body = { kind: 'payment', agreement: d.id, n: d.payments.length + 1, prev: prev(d, 'payments'), period, sales, due: due(d.agreement.terms, sales), paid }
  if (key.pub !== holder(d, 'payer').key || !isPeriod(d.agreement, period) || d.payments.some((x) => x.body.period === period) || !whole(sales) || !whole(paid)) throw new Error('this payment cannot be recorded')
  d.payments.push({ body, by: await sign(key, 'royalty.pay', d.id, { entry: hash(body) }) })
}
export async function receive(d, key, n) {
  both(d)
  const p = d.payments[n - 1], payment = p && hash(p.body)
  if (!p || key.pub !== holder(d, 'creator').key || d.receipts.some((x) => x.body.payment === payment)) throw new Error('this payment cannot be confirmed')
  const body = { kind: 'received', agreement: d.id, n: d.receipts.length + 1, prev: prev(d, 'receipts'), payment }
  d.receipts.push({ body, by: await sign(key, 'royalty.receive', d.id, { entry: hash(body) }) })
}
export const confirmed = (d, n) => { const h = hash(d.payments[n - 1].body); return d.receipts.some((x) => x.body.payment === h) }

/** Checks everything in a copy. Never throws. A copy still waiting for a signature is `ok` but not `complete`. */
export function check(d) {
  const bad = [], need = (ok, m) => ok || bad.push(m); let n = 0
  try {
    if (!exact(d, ['agreement', 'id', 'signed', 'payments', 'receipts', 'moves']) || !exact(d.moves, ['creator', 'payer']) || !Array.isArray(d.moves.creator) || !Array.isArray(d.moves.payer) || d.moves.creator.length > 99 || d.moves.payer.length > 99 || !agreementOk(d.agreement) || !Array.isArray(d.payments) || !Array.isArray(d.receipts) || d.payments.length > 2400 || d.receipts.length > 2400) return { ok: false, complete: false, signatures: 0, bad: ['not a royalty agreement'] }
    const a = d.agreement, names = Object.keys(d.signed)
    need(hash(a) === d.id, 'the agreement was altered'); need(names.every((r) => r === 'creator' || r === 'payer'), 'an unknown signature')
    for (const r of ['creator', 'payer']) if (d.signed[r]) { n++; need(good(a[r].key, d.signed[r], 'royalty.agree', d.id, { agreement: d.id, role: r }), `the signature of ${a[r].name}`) }
    const complete = !!d.signed.creator && !!d.signed.payer, seen = new Set(), known = new Set(), done = new Set()
    need(complete || (!d.payments.length && !d.receipts.length && !d.moves.creator.length && !d.moves.payer.length), 'payments before both signed')
    const keys = new Set([a.creator.key, a.payer.key]), movedTo = new Set(), took = new Set()
    for (const r of ['creator', 'payer']) d.moves[r].forEach((m, i) => {
      const b = m.body, at = 'hand-over ' + (i + 1); n += 2
      const inh = r === 'creator' && b.kind === 'inherited'
      need(exact(m, ['body', 'to', 'from']) && exact(b, ['kind', 'agreement', 'role', 'n', 'prev', 'at', 'after', 'knows', 'name', 'key', ...(inh ? ['letter', 'salt'] : [])]) && (inh || b.kind === 'moved') && b.agreement === d.id && b.role === r && b.n === i + 1 && b.prev === lastMove(d, r, i) && text(b.name) && isB64(b.key, 1952) && whole(b.knows, 2400), at + ' is out of place')
      need(whole(b.at, d[MINE[r]].length) && (!i || b.at >= d.moves[r][i - 1].body.at) && b.after === prev(d, MINE[r], b.at), at + ' does not fit the record')
      need(!keys.has(b.key), at + ' uses a key again'); keys.add(b.key); if (r === 'payer') movedTo.add(hash(b))
      need(good(b.key, m.to, 'royalty.take', d.id, { entry: hash(b) }), 'the signature of ' + b.name); if (inh) {
        const x = sealAt(d, i ? d.moves[r][i - 1].body.at : 0, b.at)
        need(a.passes && !!x && isB64(b.letter, 1952) && !keys.has(b.letter) && x.mark === markOf(d, b.name, b.letter, b.salt), at + ' is not the sealed choice'); need(good(b.letter, m.from, 'royalty.inherit', d.id, { entry: hash(b) }), at + ' was not made with the letter')
      } else need(good(i ? d.moves[r][i - 1].body.key : a[r].key, m.from, 'royalty.pass', d.id, { entry: hash(b) }), at + ' was not signed by the one leaving')
    })
    d.payments.forEach((e, i) => {
      const b = e.body, at = 'payment ' + (i + 1); n++
      need(exact(b, ['kind', 'agreement', 'n', 'prev', 'period', 'sales', 'due', 'paid']) && b.kind === 'payment' && b.agreement === d.id && b.n === i + 1 && b.prev === prev(d, 'payments', i), at + ' is out of place')
      need(whole(b.sales) && whole(b.paid) && b.due === due(a.terms, b.sales), at + ' has a wrong sum'); need(isPeriod(a, b.period) && !seen.has(b.period), at + ' repeats a period or does not fit'); seen.add(b.period); known.add(hash(b))
      need(good(holder(d, 'payer', i).key, e.by, 'royalty.pay', d.id, { entry: hash(b) }), at + ' signature')
    })
    d.receipts.forEach((e, i) => {
      const b = e.body, at = 'confirmation ' + (i + 1); n++
      const K = { received: [['payment'], 'royalty.receive'], accepted: [['move'], 'royalty.accept'], sealed: [['mark', 'note'], 'royalty.choose'], here: [[], 'royalty.here'] }, k = Object.hasOwn(K, b.kind) ? K[b.kind] : [['?'], '']
      need(exact(b, ['kind', 'agreement', 'n', 'prev', ...k[0]]) && b.agreement === d.id && b.n === i + 1 && b.prev === prev(d, 'receipts', i), at + ' is out of place')
      if (b.kind === 'accepted') { need(movedTo.has(b.move) && !took.has(b.move), at + ' accepts nobody here'); took.add(b.move) }
      if (b.kind === 'received') { need(known.has(b.payment) && !done.has(b.payment), at + ' names no payment here'); done.add(b.payment) }
      if (b.kind === 'sealed') need(a.passes && /^sha256:[0-9a-f]{64}$/.test(b.mark) && isB64(b.note), at + ' is not a sealed choice')
      need(good(holder(d, 'creator', i).key, e.by, k[1], d.id, { entry: hash(b) }), at + ' signature')
    })
    return { ok: !bad.length, complete, signatures: n, bad }
  } catch { return { ok: false, complete: false, signatures: n, bad: ['this copy cannot be read'] } }
}
/** Joins two checked copies of the same agreement. Throws TWO_HISTORIES when one side signed two different records in the same place. */
export function merge(a, b) {
  if (!check(a).ok || !check(b).ok || a.id !== b.id) throw new Error('these copies do not belong together')
  const longest = (p, q) => { const [s, l] = p.length < q.length ? [p, q] : [q, p]; if (s.some((x, i) => hash(x.body) !== hash(l[i].body))) throw new Error('TWO_HISTORIES'); return l }, list = (k) => longest(a[k], b[k])
  const d = structuredClone({ ...a, signed: { ...b.signed, ...a.signed }, payments: list('payments'), receipts: list('receipts'), moves: { creator: longest(a.moves.creator, b.moves.creator), payer: longest(a.moves.payer, b.moves.payer) } })
  if (!check(d).ok) throw new Error('TWO_HISTORIES') // each copy was good alone: somebody signed after passing their side on
  return d
}

// ── Check number: 12 digits both sides read to each other. It covers the terms and both keys. scrypt makes each guess slow. ──
const KDF = { N: 131072, r: 8, p: 1, dkLen: 32 }
/** With a hand-over `m`, the number covers the newcomer's name, key and place in the record too. */
export async function number(d, m) { let x = 0n; for (const c of await scryptAsync(sha256(enc.encode(d.id + (m ? hash(m.body) : ''))), enc.encode('AT1C/royalty-check/v1'), KDF)) x = x * 256n + BigInt(c); return (x % 10n ** 12n).toString().padStart(12, '0') }

// ── Messages and the backup. Everything is encrypted: names and sums are nobody else's business. ──
//   invite   four words told by phone: the proposal and the key for later messages
//   part     only what is new (a signature, or new records), under the shared key. Small enough to travel inside a link.
//   priv     the owner's key, the shared key, the proposal. Kept by the browser and in the spare. Locked by six words only if its owner asks.
//   state    the agreement and its records so far, under the shared key. Kept beside priv.
export const NWORDS = { priv: 6, invite: 4, letter: 6 }
export const words = (kind) => Array.from({ length: NWORDS[kind] }, word)
export const tidy = (p) => p.normalize('NFKC').toLowerCase().trim().split(/[\s,.]+/).filter(Boolean)
export const unknown = (w) => w.filter((x) => !WORDS.includes(x))
export const tagOf = (k) => hex(sha256(new Uint8Array([...enc.encode('AT1C/royalty-tag/v1'), ...k]))).slice(0, 20)
const MAX = 2 ** 23, PAD = 512
async function squeeze(u, stream) {
  const r = new Blob([u]).stream().pipeThrough(stream).getReader(), got = []; let n = 0
  for (;;) { const { done, value } = await r.read(); if (done) break; n += value.length; if (n > MAX) { r.cancel().catch(() => {}); throw new Error('too big') } got.push(value) }
  const out = new Uint8Array(n); n = 0; for (const g of got) { out.set(g, n); n += g.length } return out
}
const pack = async (o) => { const j = await squeeze(enc.encode(JSON.stringify(o)), new CompressionStream('deflate-raw')), p = new Uint8Array(Math.ceil((j.length + 4) / PAD) * PAD); new DataView(p.buffer).setUint32(0, j.length); p.set(j, 4); return p }
const unpack = async (p) => JSON.parse(dec.decode(await squeeze(p.slice(4, 4 + new DataView(p.buffer, p.byteOffset).getUint32(0)), new DecompressionStream('deflate-raw'))))
const cat = (...l) => { const o = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { o.set(x, i); i += x.length } return o }
const lock = async (k, head, o) => { const nonce = rnd(12); return b64(cat(nonce, gcm(k, nonce, enc.encode('AT1C/royalty/v2-draft ' + head)).encrypt(await pack(o)))) }
const unlock = async (k, head, box) => { try { const u = un(box); return await unpack(gcm(k, u.slice(0, 12), enc.encode('AT1C/royalty/v2-draft ' + head)).decrypt(u.slice(12))) } catch { return null } }
const fromWords = (w, salt) => scryptAsync(enc.encode(w.join(' ')), un(salt), { ...KDF, asyncTick: 20 })
/** kind: 'invite' or 'priv'. Returns "salt.box". */
export async function sealWords(kind, w, o) { const salt = b64(rnd(16)); return salt + '.' + await lock(await fromWords(w, salt), kind + ' ' + salt, o) }
export async function openWords(kind, s, w) { const [salt, box] = String(s).split('.'); if (!isB64(salt, 16) || !box) return null; return unlock(await fromWords(w, salt), kind + ' ' + salt, box) }
export const sealState = (k, at, o) => lock(k, 'state ' + at, o)
export const openState = (k, at, s) => unlock(k, 'state ' + at, s)
/** Where a message goes: a side and how many times it has changed hands, such as p0 or c1. */
export const addr = (role, hop = 0) => role[0] + hop
const ADDR = /^[cp]\d{1,2}$/
export const sealPart = async (k, to, o) => tagOf(k) + '.' + to + '.' + await lock(k, 'part ' + to, o)
export const openPart = (k, to, s) => unlock(k, 'part ' + to, s.split('.')[2])

// A message is one line: r2 . length . body . e   The length and the ending show when a mail program has cut it.
export const wrap = (kind, body) => { const m = kind + '.' + body; return `r2.${m.length}.${m}.e` }
/** Finds a message in anything pasted: a link, or a whole email, even with the line broken up. */
export function unwrap(t) {
  t = String(t); const i = t.search(/r2\.\d{1,7}\./); if (i < 0) return { kind: '' }
  const m = /^r2\.(\d{1,7})\.([\s\S]*)$/.exec(t.slice(i).replace(/(\r?\n)[>\s]*/g, '').replace(/[\s\u200b\ufeff]/g, '')), n = Number(m[1])
  if (m[2].length < n + 2 || m[2].slice(n, n + 2) !== '.e') return { kind: 'cut' }
  const [kind, ...r] = m[2].slice(0, n).split('.')
  if (kind === 'i' && r.length === 2 && isB64(r[0], 16) && isB64(r[1])) return { kind: 'invite', body: r.join('.') }
  if (kind === 'p' && r.length === 3 && /^[0-9a-f]{20}$/.test(r[0]) && ADDR.test(r[1]) && isB64(r[2])) return { kind: 'part', body: r.join('.'), tag: r[0], to: r[1] }
  return { kind: '' }
}
export const news = (d, role, from) => ({ t: 'new', from, list: d[MINE[role]].slice(from), moves: d.moves[role] })
/** Adds what the other side sent. Returns the new agreement; the old one is untouched. Throws CUT_OFF, TWO_HISTORIES or GAP. */
export function apply(d, proposal, role, part) {
  const o = other(role); let n
  if (part.t === 'reply') {
    if (proposal[role].key === '') throw new Error('this message does not fit')
    const agreement = { ...proposal, [o]: { ...proposal[o], key: part.key } }
    n = { agreement, id: hash(agreement), signed: { [o]: part.signed }, payments: [], receipts: [], moves: { creator: [], payer: [] } }
    if (d && d.id === n.id) return d
    if (d && d.signed[role]) throw new Error('TWO_HISTORIES')
  } else if (!d) throw new Error('GAP')
  else if (part.t === 'final') n = { ...d, signed: { ...part.signed, ...d.signed } }
  else if (part.t === 'all') return merge(d, part.d)
  else if (part.t === 'moved') { // to the newcomer: the one leaving has signed
    const l = d.moves[role]; if (l.some((x) => hash(x.body) === hash(part.move.body))) return d
    n = structuredClone({ ...d, moves: { ...d.moves, [role]: [...l, part.move] } }); if (!check(n).ok) throw new Error('ALTERED')
    return apply(n, proposal, role, { t: 'new', from: part.from, list: part.list, moves: part.moves })
  }
  else if (part.t === 'new' && whole(part.from, 2400) && Array.isArray(part.list)) {
    const k = MINE[o], l = [...d[k]]; if (part.from > l.length) throw new Error('GAP')
    part.list.forEach((e, i) => { const at = part.from + i; if (at < l.length) { if (hash(l[at].body) !== hash(e.body)) throw new Error('TWO_HISTORIES') } else l.push(e) })
    const mv = part.moves || [], had = d.moves[o]; if (!Array.isArray(mv) || had.some((x, i) => mv[i] && hash(x.body) !== hash(mv[i].body))) throw new Error('TWO_HISTORIES')
    n = { ...d, [k]: l, moves: { ...d.moves, [o]: mv.length > had.length ? mv : had } }
  } else throw new Error('this message does not fit')
  n = structuredClone(n); const c = check(n); if (!c.ok || (part.t === 'reply' && !c.signatures)) throw new Error('ALTERED')
  return n
}
/** To the newcomer: the finished hand-over, and whatever the other side did since the offer was made. */
export const moved = (d, role) => { const move = d.moves[role].at(-1); return { ...news(d, other(role), move.body.knows), t: 'moved', move } }
export const BACKUP = 'AT1C/royalty-backup/v3-draft'
/** The private part: plain (the computer's own lock protects it), or a string locked by six words if the human asked for that. */
export const privOk = (p, role) => typeof p === 'string' || (exact(p, ['role', 'hop', 'seed', 'k', 'proposal', 'id']) && p.role === role && whole(p.hop, 99) && isB64(p.seed, 32) && isB64(p.k, 32))
export const backupOk = (f) => exact(f, ['file', 'role', 'hop', 'priv', 'state']) && whole(f.hop, 99) && f.file === BACKUP && ['creator', 'payer'].includes(f.role) && privOk(f.priv, f.role) && typeof f.state === 'string'
export const bytes = { b64, un }
