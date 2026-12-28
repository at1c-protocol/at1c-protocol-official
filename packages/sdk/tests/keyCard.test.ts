// Key cards, format 1 (spec/key-card.md). Cards come from spec/test-vectors/key-card-v1.json; signing with
// SLH-DSA-SHA2-192s takes seconds, so most tests change ready-made cards. THROWAWAY test keys.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as path from 'path'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { buildKeyCard, verifyKeyCard, cardKeyId, KEY_CARD_ACCEPT_CONTEXT, KEY_CARD_CONTEXT, type KeyCard } from '../src/keyCard'
import { dualKeygen, IDENTITY_LOG_CONTEXT } from '../src/identityLog'
import { jcs, RECEIPT_CONTEXT } from '../src/verify'
import * as sdk from '../index'

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/key-card-v1.json'), 'utf-8'))
const C = (n: string): KeyCard => structuredClone(V.cards[n])
const now = new Date('2027-06-01T10:00:00Z')
const royalty = { purpose: 'royalty' as const, now }
const ctx = (s: string) => new TextEncoder().encode(s)
const code = (change: (c: any) => void, n = 'royalty') => { const c = C(n); change(c); return verifyKeyCard(c, royalty).code }

describe('key cards: the shared scenarios', () => {
  for (const s of V.scenarios) it(`${s.name}: ${s.expect}`, () => {
    const r = verifyKeyCard(C(s.card), { purpose: s.purpose, now: new Date(s.now), others: s.others.map(C) })
    expect(r.code).toBe(s.expect)
    expect(r.ok).toBe(s.expect === 'OK')
  })
  it('names the home key and the everyday key', () => {
    const r = verifyKeyCard(C('royalty'), royalty)
    expect([r.ok, r.code, r.home, r.key]).toEqual([true, 'OK', V.homes.home, V.keys.royalty_1])
  })
})

describe('key cards: nothing can be changed or moved', () => {
  it('refuses any change to what was signed', () => {
    expect(code((c) => { c.ends_at = '2036-01-01T10:00:00Z' })).toBe('BAD_SIGNATURE')
    expect(code((c) => { c.made_at = '2027-01-01T10:00:01Z' })).toBe('BAD_SIGNATURE')
    expect(code((c) => { c.key = C('keys_of_life').key })).toBe('BAD_SIGNATURE')
    expect(code((c) => { c.replaces = V.keys.keys_of_life })).toBe('BAD_SIGNATURE')
    expect(code((c) => { delete c.replaces }, 'royalty_new')).toBe('BAD_SIGNATURE')
    const other = C('keys_of_life'); other.purpose = 'royalty'
    expect(verifyKeyCard(other, royalty).code).toBe('BAD_SIGNATURE')
  })
  it('refuses a card moved to another home, even with that home key signature', () => {
    expect(code((c) => { c.home = C('stranger').home; c.signatures.home = C('stranger').signatures.home })).toBe('BAD_SIGNATURE')
  })
  it('needs both halves of the home signature, and the everyday key as well', () => {
    const o = C('royalty_new').signatures
    expect(code((c) => { c.signatures.home.ml_dsa_65 = o.home.ml_dsa_65 })).toBe('BAD_SIGNATURE')
    expect(code((c) => { c.signatures.home.slh_dsa_sha2_192s = o.home.slh_dsa_sha2_192s })).toBe('BAD_SIGNATURE')
    expect(code((c) => { c.signatures.key = o.key })).toBe('BAD_SIGNATURE')
    expect(code((c) => { delete c.signatures.home.slh_dsa_sha2_192s })).toBe('BAD_SIGNATURE')
    expect(code((c) => { delete c.signatures.key })).toBe('SCHEMA')
  })
  it('uses its own labels', () => {
    const c = C('royalty'), { signatures, ...body } = c, m = ctx(jcs(body)), b = (s: string) => new Uint8Array(Buffer.from(s, 'base64url'))
    const good = (sig: string, key: string, label: string) => ml_dsa65.verify(b(sig), m, b(key), { context: ctx(label) })
    expect(good(signatures.key, c.key.public_key, KEY_CARD_ACCEPT_CONTEXT)).toBe(true)
    expect(good(signatures.home.ml_dsa_65, c.home.ml_dsa_65, KEY_CARD_CONTEXT)).toBe(true)
    for (const l of [KEY_CARD_CONTEXT, RECEIPT_CONTEXT, IDENTITY_LOG_CONTEXT, '']) expect(good(signatures.key, c.key.public_key, l)).toBe(false)
    for (const l of [KEY_CARD_ACCEPT_CONTEXT, RECEIPT_CONTEXT, IDENTITY_LOG_CONTEXT, '']) expect(good(signatures.home.ml_dsa_65, c.home.ml_dsa_65, l)).toBe(false)
  })
})

describe('key cards: shape', () => {
  it('refuses anything that is not exactly a card, and never throws', () => {
    for (const x of [null, undefined, 1, 'card', [], {}, { card: KEY_CARD_CONTEXT }]) expect(verifyKeyCard(x, royalty).code).toBe('SCHEMA')
    expect(code((c) => { c.note = 'hello' })).toBe('SCHEMA')
    expect(code((c) => { c.key.note = 'hello' })).toBe('SCHEMA')
    expect(code((c) => { c.signatures.extra = 'x' })).toBe('SCHEMA')
    expect(code((c) => { c.card = 'AT1C/key-card/v2' })).toBe('SCHEMA')
    expect(code((c) => { c.key.alg = 'Ed25519' })).toBe('SCHEMA')
    expect(code((c) => { c.purpose = 'anything at all' })).toBe('SCHEMA')
    expect(code((c) => { c.replaces = undefined })).toBe('SCHEMA')
    expect(code((c) => { c.ends_at = '2027-02-31T10:00:00Z' })).toBe('SCHEMA')
    expect(code((c) => { c.ends_at = c.made_at })).toBe('SCHEMA')
    expect(code((c) => { c.ends_at = '2047-01-01T10:00:00Z' })).toBe('SCHEMA')
  })
  it('refuses a card that hands out the home key itself', () => {
    expect(code((c) => { const half = c.home.ml_dsa_65; c.key.public_key = half })).toBe('SCHEMA')
  })
  it('refuses a checker with a broken clock', () => {
    expect(verifyKeyCard(C('royalty'), { purpose: 'royalty', now: new Date('nonsense') }).ok).toBe(false)
  })
})

describe('key cards: the checker decides', () => {
  it('can insist on the home key it already knows', () => {
    expect(verifyKeyCard(C('royalty'), { ...royalty, home: V.homes.home }).ok).toBe(true)
    expect(verifyKeyCard(C('royalty'), { ...royalty, home: V.homes.private_home }).code).toBe('WRONG_HOME')
  })
  it('a replaced key stays replaced after the newer card has ended', () => {
    const r = verifyKeyCard(C('keys_of_life'), { purpose: 'keys-of-life', now: new Date('2030-01-01T10:00:00Z'), others: [C('royalty_new')] })
    expect(r.ok).toBe(true)
    expect(verifyKeyCard(C('royalty'), { purpose: 'royalty', now: new Date('2028-12-31T00:00:00Z'), others: [C('royalty_new')] }).code).toBe('REPLACED')
  })
  it('ignores a damaged replacement', () => {
    const bad = C('royalty_new'); bad.made_at = '2027-03-01T10:00:01Z'
    expect(verifyKeyCard(C('royalty'), { ...royalty, others: [bad, null as any, {} as any] }).ok).toBe(true)
  })
})

describe('key cards: making one', () => {
  it('makes a card that checks, and refuses mismatched keys', () => {
    const home = dualKeygen(), key = ml_dsa65.keygen(new Uint8Array(32).fill(7)), other = ml_dsa65.keygen(new Uint8Array(32).fill(8))
    const card = buildKeyCard({ home, key, purpose: 'agent-approval', now })
    expect(verifyKeyCard(card, { purpose: 'agent-approval', now })).toEqual({ ok: true, code: 'OK', home: home.keyId, key: cardKeyId(card.key.public_key) })
    expect(() => buildKeyCard({ home, key: { publicKey: key.publicKey, secretKey: other.secretKey }, purpose: 'royalty', now })).toThrow()
  }, 60000)
  it('refuses bad settings before signing', () => {
    const o: any = { home: {}, key: {}, purpose: 'royalty', now }
    for (const days of [0, 1.5, 3654]) expect(() => buildKeyCard({ ...o, days })).toThrow('days')
    expect(() => buildKeyCard({ ...o, purpose: 'x' })).toThrow('purpose')
  })
  it('is offered by the package, without the raw signing functions', () => {
    expect(typeof sdk.buildKeyCard).toBe('function')
    expect((sdk as any).dualSign).toBeUndefined()
  })
})
