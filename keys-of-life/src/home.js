// The home key and its card for this record (spec/key-card.md). The home key is worked out from the record's own signing
// seed, so any copy of the file and the Signing Phrase bring it back, and records made before it existed have one too.
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { dualKeygen } from '../../packages/sdk/src/identityLog'
import { buildKeyCard, verifyKeyCard, cardKeyId, MAX_CARD_DAYS } from '../../packages/sdk/src/keyCard'
const enc = new TextEncoder(), from = (seed, label, n) => hkdf(sha256, seed, undefined, enc.encode(label), n)
/** Encrypts the owner's private part (cards). Only the Signing Phrase leads to the seed. */
export const ownKey = seed => from(seed, 'AT1C/keys-own/v1', 32)
/** Slow: two SLH-DSA operations. */
export function makeCard(seed, now) {
  const s = from(seed, 'AT1C/home-key/v1', 104)
  return buildKeyCard({ home: dualKeygen({ ml_dsa_65: s.slice(0, 32), slh_dsa_sha2_192s: s.slice(32) }), key: ml_dsa65.keygen(seed), purpose: 'keys-of-life', now, days: MAX_CARD_DAYS })
}
/** The card is good, and is for this record's own key. */
export const cardOk = (card, publicKey, now) => { try { const r = verifyKeyCard(card, { purpose: 'keys-of-life', now }); return r.ok && r.key === cardKeyId(publicKey) ? r.home : '' } catch { return '' } }
