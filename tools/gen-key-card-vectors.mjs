// Writes spec/test-vectors/key-card-v1.json: key cards for the SDK tests and for independent checking
// (tools/check_key_card_vectors.py). THROWAWAY keys from fixed seeds. Needs the built SDK.
//
//   node tools/gen-key-card-vectors.mjs [out.json]
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
const here = path.dirname(fileURLToPath(import.meta.url))
const sdkDir = path.join(here, '..', 'packages', 'sdk')
const require = createRequire(path.join(sdkDir, 'package.json'))
const sdk = require(process.env.AT1C_SDK || path.join(sdkDir, 'dist', 'index.js'))
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js')
const out = process.argv[2] || path.join(here, '..', 'spec', 'test-vectors', 'key-card-v1.json')
const seed = (label, n) => {
  let b = Buffer.alloc(0)
  for (let c = 0; b.length < n; c++) b = Buffer.concat([b, createHash('sha256').update(`AT1C key-card test vector THROWAWAY ${label} ${c}`).digest()])
  return new Uint8Array(b.subarray(0, n))
}
const home = (n) => sdk.dualKeygen({ ml_dsa_65: seed(n + ' ml', 32), slh_dsa_sha2_192s: seed(n + ' slh', 72) })
const day = (n) => ml_dsa65.keygen(seed(n, 32))
const H = home('home'), P = home('private home'), r1 = day('royalty 1'), r2 = day('royalty 2'), k1 = day('keys of life')
const now = new Date('2027-01-01T10:00:00Z')
const idOf = (k) => sdk.cardKeyId(Buffer.from(k.publicKey).toString('base64url'))
const card = (name, o) => { process.stderr.write(`card ${name}\n`); return sdk.buildKeyCard({ now, ...o }) }
const cards = {
  royalty: card('royalty', { home: H, key: r1, purpose: 'royalty' }),
  keys_of_life: card('keys_of_life', { home: H, key: k1, purpose: 'keys-of-life', days: 3653 }),
  royalty_new: card('royalty_new', { home: H, key: r2, purpose: 'royalty', now: new Date('2027-03-01T10:00:00Z'), replaces: idOf(r1) }),
  // Another home key (here, the same human's Private identity) saying it replaces a key it never handed out.
  stranger: card('stranger', { home: P, key: r2, purpose: 'royalty', replaces: idOf(r1) }),
}
const at = '2027-06-01T10:00:00Z', scenarios = [
  ['a royalty card in date', 'royalty', 'royalty', at, [], 'OK'],
  ['a keys of life card in date', 'keys_of_life', 'keys-of-life', at, [], 'OK'],
  ['a card used for something else', 'royalty', 'agent-approval', at, [], 'WRONG_PURPOSE'],
  ['a card after its end', 'royalty', 'royalty', '2029-01-01T10:00:00Z', [], 'ENDED'],
  ['a card before it was made', 'royalty', 'royalty', '2026-12-31T10:00:00Z', [], 'NOT_YET'],
  ['the old card once the new one is known', 'royalty', 'royalty', at, ['royalty_new'], 'REPLACED'],
  ['the new card', 'royalty_new', 'royalty', at, ['royalty'], 'OK'],
  ['a stranger cannot replace a key', 'royalty', 'royalty', at, ['stranger'], 'OK'],
].map(([name, c, purpose, now, others, expect]) => ({ name, card: c, purpose, now, others, expect }))
fs.writeFileSync(out, JSON.stringify({
  note: 'THROWAWAY test keys from fixed seeds. Never use them for anything. Spec: spec/key-card.md',
  homes: { home: H.keyId, private_home: P.keyId }, keys: { royalty_1: idOf(r1), royalty_2: idOf(r2), keys_of_life: idOf(k1) }, cards, scenarios,
}, null, 1) + '\n')
process.stderr.write(`wrote ${out}\n`)
