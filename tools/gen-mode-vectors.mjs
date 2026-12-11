// Writes spec/test-vectors/approval-modes-v1.json: signed approval-mode objects (mode records, a cancel, gate
// policies) with expected results, for independent checking (tools/check_mode_vectors.py checks both signature
// halves of every object with OpenSSL / Python, under its own label, without the SDK).
//
//   node tools/gen-mode-vectors.mjs [out.json]
//
// Needs the built SDK (cd packages/sdk && npm run build). AT1C_SDK overrides where it is loaded from (tests).
// Every key here comes from a fixed THROWAWAY seed. Never use these keys for anything. Slow: each SLH-DSA-SHA2-192s
// signature takes about two seconds.
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const sdk = require(process.env.AT1C_SDK || path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js')
const { slh_dsa_sha2_192s } = await import('@noble/post-quantum/slh-dsa.js')
const out = process.argv[2] || path.join(here, '..', 'spec', 'test-vectors', 'approval-modes-v1.json')

const seed = (label, n) => {
  const b = Buffer.alloc(n)
  let i = 0, c = 0
  while (i < n) { const h = createHash('sha256').update(`AT1C approval-modes test vector THROWAWAY ${label} ${c++}`).digest(); h.copy(b, i); i += h.length }
  return new Uint8Array(b)
}
let r = 0
const rand = (n) => seed('rand ' + (r++), n)
const b64 = (u) => Buffer.from(u).toString('base64url')

const AUTH = 'did:web:vectors.example#modes-THROWAWAY'
const AUD = 'gate.vectors.example'
const ml = ml_dsa65.keygen(seed('ml', 32))
const slh = slh_dsa_sha2_192s.keygen(seed('slh', 72))
const signer = { authority: AUTH, ml_dsa_65: ml.secretKey, slh_dsa_sha2_192s: slh.secretKey }
const T0 = Date.parse('2026-12-11T10:00:00Z'), D = 86400e3

const policy = sdk.makeGatePolicy({ audience: AUD, seq: 1, at: new Date(T0), signer,
  categories: { archive_mail: 'everyday', pay_invoice: 'money' }, amount_fields: { pay_invoice: 'amount_pence' } })
const st = sdk.makeModeRecord({ mode: 'standing', audience: AUD, agent_id: 'agent:bills', type: 'pay_invoice',
  resources: ['payee:acme-energy'], limits: { per_action_max: 2000, period: 'week', per_period_max: 5000, count_per_period: 3 },
  issued_at: new Date(T0), expires_at: new Date(T0 + 30 * D), signer, policy, rand })
const nv = sdk.makeModeRecord({ mode: 'never', audience: AUD, agent_id: 'agent:mail', type: 'delete_files',
  resources: ['dir:/home'], issued_at: new Date(T0), expires_at: new Date(T0 + 365 * D), signer, policy, rand })
const cancel = sdk.makeCancel({ cancels: st.record.record_id, audience: AUD, at: new Date(T0 + D), signer, rand })

const flip = (s, i) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1)
const v = []
v.push({ name: 'standing record', label: sdk.MANDATE_CONTEXT, object: st.record, expect: 'valid', display: st.display })
v.push({ name: 'never record', label: sdk.MANDATE_CONTEXT, object: nv.record, expect: 'valid', display: nv.display })
v.push({ name: 'cancel', label: sdk.MANDATE_CANCEL_CONTEXT, object: cancel, expect: 'valid' })
v.push({ name: 'gate policy', label: sdk.GATE_POLICY_CONTEXT, object: policy, expect: 'valid' })
v.push({ name: 'ML-DSA half changed', label: sdk.MANDATE_CONTEXT, expect: 'invalid',
  object: { ...st.record, signature: { ...st.record.signature, ml_dsa_65: flip(st.record.signature.ml_dsa_65, 10) } } })
v.push({ name: 'SLH-DSA half changed', label: sdk.MANDATE_CONTEXT, expect: 'invalid',
  object: { ...st.record, signature: { ...st.record.signature, slh_dsa_sha2_192s: flip(st.record.signature.slh_dsa_sha2_192s, 10) } } })
v.push({ name: 'cap raised after signing', label: sdk.MANDATE_CONTEXT, expect: 'invalid',
  object: { ...st.record, limits: { ...st.record.limits, per_action_max: 200000 } } })
v.push({ name: 'record checked under the policy label', label: sdk.GATE_POLICY_CONTEXT, object: st.record, expect: 'invalid' })
v.push({ name: 'policy checked under the mode-record label', label: sdk.MANDATE_CONTEXT, object: policy, expect: 'invalid' })

const doc = {
  description: 'AT1C approval modes, format 1 (spec/approval-modes.md). THROWAWAY keys: never use them for anything.',
  key: { authority: AUTH, ml_dsa_65: b64(ml.publicKey), slh_dsa_sha2_192s: b64(slh.publicKey) },
  signed_bytes: 'UTF-8 of RFC 8785 JCS of the object without "signature"; both halves pure mode under `label` as the FIPS 204/205 context string',
  vectors: v,
}
fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n')
console.error(`wrote ${v.length} vectors to ${out}`)
