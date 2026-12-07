// Runs every conformance vector in spec/test-vectors/receipt-v3.json (current) and receipt-v2.json (read-only
// format, kept for audits) through the matching verifier. The vectors are produced by an independent Python/OpenSSL
// implementation (tools/at1c_ref.py), so this also proves the SDK's labelled ML-DSA-65 signatures interoperate with
// another FIPS 204 implementation.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as path from 'path'
import {
  verifyReceiptV3, verifyReceiptV2, attachmentHashOf, RECEIPT_CONTEXT, RECEIPT_CONTEXT_V2, RECEIPT_CONTEXT_V3,
  type ReceiptFormat,
} from '../src/verify'

const load = (name: string) =>
  JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors', name), 'utf-8'))

const formats: { format: ReceiptFormat; data: any; verify: typeof verifyReceiptV3; label: string }[] = [
  { format: '3', data: load('receipt-v3.json'), verify: verifyReceiptV3, label: RECEIPT_CONTEXT_V3 },
  { format: '2', data: load('receipt-v2.json'), verify: verifyReceiptV2, label: RECEIPT_CONTEXT_V2 },
]

describe('signing labels', () => {
  it('new receipts are signed under the format 3 label', () => {
    expect(RECEIPT_CONTEXT).toBe('AT1C/receipt/v3')
    expect(RECEIPT_CONTEXT_V2).toBe('AT1C/receipt/v2')
  })
})

for (const { format, data, verify, label } of formats) {
  describe(`AT1C receipt v${format} conformance vectors`, () => {
    it(`the vector file is for format ${format} and its label`, () => {
      expect(data.receipt_version).toBe(format)
      expect(data.signing_context).toBe(label)
    })

    for (const v of data.vectors) {
      it(v.name, () => {
        const seen = new Set<string>(v.pre_seen_nonces)
        const result = verify(v.receipt, {
          now: new Date(v.now),
          pinned: v.pinned ?? data.pinned,
          allowedAlgs: data.allowed_algs,
          expected: v.expected_action,
          nonces: { checkAndRecord: (n: string) => (seen.has(n) ? false : (seen.add(n), true)) },
          revoked: new Set<string>(v.revoked),
        })
        expect(result).toEqual({ ok: v.expect.ok, code: v.expect.code })
      })
    }
  })

  describe(`AT1C attachment fingerprint vectors (format ${format})`, () => {
    for (const a of data.attachment_vectors.accept) {
      it(`fingerprint: ${a.name}`, () => {
        expect(attachmentHashOf(a.attachment, format)).toBe(a.payload_hash)
      })
    }
    for (const a of data.attachment_vectors.reject) {
      it(`refused: ${a.name}`, () => {
        expect(() => attachmentHashOf(a.attachment, format)).toThrow()
      })
    }
  })
}

describe('formats do not cross', () => {
  const v3 = formats[0].data
  const v2 = formats[1].data
  const ctx = (data: any, v: any) => ({
    now: new Date(v.now),
    pinned: data.pinned,
    allowedAlgs: data.allowed_algs,
    expected: v.expected_action,
    nonces: { checkAndRecord: () => true },
    revoked: new Set<string>(),
  })
  it('a valid format 3 receipt is refused by the format 2 verifier', () => {
    const v = v3.vectors.find((x: any) => x.name === 'valid-approved')
    expect(verifyReceiptV2(v.receipt, ctx(v3, v)).code).toBe('SCHEMA')
  })
  it('a valid format 2 receipt is refused by the format 3 verifier', () => {
    const v = v2.vectors.find((x: any) => x.name === 'valid-approved')
    expect(verifyReceiptV3(v.receipt, ctx(v2, v)).code).toBe('SCHEMA')
  })
  it('the default fingerprint is format 3 and refuses an unknown format', () => {
    const a = v3.attachment_vectors.accept[0]
    expect(attachmentHashOf(a.attachment)).toBe(a.payload_hash)
    expect(() => attachmentHashOf(a.attachment, '4' as any)).toThrow()
  })
})
