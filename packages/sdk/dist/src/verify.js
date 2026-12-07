"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.IDENTITY_LOG_CONTEXT = exports.RECEIPT_CONTEXT = exports.RECEIPT_CONTEXT_V2 = exports.RECEIPT_CONTEXT_V3 = exports.CURRENT_RECEIPT_FORMAT = void 0;
exports.jcs = jcs;
exports.attachmentHashOf = attachmentHashOf;
exports.verifyReceiptV3 = verifyReceiptV3;
exports.verifyReceiptV2 = verifyReceiptV2;
// AT1C receipt verifier, formats 3 (current) and 2 (read-only, for audits). Implements spec/receipt.md section 5
// and spec/keys.md. Tested against spec/test-vectors/receipt-v3.json and receipt-v2.json (tests/vectors.test.ts),
// which are produced by an independent Python/OpenSSL implementation (tools/at1c_ref.py). No dependency beyond
// @noble/post-quantum. Format 1 receipts (no signing label, no audience, unsalted payload hash) are refused: clean cut.
//
// Format 3 (SDK 4.0.0) differs from format 2 in one place: the agent's free-text `description` no longer sits in the
// signed, shareable receipt. It travels in the private attachment, covered by the salted fingerprint. A receipt is
// meant to be shown to outsiders and time-stamped, so free text the agent chose would be a hidden channel kept and
// signed for years. Format 3 is signed under its own label, so a format 2 signature can never pass as format 3.
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const crypto_1 = require("crypto");
exports.CURRENT_RECEIPT_FORMAT = '3';
const MAX_TTL_SECONDS = 86400;
const RE_ID = /^at1c_[0-9A-HJKMNP-TV-Z]{26}$/;
const RE_HASH = /^sha256:[0-9a-f]{64}$/;
const RE_B64U = /^[A-Za-z0-9_-]+$/;
const RE_SALT = /^[A-Za-z0-9_-]{43}$/;
const RE_TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const CLASSES = ['compensable', 'retriable', 'irreversible'];
/** Signing labels (FIPS 204 context strings). A signature made under one label fails under any other, so one kind
 *  of signed thing can never be passed off as another. The approver key MUST NOT sign anything unlabelled. */
exports.RECEIPT_CONTEXT_V3 = 'AT1C/receipt/v3';
exports.RECEIPT_CONTEXT_V2 = 'AT1C/receipt/v2'; // read-only: kept so old receipts stay checkable
/** The label new receipts are signed under (format 3). */
exports.RECEIPT_CONTEXT = exports.RECEIPT_CONTEXT_V3;
exports.IDENTITY_LOG_CONTEXT = 'AT1C/identity-log/v1'; // reserved; nothing in this SDK signs under it yet
/** RFC 8785 (JCS) for the value types receipts may contain: strings, safe integers, booleans, null, arrays, objects.
 *  Floats are rejected on purpose (spec/receipt.md section 2). Keys sort by UTF-16 code unit, as RFC 8785 requires. */
function jcs(v) {
    if (v === null)
        return 'null';
    switch (typeof v) {
        case 'string': return JSON.stringify(v);
        case 'boolean': return v ? 'true' : 'false';
        case 'number':
            if (!Number.isSafeInteger(v))
                throw new Error('floats and unsafe integers are not allowed');
            return String(v);
        case 'object': {
            if (Array.isArray(v))
                return '[' + Array.from(v, (x) => jcs(x)).join(',') + ']';
            const proto = Object.getPrototypeOf(v);
            if (proto !== Object.prototype && proto !== null)
                throw new Error('only plain objects are allowed');
            const o = v;
            const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
            return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcs(o[k])).join(',') + '}';
        }
        default: throw new Error('unsupported value type');
    }
}
/** True only for a well-formed attachment. Format 2: exactly `payload` and `salt`. Format 3: `payload` and `salt`,
 *  plus `description` (a string) if the agent gave one. The salt is 32 bytes, base64url. Nothing else is allowed. */
function attachmentOk(a, format) {
    if (a === null || typeof a !== 'object' || Array.isArray(a))
        return false;
    const keys = Object.keys(a);
    if (!keys.includes('payload') || !keys.includes('salt'))
        return false;
    if (format === '2' && keys.length !== 2)
        return false;
    if (format === '3') {
        if (keys.length === 3 ? !keys.includes('description') || typeof a.description !== 'string' : keys.length !== 2)
            return false;
    }
    if (a.payload === undefined)
        return false;
    return typeof a.salt === 'string' && RE_SALT.test(a.salt) && b64u(a.salt).length === 32;
}
/** The payload_hash: sha256 over the JCS form of the WHOLE attachment (format 3 `{ payload, salt, description? }`,
 *  format 2 `{ payload, salt }`). Default is the current format (3). Throws if the attachment is malformed or holds
 *  a value jcs() refuses. A gate computes this itself from the attachment it was handed; it never trusts a hash
 *  supplied next to it. */
function attachmentHashOf(attachment, format = exports.CURRENT_RECEIPT_FORMAT) {
    if (format !== '2' && format !== '3')
        throw new Error('unknown receipt format');
    if (!attachmentOk(attachment, format)) {
        throw new Error(format === '3'
            ? 'attachment must be exactly { payload, salt } or { payload, salt, description } with a 32-byte base64url salt'
            : 'attachment must be exactly { payload, salt } with a 32-byte base64url salt');
    }
    return 'sha256:' + (0, crypto_1.createHash)('sha256').update(jcs(attachment), 'utf8').digest('hex');
}
const b64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const CONTEXT_BYTES = {
    '2': new TextEncoder().encode(exports.RECEIPT_CONTEXT_V2),
    '3': new TextEncoder().encode(exports.RECEIPT_CONTEXT_V3),
};
const ts = (s) => Date.parse(s);
const isStr = (x) => typeof x === 'string' && x.length > 0;
function schemaOk(r, format) {
    try {
        // Format 3: the agent's free text must not be in the signed receipt (it belongs in the attachment).
        if (format === '3' && r.action !== null && typeof r.action === 'object' && 'description' in r.action)
            return false;
        return (r.version === format && RE_ID.test(r.receipt_id) &&
            (r.decision === 'approved' || r.decision === 'denied') &&
            RE_TS.test(r.issued_at) && RE_TS.test(r.expires_at) &&
            isStr(r.audience) &&
            isStr(r.actor?.agent_id) &&
            CLASSES.includes(r.action?.class) && RE_HASH.test(r.action?.payload_hash) &&
            typeof r.action?.type === 'string' && typeof r.action?.resource === 'string' &&
            RE_HASH.test(r.display_digest) &&
            isStr(r.approval?.authority) && isStr(r.approval?.alg) && RE_B64U.test(r.approval?.signature) &&
            RE_B64U.test(r.nonce) && b64u(r.nonce).length === 32);
    }
    catch {
        return false;
    }
}
/** Format 3 (current). Gates use this. Returns a code; ok is true only for 'OK'. First failing check wins; the nonce
 *  is consumed last. A format 2 receipt is refused here (SCHEMA): every format 2 receipt expired within a day of
 *  being made, so a live gate never needs one, and an old approver must not keep writing agent text into receipts. */
function verifyReceiptV3(receipt, ctx) {
    return verifyFormat('3', receipt, ctx);
}
/** Format 2, READ-ONLY: for auditing receipts made before SDK 4.0.0 (e.g. those kept in .at1c/receipts/).
 *  Do not use it in a gate. Its fingerprint is checked with attachmentHashOf(attachment, '2'). */
function verifyReceiptV2(receipt, ctx) {
    return verifyFormat('2', receipt, ctx);
}
function verifyFormat(format, receipt, ctx) {
    const fail = (code) => ({ ok: false, code });
    if (!schemaOk(receipt, format))
        return fail('SCHEMA');
    const ap = receipt.approval;
    if (ap.alg !== 'ML-DSA-65' || !ctx.allowedAlgs.includes(ap.alg))
        return fail('ALG_NOT_ALLOWED');
    // The key comes from the verifier's list, never from the receipt. Own entries only: an authority named like a
    // built-in property ("constructor", "__proto__") must not find anything.
    const rec = Object.prototype.hasOwnProperty.call(ctx.pinned, ap.authority) ? ctx.pinned[ap.authority] : undefined;
    if (!rec || typeof rec !== 'object')
        return fail('UNKNOWN_AUTHORITY');
    const now = ctx.now.getTime();
    if (rec.alg !== ap.alg || rec.revoked || !(ts(rec.valid_from) <= now && now < ts(rec.valid_until))) {
        return fail('KEY_NOT_VALID');
    }
    const unsigned = structuredClone(receipt);
    delete unsigned.approval.signature;
    let bytes;
    try {
        bytes = new TextEncoder().encode(jcs(unsigned));
    }
    catch {
        return fail('SCHEMA'); // e.g. a float in an extra field
    }
    let sigOk = false;
    try {
        sigOk = ml_dsa_js_1.ml_dsa65.verify(b64u(ap.signature), bytes, b64u(rec.public_key), { context: CONTEXT_BYTES[format] });
    }
    catch {
        sigOk = false;
    }
    if (!sigOk)
        return fail('BAD_SIGNATURE');
    if (receipt.decision !== 'approved')
        return fail('DENIED');
    const iat = ts(receipt.issued_at);
    const exp = ts(receipt.expires_at);
    if (exp <= iat || (exp - iat) / 1000 > MAX_TTL_SECONDS)
        return fail('BAD_TTL');
    if (now < iat)
        return fail('NOT_YET_VALID');
    if (now >= exp)
        return fail('EXPIRED');
    const e = ctx.expected;
    const a = receipt.action;
    if (!isStr(e.audience) || receipt.audience !== e.audience)
        return fail('AUDIENCE_MISMATCH');
    if (receipt.actor.agent_id !== e.agent_id || a.type !== e.type ||
        a.resource !== e.resource || a.payload_hash !== e.payload_hash)
        return fail('CONTEXT_MISMATCH');
    if (ctx.revoked.has(receipt.receipt_id))
        return fail('REVOKED');
    if (!ctx.nonces.checkAndRecord(receipt.nonce))
        return fail('REPLAY');
    return { ok: true, code: 'OK' };
}
//# sourceMappingURL=verify.js.map