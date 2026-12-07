export type VerifyCode = 'OK' | 'SCHEMA' | 'ALG_NOT_ALLOWED' | 'UNKNOWN_AUTHORITY' | 'KEY_NOT_VALID' | 'BAD_SIGNATURE' | 'DENIED' | 'BAD_TTL' | 'NOT_YET_VALID' | 'EXPIRED' | 'AUDIENCE_MISMATCH' | 'CONTEXT_MISMATCH' | 'REVOKED' | 'REPLAY';
export interface KeyRecord {
    alg: string;
    public_key: string;
    valid_from: string;
    valid_until: string;
    revoked: boolean;
}
export interface ExpectedAction {
    audience: string;
    agent_id: string;
    type: string;
    resource: string;
    payload_hash: string;
}
/** What travels beside a receipt: the exact payload, the random salt mixed into its fingerprint and (format 3 only,
 *  optional) the agent's own description. The receipt signs sha256(JCS(attachment)); without the whole attachment
 *  nobody can check or guess the payload or the description. */
export interface Attachment {
    payload: unknown;
    salt: string;
    description?: string;
}
/** Receipt formats this SDK can read. Approvers and gates use only the current one. */
export type ReceiptFormat = '2' | '3';
export declare const CURRENT_RECEIPT_FORMAT: ReceiptFormat;
/** Must be atomic and durable in production. Returns true if the nonce was new (and records it). */
export interface NonceStore {
    checkAndRecord(nonce: string): boolean;
}
export interface VerifyContext {
    now: Date;
    pinned: Record<string, KeyRecord>;
    allowedAlgs: string[];
    expected: ExpectedAction;
    nonces: NonceStore;
    revoked: Set<string>;
}
/** Signing labels (FIPS 204 context strings). A signature made under one label fails under any other, so one kind
 *  of signed thing can never be passed off as another. The approver key MUST NOT sign anything unlabelled. */
export declare const RECEIPT_CONTEXT_V3 = "AT1C/receipt/v3";
export declare const RECEIPT_CONTEXT_V2 = "AT1C/receipt/v2";
/** The label new receipts are signed under (format 3). */
export declare const RECEIPT_CONTEXT = "AT1C/receipt/v3";
export declare const IDENTITY_LOG_CONTEXT = "AT1C/identity-log/v1";
/** RFC 8785 (JCS) for the value types receipts may contain: strings, safe integers, booleans, null, arrays, objects.
 *  Floats are rejected on purpose (spec/receipt.md section 2). Keys sort by UTF-16 code unit, as RFC 8785 requires. */
export declare function jcs(v: unknown): string;
/** The payload_hash: sha256 over the JCS form of the WHOLE attachment (format 3 `{ payload, salt, description? }`,
 *  format 2 `{ payload, salt }`). Default is the current format (3). Throws if the attachment is malformed or holds
 *  a value jcs() refuses. A gate computes this itself from the attachment it was handed; it never trusts a hash
 *  supplied next to it. */
export declare function attachmentHashOf(attachment: unknown, format?: ReceiptFormat): string;
/** Format 3 (current). Gates use this. Returns a code; ok is true only for 'OK'. First failing check wins; the nonce
 *  is consumed last. A format 2 receipt is refused here (SCHEMA): every format 2 receipt expired within a day of
 *  being made, so a live gate never needs one, and an old approver must not keep writing agent text into receipts. */
export declare function verifyReceiptV3(receipt: any, ctx: VerifyContext): {
    ok: boolean;
    code: VerifyCode;
};
/** Format 2, READ-ONLY: for auditing receipts made before SDK 4.0.0 (e.g. those kept in .at1c/receipts/).
 *  Do not use it in a gate. Its fingerprint is checked with attachmentHashOf(attachment, '2'). */
export declare function verifyReceiptV2(receipt: any, ctx: VerifyContext): {
    ok: boolean;
    code: VerifyCode;
};
//# sourceMappingURL=verify.d.ts.map