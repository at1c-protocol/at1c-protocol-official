import { type Attachment, type KeyRecord } from './verify';
export type ActionClass = 'compensable' | 'retriable' | 'irreversible';
export interface ApprovalRequest {
    audience: string;
    agent_id: string;
    agent_public_key: string;
    type: string;
    class: ActionClass;
    resource: string;
    payload: unknown;
    scope_ref?: string;
    description?: string;
}
/** Receipt format 3 (current). No agent free text: `description` lives in the attachment. */
export interface ReceiptV3 {
    version: '3';
    receipt_id: string;
    decision: 'approved' | 'denied';
    issued_at: string;
    expires_at: string;
    audience: string;
    actor: {
        agent_id: string;
        public_key: string;
    };
    action: {
        type: string;
        class: ActionClass;
        resource: string;
        payload_hash: string;
        scope_ref?: string;
    };
    display_digest: string;
    approval: {
        authority: string;
        alg: 'ML-DSA-65';
        signature: string;
    };
    nonce: string;
}
/** Receipt format 2 (made by SDK 3.x). Read-only: kept so old receipts can still be audited. */
export interface ReceiptV2 {
    version: '2';
    receipt_id: string;
    decision: 'approved' | 'denied';
    issued_at: string;
    expires_at: string;
    audience: string;
    actor: {
        agent_id: string;
        public_key: string;
    };
    action: {
        type: string;
        class: ActionClass;
        resource: string;
        payload_hash: string;
        scope_ref?: string;
        description?: string;
    };
    display_digest: string;
    approval: {
        authority: string;
        alg: 'ML-DSA-65';
        signature: string;
    };
    nonce: string;
}
/** What an Approver returns and a Gate takes: the signed receipt plus the attachment it fingerprints.
 *  The two travel together ("no travel without salt"): a Gate refuses a receipt without its attachment.
 *  The bundle holds the payload in plain view. To show a receipt to an outsider, or to time-stamp it,
 *  hand over `receiptOnly(bundle)`: the salted fingerprint reveals nothing about the payload. */
export interface Bundle {
    receipt: ReceiptV3;
    attachment: Attachment;
}
/** The shareable half of a bundle: the signed receipt without the payload, the salt or the agent's description. */
export declare const receiptOnly: (bundle: Bundle) => ReceiptV3;
/** Shows `text` to the human and returns their decision. The Approver, not the agent, produces `text`.
 *  `'duress'` (spec/identity-log.md §12) means: approve exactly as for `true`, and mark the sealed note as an alarm.
 *  Anything other than `true` or `'duress'` denies. */
export type Prompt = (text: string) => Promise<boolean | 'duress'>;
/** Told after every decision, approved or denied, so a sealed note can be sent each time (spec §12.2). The receipt
 *  is the same whatever `status` says. */
export type NoteHook = (n: {
    status: 'ok' | 'alarm';
    receipt_id: string;
    decision: 'approved' | 'denied';
    at: Date;
}) => void | Promise<void>;
/** Anything that can turn a request into a signed receipt. Level 1, 2 and 3 all implement this. */
export interface Approver {
    readonly authority: string;
    approve(req: ApprovalRequest): Promise<Bundle>;
}
/** ULID layout: 48-bit time + 80 random bits, Crockford base32, 26 chars. The time is rounded down to whole seconds
 *  (milliseconds set to 000), the same precision as issued_at: the agent chooses when to ask, so millisecond timing
 *  in a shareable receipt would be a small hidden channel. */
export declare function newReceiptId(now: Date, rand?: (n: number) => Uint8Array): string;
/** The exact text the human is shown. Agent-supplied strings go through JSON.stringify, which escapes
 *  control characters (e.g. ESC), so an agent cannot inject terminal escape codes or fake extra lines.
 *  A repo merge is shown as a readable file list (repoDisplay.ts); a merge too big to read throws, so the
 *  human is never asked. Gap: lookalike Unicode is not filtered (bidirectional characters are, in file lists). */
export declare function renderRequest(req: ApprovalRequest, payloadHash: string): string;
export interface LocalKeyApproverOptions {
    authority: string;
    seed: Uint8Array;
    prompt: Prompt;
    now?: () => Date;
    ttlSeconds?: number;
    rand?: (n: number) => Uint8Array;
    /** Optional (stage 3): called after every decision, to send a sealed note. Its errors are swallowed, so the approval
     *  looks the same whatever happens to the note; the hook must queue a note it could not send. */
    onNote?: NoteHook;
}
export declare class LocalKeyApprover implements Approver {
    readonly authority: string;
    private readonly secretKey;
    private readonly publicKey;
    private readonly prompt;
    private readonly now;
    private readonly ttl;
    private readonly rand;
    private readonly onNote?;
    constructor(o: LocalKeyApproverOptions);
    /** The public record a verifier pins. Safe to share. */
    publicRecord(valid_from: string, valid_until: string): KeyRecord;
    approve(req: ApprovalRequest): Promise<Bundle>;
}
//# sourceMappingURL=approver.d.ts.map