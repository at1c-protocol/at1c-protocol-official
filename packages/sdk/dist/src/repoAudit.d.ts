import { type KeyRecord, type VerifyCode } from './verify';
import { type RepoErrorCode } from './repo';
export type AuditCode = VerifyCode | RepoErrorCode | 'KEY_REVOKED_SINCE' | 'RECEIPT_REVOKED' | 'BAD_RECEIPT_FILE' | 'NO_ATTACHMENT' | 'NOT_ADDED_ONCE' | 'RECEIPT_CHANGED' | 'NOT_FAST_FORWARD' | 'MORE_THAN_ONE_RECEIPT' | 'NOT_LANDED' | 'PAYLOAD_MISMATCH' | 'AUDIT_ERROR';
export interface AuditEntry {
    /** Path of the receipt file in the repository. */
    path: string;
    /** ok = every check passed; flagged = valid when made, but revoked since; failed = a check failed. */
    status: 'ok' | 'flagged' | 'failed';
    code: AuditCode;
    detail?: string;
    receipt_id?: string;
    issued_at?: string;
    authority?: string;
    /** Commit that added the receipt file. */
    added_in?: string;
    /** Branch tip before the merge (from the approved payload). */
    base?: string;
    /** Where the merge is taken to have landed (see HONEST LIMITS). */
    landed?: string;
}
export interface AuditReport {
    /** The commit audited (the `at` ref, resolved). */
    at: string;
    /** True only if there is no flagged or failed entry. An empty folder is ok. */
    ok: boolean;
    entries: AuditEntry[];
}
export interface AuditOptions {
    /** Any copy of the repository, bare or not. Nothing is written to it. */
    repoDir: string;
    /** What to audit, e.g. "refs/heads/main". Receipts are read from this commit's .at1c/receipts/. */
    at: string;
    /** Plain repository name, as the gate was set up, e.g. "at1c-protocol-official". */
    repo: string;
    /** The protected branch the receipts approved merges into, e.g. "main". */
    branch: string;
    /** The gate's own name: each receipt must have been made for this gate. */
    audience: string;
    /** Public keys, as the gate pins them. A key's `revoked: true` is reported, not hidden. */
    pinned: Record<string, KeyRecord>;
    allowedAlgs: string[];
    /** Revoked receipt ids (same list the gate uses). Use NO_REVOCATIONS only as a deliberate choice. */
    revoked: () => Set<string>;
}
/** Re-check every receipt kept in .at1c/receipts/ at `at`. Read-only; never throws (errors become AUDIT_ERROR). */
export declare function auditRepoReceipts(o: AuditOptions): AuditReport;
//# sourceMappingURL=repoAudit.d.ts.map