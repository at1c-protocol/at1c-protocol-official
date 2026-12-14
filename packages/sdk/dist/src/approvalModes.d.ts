import { type KeyRecord } from './verify';
export declare const MANDATE_CONTEXT = "AT1C/mandate/v1";
export declare const MANDATE_CANCEL_CONTEXT = "AT1C/mandate-cancel/v1";
export declare const GATE_POLICY_CONTEXT = "AT1C/gate-policy/v1";
export declare const DUAL_ALGS: readonly ["ML-DSA-65", "SLH-DSA-SHA2-192s"];
export type Mode = 'standing' | 'everyday' | 'never';
export type RiskCategory = 'everyday' | 'money' | 'personal_data' | 'higher';
export type Period = 'day' | 'week' | 'month';
/** A pinned key that can sign mode records: a keys.md record plus the SLH-DSA-SHA2-192s public key. */
export interface DualKeyRecord extends KeyRecord {
    slh_dsa_sha2_192s?: string;
}
/** Secret halves for signing. `ml_dsa_65` is the ML-DSA-65 secret key, `slh_dsa_sha2_192s` the SLH-DSA one. */
export interface DualSigner {
    authority: string;
    ml_dsa_65: Uint8Array;
    slh_dsa_sha2_192s: Uint8Array;
}
export interface RecordSignature {
    ml_dsa_65: string;
    slh_dsa_sha2_192s: string;
}
export interface Limits {
    per_action_max?: number;
    period: Period;
    per_period_max?: number;
    count_per_period: number;
}
export interface ModeRecord {
    record: typeof MANDATE_CONTEXT;
    record_id: string;
    mode: Mode;
    issued_at: string;
    expires_at: string;
    audience: string;
    agent_id: string;
    action: {
        type: string;
        resources: string[];
    };
    limits?: Limits;
    display_digest: string;
    authority: string;
    algs: string[];
    nonce: string;
    signature: RecordSignature;
}
export interface CancelRecord {
    record: typeof MANDATE_CANCEL_CONTEXT;
    cancels: string;
    audience: string;
    issued_at: string;
    authority: string;
    algs: string[];
    nonce: string;
    signature: RecordSignature;
}
export interface GatePolicy {
    record: typeof GATE_POLICY_CONTEXT;
    audience: string;
    seq: number;
    issued_at: string;
    categories: Record<string, RiskCategory>;
    amount_fields: Record<string, string>;
    loosen_wait_s: number;
    authority: string;
    algs: string[];
    signature: RecordSignature;
}
/** Why a record was not used (diagnosis only; an unusable record is ignored and the request falls to ASK). */
export type RecordCode = 'OK' | 'SCHEMA' | 'UNKNOWN_AUTHORITY' | 'KEY_NOT_VALID' | 'NOT_DUAL_KEY' | 'BAD_SIGNATURE' | 'NOT_YET_VALID' | 'EXPIRED' | 'TOO_LONG' | 'CANCELLED' | 'AUDIENCE_MISMATCH' | 'OUT_OF_SCOPE';
export type AskReason = 'NO_RECORD' | 'NEW_RESOURCE' | 'OVER_ACTION_CAP' | 'OVER_PERIOD_CAP' | 'OVER_COUNT' | 'RECORD_ENDED' | 'NOT_EVERYDAY' | 'AMOUNT_UNREADABLE' | 'PROTECTED';
export type ModeDecision = {
    result: 'RUN_STANDING' | 'RUN_EVERYDAY';
    record_id: string;
    category: RiskCategory;
    amount?: number;
} | {
    result: 'NEVER';
    record_id: string;
    category: RiskCategory;
} | {
    result: 'ASK';
    reason: AskReason;
    category: RiskCategory;
} | {
    result: 'GATE_ERROR';
    detail: string;
};
export interface ModeAction {
    agent_id: string;
    type: string;
    resource: string;
}
/** `mdt_` + ULID, its time part rounded down to whole seconds (as receipt ids). */
export declare function newRecordId(now?: Date, rand?: (n: number) => Uint8Array): string;
/** Shape of a mode record (spec section 2). Signatures are not checked here. */
export declare function modeRecordShapeOk(r: unknown): r is ModeRecord;
export declare function cancelShapeOk(c: unknown): c is CancelRecord;
export declare function policyShapeOk(p: unknown): p is GatePolicy;
/** Shape of one guardian scope item (identity log batch 2, spec B2.3): an action, exact resources and, optionally,
 *  caps shaped like a standing record's limits. */
export declare function scopeItemOk(x: unknown): x is {
    type: string;
    resources: string[];
    limits?: Limits;
};
/** The fixed-form text the human is shown, built only from the record's own fields (spec section 7). Never agent text.
 *  Pass the gate's policy to show which action types are everyday there and the amount field's unit. */
export declare function renderModeRecord(r: Omit<ModeRecord, 'display_digest' | 'authority' | 'algs' | 'nonce' | 'signature'>, policy?: GatePolicy): string;
/** Builds and dual-signs a mode record. Refuses a record the gate would ignore (too long, malformed). `category` is
 *  the gate's category for the action type; without it a standing record is held to the strict 90-day cap. */
export declare function makeModeRecord(o: {
    mode: Mode;
    audience: string;
    agent_id: string;
    type: string;
    resources: string[];
    limits?: Limits;
    issued_at: Date;
    expires_at: Date;
    signer: DualSigner;
    category?: RiskCategory;
    policy?: GatePolicy;
    rand?: (n: number) => Uint8Array;
}): {
    record: ModeRecord;
    display: string;
};
export declare function makeCancel(o: {
    cancels: string;
    audience: string;
    at: Date;
    signer: DualSigner;
    rand?: (n: number) => Uint8Array;
}): CancelRecord;
export declare function makeGatePolicy(o: {
    audience: string;
    seq: number;
    at: Date;
    categories: Record<string, RiskCategory>;
    amount_fields?: Record<string, string>;
    loosen_wait_s?: number;
    signer: DualSigner;
}): GatePolicy;
/** Checks a mode record for this gate at `now`. `category` is the gate's category for its action type (policy in
 *  force), used for the lifetime cap. Cancellation is checked by the caller (ModeGate). */
export declare function checkModeRecord(r: unknown, o: {
    audience: string;
    pinned: Record<string, DualKeyRecord>;
    now: Date;
    category: RiskCategory;
}): RecordCode;
export declare function checkCancel(c: unknown, o: {
    audience: string;
    pinned: Record<string, DualKeyRecord>;
    now: Date;
}): RecordCode;
export declare function checkGatePolicy(p: unknown, o: {
    audience: string;
    pinned: Record<string, DualKeyRecord>;
    now: Date;
}): RecordCode;
/** True if `next` widens anything compared with `cur` (spec section 4): a type becomes everyday that was not; an amount
 *  field is removed or renamed; the loosening wait gets shorter. Anything else is tightening. */
export declare function policyLoosens(cur: GatePolicy, next: GatePolicy): boolean;
interface TallyEntry {
    at: string;
    amount?: number;
}
/** Durable state for one gate: policy in force, add-only cancelled ids, per-record tallies. Single host only. */
export declare class ModeStateDir {
    readonly dir: string;
    constructor(dir: string);
    private file;
    readJson<T>(name: string, fallback: T): T;
    writeJson(name: string, v: unknown): void;
    /** Runs fn while holding the gate's lock (a directory made with mkdir, which is atomic). */
    withLock<T>(fn: () => T): T;
}
/** A guardianship as a gate sees it (identity log batch 2, spec B4). `key.valid_from`/`valid_until` are when the
 *  guardianship started and ended (far future while active). */
export interface GuardianGrant {
    key: DualKeyRecord;
    scope: {
        type: string;
        resources: string[];
        limits?: Limits;
    }[];
}
/** Is a guardian's standing record inside their scope (spec B4)? Same type, resources a subset, caps no larger,
 *  same period. */
export declare function inGuardianScope(r: ModeRecord, scope: GuardianGrant['scope']): boolean;
export interface ModeGateOptions {
    /** This gate's own name, from its own settings; never taken from the caller. */
    audience: string;
    /** Pinned dual keys that may sign mode records, cancels and this gate's policy. */
    pinned: Record<string, DualKeyRecord>;
    /** Where the gate keeps its policy state, cancelled ids and tallies (mode 700). */
    stateDir: string;
    /** Mode records the gate knows about. Called on every decision so a fresh list is used. */
    records: () => unknown[];
    /** Signed cancels. Optional. */
    cancels?: () => unknown[];
    /** Receipt/record ids the operator revoked (e.g. fileRevocationList). Optional; adds to the add-only cancelled list. */
    revoked?: () => Set<string>;
    /** Optional (identity log batch 2, spec B4): guardians, keyed by authority (identityGuardians). A guardian's
     *  "never" records always count (and outlive the guardianship); their standing records count only inside their
     *  scope, for at most 90 days, and only while the guardianship is active; their "everyday" records never count.
     *  They may cancel while active. A key that is also in `pinned` is treated as the owner's. */
    guardians?: () => Record<string, GuardianGrant>;
    /** Optional (identity log stage 3, spec §12.4): authorities whose standing and everyday records are paused, e.g.
     *  `identityPausedAuthorities(log)` while an identity is protected. Their "never" records still block. A paused
     *  record gives ASK with reason PROTECTED. A throw refuses (the decision throws). */
    paused?: () => Set<string>;
    now?: () => Date;
}
/** The approval-modes side of a gate (spec section 3). Holds only public keys. */
export declare class ModeGate {
    private readonly o;
    private readonly state;
    constructor(o: ModeGateOptions);
    private now;
    private guardianList;
    /** Checks a record signed by the owner (pinned) or by a guardian, with the guardian rules (spec B4). */
    private checkRecord;
    /** Offers a signed gate policy (spec section 4). The first policy is accepted as is (set-up). After that:
     *  an older seq is refused (rollback); tightening takes effect at once; loosening waits loosen_wait_s of the
     *  policy in force, from when this gate first saw it; a type ever marked money or personal_data can never become
     *  everyday here. Returns what happened. Throws only on state errors. */
    offerPolicy(p: unknown): 'ACCEPTED' | 'PENDING' | 'SAME' | 'ROLLBACK' | 'FLOOR' | 'CONFLICT' | RecordCode;
    /** A waiting loosening takes effect once its wait (from the policy in force) has passed by this gate's clock. */
    private settle;
    /** The policy in force now (after settling a loosening whose wait has passed). Throws if none was ever accepted. */
    policyInForce(): GatePolicy;
    /** Category of an action type under the policy in force. Not listed → 'higher' (strictest). */
    categoryOf(type: string): RiskCategory;
    /** Add-only list of cancelled record ids (spec section 8): signed cancels and operator revocations are folded in,
     *  and nothing ever leaves it. */
    private cancelledIds;
    /** True if a valid NEVER record blocks this action. Used by the receipt path too: a "never" beats a one-off
     *  approval (spec section 3). Throws on state errors (the caller fails closed). */
    isBlocked(a: ModeAction): string | null;
    private categoryOfLocked;
    private matches;
    /** Decides a request that came WITHOUT a receipt (spec section 3), and for a RUN records it in the tally first
     *  (check and record are one step under the gate's lock; a run that then fails still counts). */
    decide(a: ModeAction, payload: unknown): ModeDecision;
    private decideLocked;
    private tallyFile;
    readTally(id: string): TallyEntry[];
    private addTally;
    /** Decide, then run `fn` with the payload re-parsed from its canonical form (what was checked is what runs).
     *  `fn` never runs unless the decision is RUN_STANDING or RUN_EVERYDAY. */
    run<T>(a: ModeAction, payload: unknown, fn: (payload: any) => T | Promise<T>): Promise<{
        status: 'executed';
        decision: ModeDecision;
        result: T;
    } | {
        status: 'refused';
        decision: ModeDecision;
    }>;
}
/** A pinned dual key record from a keys.md record and an SLH-DSA-SHA2-192s public key (base64url, 48 bytes). */
export declare function withPartnerKey(k: KeyRecord, slhPublicKey: string): DualKeyRecord;
export {};
//# sourceMappingURL=approvalModes.d.ts.map