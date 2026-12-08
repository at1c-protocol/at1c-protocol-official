import { IDENTITY_LOG_CONTEXT, type KeyRecord } from './verify';
export declare const IDENTITY_WITNESS_CONTEXT = "AT1C/identity-witness/v1";
export { IDENTITY_LOG_CONTEXT };
/** Public half of a dual key, both base64url without padding. */
export interface DualPublicKey {
    ml_dsa_65: string;
    slh_dsa_sha2_192s: string;
}
/** A dual key pair. The secret half never goes into a log or a statement. */
export interface DualKeyPair {
    keyId: string;
    public: DualPublicKey;
    secret: {
        ml_dsa_65: Uint8Array;
        slh_dsa_sha2_192s: Uint8Array;
    };
}
export interface DualSignature {
    key: string;
    ml_dsa_65: string;
    slh_dsa_sha2_192s: string;
}
export interface Rules {
    add_device_wait_s: number;
    remove_other_wait_s: number;
    rotate_wait_s: number;
    close_wait_s: number;
    set_rules_wait_s: number;
    recover_wait_s: number;
    head_fresh_s: number;
}
/** Safe defaults (owner, 8 Dec 2026): 24 h, 24 h, 72 h, 72 h, 72 h, 7 days; head statements fresh within 1 hour. */
export declare const DEFAULT_RULES: Rules;
export interface WitnessSet {
    threshold: number;
    members: DualPublicKey[];
}
export interface TrustedSet {
    threshold: number;
    members: string[];
}
export type EntryType = 'create' | 'add-device' | 'remove-device' | 'rotate' | 'veto' | 'close' | 'set-rules' | 'recover' | 'set-heir' | 'succeed';
export interface LogEntry {
    log: string;
    id?: string;
    seq: number;
    prev?: string;
    type: EntryType;
    made_at: string;
    body: any;
    signatures: DualSignature[];
}
export interface WitnessStatement {
    witness: string;
    id: string;
    kind: 'first-seen' | 'head';
    seq: number;
    digest: string;
    at: string;
    signature: DualSignature;
}
export type IdentityCode = 'OK' | 'SCHEMA' | 'BAD_SIGNATURE' | 'WRONG_SIGNER' | 'BROKEN_CHAIN' | 'NOT_WITNESSED' | 'PENDING' | 'FROZEN' | 'ROLLBACK' | 'CLOSED' | 'WRONG_ID';
export interface DeviceRecord {
    key: DualPublicKey;
    since: string;
    until?: string;
}
export interface IdentityState {
    id: string;
    devices: Record<string, DeviceRecord>;
    nextSpare: string;
    witnesses: WitnessSet;
    rules: Rules;
    trusted?: TrustedSet;
    closedAt?: string;
}
export interface ReplayResult {
    code: IdentityCode;
    /** true when the state below may be used (OK, PENDING, NOT_WITNESSED on the newest entry only, CLOSED). */
    usable: boolean;
    id?: string;
    detail?: string;
    state?: IdentityState;
    /** Newest entry that was validly signed and witnessed (pending ones included). */
    head?: {
        seq: number;
        digest: string;
    };
    /** Set when the newest entry is waiting: when it would take effect. */
    pending?: {
        seq: number;
        type: EntryType;
        effect_at: string;
    };
}
/** Key ID of a dual public key: "k:" + sha256 of its JCS form. */
export declare function keyIdOf(pub: DualPublicKey): string;
export declare function isDualPublicKey(p: unknown): p is DualPublicKey;
/** Makes a dual key. Seeds are for tests and for restoring a key: ML-DSA-65 32 bytes, SLH-DSA-SHA2-192s 72 bytes. */
export declare function dualKeygen(seeds?: {
    ml_dsa_65?: Uint8Array;
    slh_dsa_sha2_192s?: Uint8Array;
}, rand?: (n: number) => Uint8Array): DualKeyPair;
/** sha256 over the JCS form of the entry without its signatures. */
export declare function entryDigest(entry: Omit<LogEntry, 'signatures'> | LogEntry): string;
/** The identity's ID: the digest of its create entry. */
export declare function identityIdOf(create: Omit<LogEntry, 'signatures'> | LogEntry): string;
/** Unsigned create entry. Sign it with every listed device (signEntry). */
export declare function buildCreate(o: {
    devices: DualPublicKey[];
    nextSpare: string;
    witnesses: WitnessSet;
    rules?: Partial<Rules>;
    trusted?: TrustedSet;
    madeAt: Date;
}): Omit<LogEntry, 'signatures'>;
/** Unsigned entry that follows `prev`. */
export declare function buildNext(prev: LogEntry, type: EntryType, body: any, madeAt: Date): Omit<LogEntry, 'signatures'>;
/** Adds dual signatures (one per signer) under the identity-log label. */
export declare function signEntry(entry: Omit<LogEntry, 'signatures'>, signers: DualKeyPair[]): LogEntry;
/** A witness statement, signed under the identity-witness label. */
export declare function signStatement(s: {
    id: string;
    kind: 'first-seen' | 'head';
    seq: number;
    digest: string;
    at: Date;
}, witness: DualKeyPair): WitnessStatement;
export interface IdentityMemoryRecord {
    seq: number;
    digest: string;
    frozen?: boolean;
}
/** Remembers, per identity, the newest entry this checker has accepted, and whether it is frozen. */
export interface IdentityMemory {
    get(id: string): IdentityMemoryRecord | undefined;
    set(id: string, rec: IdentityMemoryRecord): void;
}
export declare class MemoryIdentityMemory implements IdentityMemory {
    private m;
    get(id: string): {
        seq: number;
        digest: string;
        frozen?: boolean;
    } | undefined;
    set(id: string, rec: IdentityMemoryRecord): void;
}
/** One small JSON file per identity in `dir`. Written to a temporary file and renamed, so a crash leaves the old one. */
export declare class FileIdentityMemory implements IdentityMemory {
    private dir;
    constructor(dir: string);
    private file;
    get(id: string): any;
    set(id: string, rec: IdentityMemoryRecord): void;
}
export interface ReplayOptions {
    entries: LogEntry[];
    statements: WitnessStatement[];
    now: Date;
    /** The identity this checker chose to trust. A log for any other ID is refused (WRONG_ID). */
    expectedId?: string;
    /** Checker memory. Strongly recommended: without it a rolled-back copy cannot be noticed. */
    memory?: IdentityMemory;
    /** Entries learned from other copies. Two validly signed entries with the same number freeze the identity. */
    otherEntries?: LogEntry[];
}
/** Replays a log from its first entry and returns which keys count now (spec/identity-log.md section 6). */
export declare function replayIdentity(o: ReplayOptions): ReplayResult;
/** The authority string a receipt uses for a device key of an identity: "at1c-id:<hex>#k:<hex>". */
export declare const identityAuthority: (id: string, keyId: string) => string;
/**
 * Turns a replayed log into pinned key records a Gate or verifyReceiptV3 can use, one per device ever listed, each
 * valid only while that device was on the list. Merge them with any other pinned keys. A frozen or refused log gives
 * nothing, so its receipts fail as UNKNOWN_AUTHORITY.
 */
export declare function identityPinnedKeys(r: ReplayResult): Record<string, KeyRecord>;
//# sourceMappingURL=identityLog.d.ts.map