import { IDENTITY_LOG_CONTEXT, type KeyRecord } from './verify';
import { type DualKeyRecord, type GuardianGrant, type Limits } from './approvalModes';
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
export type EntryType = 'create' | 'add-device' | 'remove-device' | 'rotate' | 'veto' | 'close' | 'set-rules' | 'check-in' | 'set-heirs' | 'set-guardian' | 'guardian-start' | 'succeed' | 'recover' | 'set-alarm-keys' | 'protect' | 'stand-down';
/** A trusted person's key for opening sealed duress notes (spec §12.3): ML-KEM-768, proven by their dual key. */
export interface AlarmKey {
    trusted: string;
    ml_kem_768: string;
}
/** Label for the trusted person's proof that they hold an alarm key. */
export declare const ALARM_KEY_CONTEXT = "AT1C/alarm-key/v1";
/** How long a stand-down waits (spec §12.4): 24 hours of witness time. */
export declare const STAND_DOWN_WAIT_S = 86400;
/** One named heir, in order (spec B2.2). `line` lets the heir's own heir claim in their place; needs an identity. */
export interface Heir {
    who: string;
    line: boolean;
}
export interface HeirsSetting {
    heirs: Heir[];
    quiet_s: number;
    claim_window_s: number;
    wait_s: number;
    paper?: string;
    professional?: {
        key: string;
        required: boolean;
    };
}
/** What a guardian may do (spec B2.3, B4): each item is an action and its caps, as in an approval-mode record. */
export interface GuardianScopeItem {
    type: string;
    resources: string[];
    limits?: Limits;
}
export interface GuardianSetting {
    guardians: string[];
    quiet_s: number;
    wait_s: number;
    scope: GuardianScopeItem[];
}
export interface GuardianRecord {
    keyId: string;
    key: DualPublicKey;
    since: string;
    until?: string;
    scope: GuardianScopeItem[];
}
/** Safe defaults for the heir and guardian routes (owner, 12 Dec 2026). */
export declare const DEFAULT_HEIR_QUIET_S = 15552000;
export declare const MIN_HEIR_QUIET_S = 7776000;
export declare const DEFAULT_CLAIM_WINDOW_S = 7776000;
export declare const MIN_CLAIM_WINDOW_S = 2592000;
export declare const DEFAULT_SUCCEED_WAIT_S = 2592000;
export declare const DEFAULT_GUARDIAN_QUIET_S = 1209600;
export declare const MIN_GUARDIAN_QUIET_S = 604800;
export declare const DEFAULT_GUARDIAN_WAIT_S = 604800;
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
export type IdentityCode = 'OK' | 'SCHEMA' | 'BAD_SIGNATURE' | 'WRONG_SIGNER' | 'BROKEN_CHAIN' | 'NOT_WITNESSED' | 'PENDING' | 'FROZEN' | 'ROLLBACK' | 'CLOSED' | 'WRONG_ID' | 'NOT_SILENT' | 'NOT_LISTED' | 'HEIR_LOG_REFUSED' | 'PROTECTED';
export interface DeviceRecord {
    key: DualPublicKey;
    since: string;
    until?: string;
    role?: 'heir';
}
export interface IdentityState {
    id: string;
    devices: Record<string, DeviceRecord>;
    nextSpare: string;
    witnesses: WitnessSet;
    rules: Rules;
    trusted?: TrustedSet;
    closedAt?: string;
    /** Seen time of the newest entry signed by a current device or the spare: the silence clock (spec B1). */
    lastActiveAt: string;
    heirs?: HeirsSetting;
    guardianSetting?: GuardianSetting;
    /** Every guardianship ever active; `until` absent = active now. */
    guardians: GuardianRecord[];
    succeededAt?: string;
    /** Digests a recover settled a freeze in favour of (spec B2.6). */
    settled: string[];
    /** Trusted people's keys for sealed duress notes (spec §12.3). */
    alarmKeys: AlarmKey[];
    /** Protective mode (spec §12.4): when it began and which trusted person switched it on. */
    protectedAt?: string;
    protectedBy?: string;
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
/** Internal: shared with keyCard.ts. Not exported from the package; callers sign through typed functions only. */
export declare function dualSign(msg: Uint8Array, key: DualKeyPair, context: Uint8Array): DualSignature;
/** Both halves must verify, and the signature must name this key. Never throws. (Internal: shared with keyCard.ts.) */
export declare function dualVerify(sig: DualSignature, msg: Uint8Array, pub: DualPublicKey, context: Uint8Array): boolean;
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
/** A trusted person proves that an alarm key (ML-KEM-768 public key, base64url) is theirs, for one identity. Slow:
 *  SLH-DSA signing. Goes into a set-alarm-keys entry as { trusted_key, ml_kem_768, proof }. */
export declare function alarmKeyProof(identityId: string, mlKem768: string, trusted: DualKeyPair): DualSignature;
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
    /** Logs of heirs named by identity (spec B3), keyed by their ID, travelling beside this log. */
    heirLogs?: Record<string, {
        entries: LogEntry[];
        statements: WitnessStatement[];
    }>;
    /** Internal: how many heir logs deep this replay is (an heir's log may itself name heirs by identity). */
    heirDepth?: number;
}
/** Generations of heir logs a checker follows before refusing (also stops logs that name each other in a loop). */
export declare const MAX_HEIR_DEPTH = 8;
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
/** Each device's role (spec B1): 'owner' for the owner's own devices, 'heir' for devices added by succeed. */
export declare function identityRoles(r: ReplayResult): Record<string, 'owner' | 'heir'>;
/** Device keys with both halves, for a ModeGate (approval-mode records need both signatures). */
export declare function identityDualKeys(r: ReplayResult): Record<string, DualKeyRecord>;
/** A guardianship as a gate sees it (spec B4): the guardian's key, valid only while the guardianship is active,
 *  and what they may do. Kept apart from identityPinnedKeys on purpose: a gate that does not know about roles
 *  never accepts a guardian. */
export type { GuardianGrant };
export declare function identityGuardians(r: ReplayResult): Record<string, GuardianGrant>;
/** Is the identity in protective mode (spec §12.4)? */
export declare function identityProtected(r: ReplayResult): boolean;
/** The trusted people's alarm keys for sealing duress notes (spec §12.3), only for people still on the trusted list. */
export declare function identityAlarmKeys(r: ReplayResult): AlarmKey[];
/** For a ModeGate's `paused` option (spec §12.4): while the identity is protected, every authority of it (devices,
 *  past and present, and guardians), so its standing and everyday records are paused. Empty when not protected. */
export declare function identityPausedAuthorities(r: ReplayResult): Set<string>;
//# sourceMappingURL=identityLog.d.ts.map