import type { AlarmKey, DualKeyPair, ReplayResult } from './identityLog';
export declare const DURESS_NOTE_CONTEXT = "AT1C/duress-note/v1";
/** Every note, before sealing, is exactly this many bytes of JCS. */
export declare const NOTE_SIZE = 6144;
export type NoteStatus = 'ok' | 'alarm';
export interface DuressNote {
    note: typeof DURESS_NOTE_CONTEXT;
    id: string;
    device: string;
    status: NoteStatus;
    receipt_id: string;
    at: string;
    pad: string;
    signature: {
        key: string;
        ml_dsa_65: string;
    };
}
/** What travels and what witnesses hold. Readable only by `to`. */
export interface SealedNote {
    sealed: typeof DURESS_NOTE_CONTEXT;
    id: string;
    to: string;
    kem: string;
    nonce: string;
    box: string;
}
export type OpenResult = {
    ok: true;
    status: NoteStatus;
    id: string;
    device: string;
    receipt_id: string;
    at: string;
} | {
    ok: false;
    code: 'SCHEMA' | 'NOT_FOR_ME' | 'CANNOT_OPEN' | 'UNKNOWN_DEVICE' | 'BAD_SIGNATURE' | 'WRONG_ID';
};
/** A trusted person's alarm key pair. Keep `secretKey` as safe as a signing key; publish only `publicKey`, with
 *  `alarmKeyProof` (identityLog.ts), in the owner's set-alarm-keys entry. `seed` (64 bytes) is for tests only. */
export declare function alarmKeygen(seed?: Uint8Array): {
    publicKey: string;
    secretKey: Uint8Array;
};
/** Builds and signs a note of exactly NOTE_SIZE bytes. `device` is the device's dual key pair (its ML-DSA half signs). */
export declare function makeNote(o: {
    id: string;
    device: DualKeyPair;
    status: NoteStatus;
    receipt_id: string;
    at: Date;
}): DuressNote;
/** Seals one note to every trusted person given (use `identityAlarmKeys(log)`), one sealed copy each. */
export declare function sealNote(note: DuressNote, recipients: AlarmKey[]): SealedNote[];
/** Opens a sealed note with the trusted person's alarm secret key, and checks the device signature against the
 *  identity log: the device must have been a device of this identity at the note's time. */
export declare function openNote(sealed: unknown, me: {
    trusted: string;
    secretKey: Uint8Array;
}, log: ReplayResult): OpenResult;
/** The witness "post office" in its simplest form (spec §12.5): a folder per trusted person. A witness keeps notes
 *  here until the person they are addressed to collects them; it cannot read them. Files are private (0600). */
export declare class FileNoteMailbox {
    private readonly dir;
    constructor(dir: string);
    private box;
    post(n: SealedNote): string;
    /** Notes waiting for `to`, with their file names (to remove them once read). */
    collect(to: string): {
        name: string;
        note: SealedNote;
    }[];
    remove(to: string, name: string): void;
}
//# sourceMappingURL=duressNote.d.ts.map