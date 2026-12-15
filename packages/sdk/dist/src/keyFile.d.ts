export declare const KEY_FILE_LABEL = "AT1C/key-file/v1";
export declare const PHRASE_WORDS = 6;
export declare const CODE_DIGITS = 6;
export declare const MAX_WRONG_CODES = 3;
export declare const IDLE_LOCK_MS: number;
export interface KeyFile {
    file: typeof KEY_FILE_LABEL;
    kdf: {
        name: 'scrypt';
        n: number;
        r: number;
        p: number;
        salt: string;
    };
    cipher: 'AES-256-GCM';
    nonce: string;
    box: string;
}
export interface KeyFileContents {
    /** Name of the key, as verifiers know it. Kept inside the locked part: the file does not say whose it is. */
    authority: string;
    /** The 32-byte ML-DSA-65 seed. */
    seed: Uint8Array;
    normalCode: string;
    /** Optional. Do not offer it to people until sealed notes can be delivered: a duress code that alerts nobody is worse
     *  than none (spec/key-file.md section 5). */
    duressCode?: string;
}
export type KeyFileCode = 'MISSING' | 'UNSAFE_PERMISSIONS' | 'SCHEMA' | 'CANNOT_OPEN';
export type OpenKeyFileResult = {
    ok: true;
    key: UnlockedKey;
} | {
    ok: false;
    code: KeyFileCode;
};
/** A fresh long phrase: six words picked at random by the computer (about 77 bits). Never let people invent their own. */
export declare function newLongPhrase(): string;
/** Returns why a code is unsuitable, or undefined if it is fine. */
export declare function codeProblem(code: string): string | undefined;
/** The two codes must differ in at least three places, so a slip of the finger cannot turn one into the other. */
export declare function codesTooClose(a: string, b: string): boolean;
/** Locks the contents with the phrase. Pure: writes nothing. */
export declare function lockKey(contents: KeyFileContents, phrase: string): KeyFile;
/** Opens a locked key. A wrong phrase and a damaged file give the same answer, because they cannot be told apart. */
export declare function unlockKey(file: unknown, phrase: string, clock?: Clock): OpenKeyFileResult;
/** Writes a new locked key file that only its owner can read. Never overwrites: losing a key file loses the key. */
export declare function writeKeyFile(file: string, locked: KeyFile): void;
/** Reads and opens a locked key file. Refuses one that other users on the computer can read or change. */
export declare function openKeyFile(file: string, phrase: string, clock?: Clock): OpenKeyFileResult;
/** Two clocks. The wall clock keeps running while a laptop sleeps; the steady one cannot be turned back. */
export interface Clock {
    wall: () => number;
    steady: () => number;
}
export type CodeAnswer = {
    result: 'ok' | 'duress';
} | {
    result: 'wrong';
    tries_left: number;
} | {
    result: 'locked';
};
/** An opened key. Locks itself after three wrong codes in a row, or five minutes unused. Once locked it stays locked:
 *  open the file again with the long phrase. */
export declare class UnlockedKey {
    readonly authority: string;
    private seed;
    private normal;
    private duress;
    private wrong;
    private wallAt;
    private steadyAt;
    private readonly clock;
    constructor(c: KeyFileContents, clock?: Clock);
    /** True if locked. Also locks it if it has been left unused, or if the computer's clock was turned back. */
    isLocked(): boolean;
    /** Call when the human does something, to restart the five minutes. Never call it because an agent did something. */
    touch(): void;
    /** Checks a short code. Both codes are always compared, so the time taken does not show which one was typed. */
    checkCode(code: string): CodeAnswer;
    /** Lends the seed to `fn` and wipes the copy afterwards. Throws if locked. */
    useSeed<T>(fn: (seed: Uint8Array) => T): T;
    /** Locks at once and overwrites what this object holds. The system may still hold other copies in memory, so closing
     *  the program is safer than locking it. */
    lock(): void;
}
//# sourceMappingURL=keyFile.d.ts.map