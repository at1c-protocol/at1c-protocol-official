export declare const KEY_FILE_LABEL = "AT1C/key-file/v1";
export declare const PHRASE_WORDS = 6;
export declare const CODE_DIGITS = 6;
export declare const MAX_WRONG_CODES = 3;
/** Left unused this long, an open key rests until a short code is typed. */
export declare const IDLE_REST_MS: number;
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
/** open: ready. resting: left unused, a short code carries on. locked: the key is gone from here, the long phrase is
 *  needed again. */
export type KeyState = 'open' | 'resting' | 'locked';
export type CodeAnswer = {
    result: 'ok' | 'duress';
} | {
    result: 'wrong';
    tries_left: number;
} | {
    result: 'resting';
} | {
    result: 'locked';
};
/** An opened key. It rests after five minutes unused, and a short code wakes it. It locks after three wrong codes in a
 *  row, counted across resting and waking. Once locked it stays locked: open the file again with the long phrase. */
export declare class UnlockedKey {
    readonly authority: string;
    private seed;
    private normal;
    private duress;
    private wrong;
    private isResting;
    private wallAt;
    private steadyAt;
    private readonly clock;
    constructor(c: KeyFileContents, clock?: Clock);
    /** Where the key stands now. Also sends it to rest if it has been left unused, or if the computer's clock was turned
     *  back. Resting is remembered, so moving the clock again does not undo it. */
    state(): KeyState;
    /** Call when the human does something, to restart the five minutes. Never call it because an agent did something.
     *  Does nothing while resting: only a code wakes the key. */
    touch(): void;
    /** Rest at once, for example when the human presses "lock the screen". */
    rest(): void;
    /** Checks a short code for ONE approval. While resting it checks nothing and answers `resting`, so a code typed to
     *  wake the key is never taken as a yes. */
    checkCode(code: string): CodeAnswer;
    /** Wakes a resting key with a short code. This approves nothing: the next approval needs its own code. If the key is
     *  already open the code is still checked. */
    wake(code: string): CodeAnswer;
    /** Both codes are always compared, so the time taken does not show which one was typed. */
    private compare;
    private restartTimer;
    /** Lends the seed to `fn` and wipes the copy afterwards. Throws if resting or locked. */
    useSeed<T>(fn: (seed: Uint8Array) => T): T;
    /** Locks at once and overwrites what this object holds. The system may still hold other copies in memory, so closing
     *  the program is safer than locking it. */
    lock(): void;
}
//# sourceMappingURL=keyFile.d.ts.map