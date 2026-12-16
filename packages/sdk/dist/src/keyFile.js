"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.UnlockedKey = exports.IDLE_REST_MS = exports.MAX_WRONG_CODES = exports.CODE_DIGITS = exports.PHRASE_WORDS = exports.KEY_FILE_LABEL = void 0;
exports.newLongPhrase = newLongPhrase;
exports.codeProblem = codeProblem;
exports.codesTooClose = codesTooClose;
exports.lockKey = lockKey;
exports.unlockKey = unlockKey;
exports.writeKeyFile = writeKeyFile;
exports.openKeyFile = openKeyFile;
// The locked key file (spec/key-file.md, format 1): a person's approval key, locked with a long phrase.
//
// A long phrase opens the file once, when the program starts. After that a short code is needed for each approval, and to
// carry on after five minutes unused. Both short codes (normal and
// duress) live INSIDE the locked part, so someone who copies the file cannot start guessing a six-digit code without
// first breaking the long phrase.
//
// What this does not stop: a program running as the same user can read the phrase as it is typed, or read the key from
// memory while the file is open. Run agents as a separate user.
const crypto_1 = require("crypto");
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const verify_1 = require("./verify");
const wordlist_1 = require("./wordlist");
exports.KEY_FILE_LABEL = 'AT1C/key-file/v1';
exports.PHRASE_WORDS = 6;
exports.CODE_DIGITS = 6;
exports.MAX_WRONG_CODES = 3;
/** Left unused this long, an open key rests until a short code is typed. */
exports.IDLE_REST_MS = 5 * 60 * 1000;
// Fixed for format 1 and checked on opening. A file asking for anything else is refused, so a swapped file can neither
// weaken the lock nor make the program use huge amounts of memory.
const KDF = { name: 'scrypt', n: 131072, r: 8, p: 1 };
const SCRYPT_MAXMEM = 256 * 1024 * 1024;
const PLAIN_SIZE = 1024; // the locked part is always padded to this, so its size says nothing about what is inside
const MAX_FILE_BYTES = 8192;
const b64 = (u) => Buffer.from(u).toString('base64url');
const unb64 = (s, n) => {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s))
        return undefined;
    const b = Buffer.from(s, 'base64url');
    return b.length === n && b.toString('base64url') === s ? b : undefined;
};
const isObj = (x) => typeof x === 'object' && x !== null && !Array.isArray(x);
const keysAre = (o, keys) => Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
/** A fresh long phrase: six words picked at random by the computer (about 77 bits). Never let people invent their own. */
function newLongPhrase() {
    return Array.from({ length: exports.PHRASE_WORDS }, () => wordlist_1.WORDS[(0, crypto_1.randomInt)(wordlist_1.WORDS.length)]).join(' ');
}
/** Capitals and extra spaces do not matter when typing the phrase. */
const tidyPhrase = (p) => p.normalize('NFKC').toLowerCase().trim().split(/\s+/).join(' ');
/** Returns why a code is unsuitable, or undefined if it is fine. */
function codeProblem(code) {
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code))
        return `a code is ${exports.CODE_DIGITS} digits`;
    const step = (a) => Number(code[a + 1]) - Number(code[a]);
    const first = step(0);
    if ([-1, 0, 1].includes(first) && [1, 2, 3, 4].every((i) => step(i) === first))
        return 'that code is too easy to guess';
    return undefined;
}
/** The two codes must differ in at least three places, so a slip of the finger cannot turn one into the other. */
function codesTooClose(a, b) {
    return [...a].filter((c, i) => c !== b[i]).length < 3;
}
function checkContents(c) {
    if (typeof c.authority !== 'string' || c.authority.length === 0 || c.authority.length > 200)
        throw new Error('authority must be 1 to 200 characters');
    if (!(c.seed instanceof Uint8Array) || c.seed.length !== 32)
        throw new Error('seed must be 32 bytes');
    const p = codeProblem(c.normalCode);
    if (p)
        throw new Error(p);
    if (c.duressCode !== undefined) {
        const q = codeProblem(c.duressCode);
        if (q)
            throw new Error(q);
        if (codesTooClose(c.normalCode, c.duressCode))
            throw new Error('the two codes are too alike');
    }
}
const derive = (phrase, salt) => (0, crypto_1.scryptSync)(Buffer.from(tidyPhrase(phrase), 'utf8'), salt, 32, { N: KDF.n, r: KDF.r, p: KDF.p, maxmem: SCRYPT_MAXMEM });
/** Everything in the file except the box is readable but cannot be changed without the file refusing to open. */
const headerOf = (f) => {
    const { box: _box, ...header } = f;
    return Buffer.from((0, verify_1.jcs)(header), 'utf8');
};
/** Locks the contents with the phrase. Pure: writes nothing. */
function lockKey(contents, phrase) {
    checkContents(contents);
    if (tidyPhrase(phrase).split(' ').length < exports.PHRASE_WORDS)
        throw new Error(`the long phrase needs at least ${exports.PHRASE_WORDS} words`);
    const body = {
        authority: contents.authority,
        ml_dsa_65_seed: b64(contents.seed),
        normal_code: contents.normalCode,
        duress_code: contents.duressCode ?? null,
        pad: '',
    };
    const padLen = PLAIN_SIZE - Buffer.byteLength((0, verify_1.jcs)(body), 'utf8');
    if (padLen < 0)
        throw new Error('contents too large');
    const plain = Buffer.from((0, verify_1.jcs)({ ...body, pad: 'A'.repeat(padLen) }), 'utf8');
    const salt = (0, crypto_1.randomBytes)(32);
    const nonce = (0, crypto_1.randomBytes)(12);
    const file = { file: exports.KEY_FILE_LABEL, kdf: { ...KDF, salt: b64(salt) }, cipher: 'AES-256-GCM', nonce: b64(nonce), box: '' };
    const key = derive(phrase, salt);
    const c = (0, crypto_1.createCipheriv)('aes-256-gcm', key, nonce);
    c.setAAD(headerOf(file));
    file.box = b64(Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]));
    key.fill(0);
    plain.fill(0);
    return file;
}
function shapeOk(f) {
    if (!isObj(f) || !keysAre(f, ['file', 'kdf', 'cipher', 'nonce', 'box']))
        return false;
    if (f.file !== exports.KEY_FILE_LABEL || f.cipher !== 'AES-256-GCM')
        return false;
    const k = f.kdf;
    if (!isObj(k) || !keysAre(k, ['name', 'n', 'r', 'p', 'salt']))
        return false;
    if (k.name !== KDF.name || k.n !== KDF.n || k.r !== KDF.r || k.p !== KDF.p)
        return false;
    return !!unb64(k.salt, 32) && !!unb64(f.nonce, 12) && !!unb64(f.box, PLAIN_SIZE + 16);
}
/** Opens a locked key. A wrong phrase and a damaged file give the same answer, because they cannot be told apart. */
function unlockKey(file, phrase, clock) {
    if (!shapeOk(file))
        return { ok: false, code: 'SCHEMA' };
    const key = derive(phrase, unb64(file.kdf.salt, 32));
    const box = unb64(file.box, PLAIN_SIZE + 16);
    let plain;
    try {
        const d = (0, crypto_1.createDecipheriv)('aes-256-gcm', key, unb64(file.nonce, 12), { authTagLength: 16 });
        d.setAAD(headerOf(file));
        d.setAuthTag(box.subarray(PLAIN_SIZE));
        plain = Buffer.concat([d.update(box.subarray(0, PLAIN_SIZE)), d.final()]);
    }
    catch {
        return { ok: false, code: 'CANNOT_OPEN' };
    }
    finally {
        key.fill(0);
    }
    try {
        const j = JSON.parse(plain.toString('utf8'));
        const seed = unb64(j.ml_dsa_65_seed, 32);
        if (!isObj(j) || !keysAre(j, ['authority', 'ml_dsa_65_seed', 'normal_code', 'duress_code', 'pad']) || !seed)
            return { ok: false, code: 'SCHEMA' };
        const contents = { authority: j.authority, seed: new Uint8Array(seed), normalCode: j.normal_code };
        if (j.duress_code !== null)
            contents.duressCode = j.duress_code;
        checkContents(contents);
        seed.fill(0);
        return { ok: true, key: new UnlockedKey(contents, clock) };
    }
    catch {
        return { ok: false, code: 'SCHEMA' };
    }
    finally {
        plain.fill(0);
    }
}
/** Writes a new locked key file that only its owner can read. Never overwrites: losing a key file loses the key. */
function writeKeyFile(file, locked) {
    if (!shapeOk(locked))
        throw new Error('not a locked key');
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const fd = fs.openSync(file, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, JSON.stringify(locked, null, 2) + '\n');
        fs.fsyncSync(fd);
    }
    finally {
        fs.closeSync(fd);
    }
}
/** Reads and opens a locked key file. Refuses one that other users on the computer can read or change. */
function openKeyFile(file, phrase, clock) {
    let text;
    let fd;
    try {
        fd = fs.openSync(file, 'r');
    }
    catch (e) {
        if (e && e.code === 'ENOENT')
            return { ok: false, code: 'MISSING' };
        throw e;
    }
    try {
        const st = fs.fstatSync(fd);
        if (process.platform !== 'win32' && (st.mode & 0o077) !== 0)
            return { ok: false, code: 'UNSAFE_PERMISSIONS' };
        if (!st.isFile() || st.size > MAX_FILE_BYTES)
            return { ok: false, code: 'SCHEMA' };
        text = fs.readFileSync(fd, 'utf8');
    }
    finally {
        fs.closeSync(fd);
    }
    let j;
    try {
        j = JSON.parse(text);
    }
    catch {
        return { ok: false, code: 'SCHEMA' };
    }
    return unlockKey(j, phrase, clock);
}
const realClock = { wall: () => Date.now(), steady: () => Number(process.hrtime.bigint() / 1000000n) };
/** An opened key. It rests after five minutes unused, and a short code wakes it. It locks after three wrong codes in a
 *  row, counted across resting and waking. Once locked it stays locked: open the file again with the long phrase. */
class UnlockedKey {
    constructor(c, clock = realClock) {
        this.wrong = 0;
        this.isResting = false;
        checkContents(c);
        this.authority = c.authority;
        this.seed = Uint8Array.from(c.seed);
        this.normal = Buffer.from(c.normalCode, 'utf8');
        this.duress = c.duressCode === undefined ? undefined : Buffer.from(c.duressCode, 'utf8');
        this.clock = clock;
        this.wallAt = clock.wall();
        this.steadyAt = clock.steady();
    }
    /** Where the key stands now. Also sends it to rest if it has been left unused, or if the computer's clock was turned
     *  back. Resting is remembered, so moving the clock again does not undo it. */
    state() {
        if (this.seed === undefined)
            return 'locked';
        const wall = this.clock.wall() - this.wallAt;
        if (wall < 0 || wall >= exports.IDLE_REST_MS || this.clock.steady() - this.steadyAt >= exports.IDLE_REST_MS)
            this.isResting = true;
        return this.isResting ? 'resting' : 'open';
    }
    /** Call when the human does something, to restart the five minutes. Never call it because an agent did something.
     *  Does nothing while resting: only a code wakes the key. */
    touch() {
        if (this.state() === 'open')
            this.restartTimer();
    }
    /** Rest at once, for example when the human presses "lock the screen". */
    rest() {
        this.isResting = true;
    }
    /** Checks a short code for ONE approval. While resting it checks nothing and answers `resting`, so a code typed to
     *  wake the key is never taken as a yes. */
    checkCode(code) {
        const s = this.state();
        return s === 'open' ? this.compare(code) : { result: s };
    }
    /** Wakes a resting key with a short code. This approves nothing: the next approval needs its own code. If the key is
     *  already open the code is still checked. */
    wake(code) {
        if (this.state() === 'locked')
            return { result: 'locked' };
        const answer = this.compare(code);
        if (answer.result === 'ok' || answer.result === 'duress') {
            this.isResting = false;
            this.restartTimer();
        }
        return answer;
    }
    /** Both codes are always compared, so the time taken does not show which one was typed. */
    compare(code) {
        const typed = Buffer.alloc(exports.CODE_DIGITS);
        const shapeGood = typeof code === 'string' && /^[0-9]{6}$/.test(code);
        if (shapeGood)
            typed.write(code, 'utf8');
        const isNormal = (0, crypto_1.timingSafeEqual)(typed, this.normal);
        const isDuress = (0, crypto_1.timingSafeEqual)(typed, this.duress ?? Buffer.alloc(exports.CODE_DIGITS, 0xff));
        typed.fill(0);
        this.touch();
        if (shapeGood && (isNormal || isDuress)) {
            this.wrong = 0;
            return { result: isDuress ? 'duress' : 'ok' };
        }
        this.wrong++;
        if (this.wrong >= exports.MAX_WRONG_CODES) {
            this.lock();
            return { result: 'locked' };
        }
        return { result: 'wrong', tries_left: exports.MAX_WRONG_CODES - this.wrong };
    }
    restartTimer() {
        this.wallAt = this.clock.wall();
        this.steadyAt = this.clock.steady();
    }
    /** Lends the seed to `fn` and wipes the copy afterwards. Throws if resting or locked. */
    useSeed(fn) {
        const s = this.state();
        if (s !== 'open' || this.seed === undefined)
            throw new Error(s);
        const copy = Uint8Array.from(this.seed);
        try {
            return fn(copy);
        }
        finally {
            copy.fill(0);
        }
    }
    /** Locks at once and overwrites what this object holds. The system may still hold other copies in memory, so closing
     *  the program is safer than locking it. */
    lock() {
        this.seed?.fill(0);
        this.seed = undefined;
        this.normal.fill(0);
        this.duress?.fill(0);
    }
}
exports.UnlockedKey = UnlockedKey;
//# sourceMappingURL=keyFile.js.map