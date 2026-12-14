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
exports.FileNoteMailbox = exports.NOTE_SIZE = exports.DURESS_NOTE_CONTEXT = void 0;
exports.alarmKeygen = alarmKeygen;
exports.makeNote = makeNote;
exports.sealNote = sealNote;
exports.openNote = openNote;
// AT1C duress notes (spec/identity-log.md §12). Every approval and every denial sends one small sealed note to each
// trusted person. It says "ok" or "alarm"; nobody else can tell which, or even read it. The receipt never changes.
//
// Inside: a note of fixed size (NOTE_SIZE bytes of JCS), signed by the device's ML-DSA-65 half under its own label.
// Sealing, per trusted person: ML-KEM-768 (FIPS 203) agrees a one-time secret; HKDF-SHA-256 turns it into an
// AES-256-GCM key; AES-256-GCM locks the note. This is the usual KEM + key derivation + AEAD pattern (as in HPKE,
// RFC 9180), with a post-quantum KEM. Every sealed note has the same size, whatever it says.
const ml_kem_js_1 = require("@noble/post-quantum/ml-kem.js");
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const crypto_1 = require("crypto");
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const verify_1 = require("./verify");
exports.DURESS_NOTE_CONTEXT = 'AT1C/duress-note/v1';
/** Every note, before sealing, is exactly this many bytes of JCS. */
exports.NOTE_SIZE = 6144;
const CTX = new TextEncoder().encode(exports.DURESS_NOTE_CONTEXT);
const RE_KEYID = /^k:[0-9a-f]{64}$/;
const RE_ID = /^at1c-id:[0-9a-f]{64}$/;
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RE_RECEIPT = /^at1c_[0-9A-HJKMNP-TV-Z]{26}$/;
const RE_B64U = /^[A-Za-z0-9_-]*$/;
const SIG_BYTES = 3309;
const KEM_CT_BYTES = 1088;
const KEM_PUBLIC_BYTES = 1184;
const TAG_BYTES = 16;
const b64 = (u) => Buffer.from(u).toString('base64url');
const unb64 = (s, n) => {
    if (typeof s !== 'string' || !RE_B64U.test(s))
        return undefined;
    const u = new Uint8Array(Buffer.from(s, 'base64url'));
    return u.length === n && b64(u) === s ? u : undefined;
};
const isObj = (x) => typeof x === 'object' && x !== null && !Array.isArray(x);
const keysAre = (o, keys) => Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
const iso = (d) => d.toISOString().slice(0, 19) + 'Z';
/** A trusted person's alarm key pair. Keep `secretKey` as safe as a signing key; publish only `publicKey`, with
 *  `alarmKeyProof` (identityLog.ts), in the owner's set-alarm-keys entry. `seed` (64 bytes) is for tests only. */
function alarmKeygen(seed) {
    const kp = ml_kem_js_1.ml_kem768.keygen(seed ?? new Uint8Array((0, crypto_1.randomBytes)(64)));
    return { publicKey: b64(kp.publicKey), secretKey: kp.secretKey };
}
/** Builds and signs a note of exactly NOTE_SIZE bytes. `device` is the device's dual key pair (its ML-DSA half signs). */
function makeNote(o) {
    if (!RE_ID.test(o.id))
        throw new Error('identity ID');
    if (o.status !== 'ok' && o.status !== 'alarm')
        throw new Error('status must be ok or alarm');
    if (!RE_RECEIPT.test(o.receipt_id))
        throw new Error('receipt_id');
    const unsigned = { note: exports.DURESS_NOTE_CONTEXT, id: o.id, device: o.device.keyId, status: o.status, receipt_id: o.receipt_id, at: iso(o.at), pad: '' };
    // The signature always has the same length, so the pad can be worked out before signing.
    const probe = (0, verify_1.jcs)({ ...unsigned, signature: { key: o.device.keyId, ml_dsa_65: 'A'.repeat(Math.ceil((SIG_BYTES * 4) / 3)) } });
    const padLen = exports.NOTE_SIZE - Buffer.byteLength(probe, 'utf8');
    if (padLen < 0)
        throw new Error('note too large');
    const body = { ...unsigned, pad: 'A'.repeat(padLen) };
    const sig = ml_dsa_js_1.ml_dsa65.sign(new TextEncoder().encode((0, verify_1.jcs)(body)), o.device.secret.ml_dsa_65, { context: CTX });
    const note = { ...body, note: exports.DURESS_NOTE_CONTEXT, status: o.status, signature: { key: o.device.keyId, ml_dsa_65: b64(sig) } };
    if (Buffer.byteLength((0, verify_1.jcs)(note), 'utf8') !== exports.NOTE_SIZE)
        throw new Error('note size mismatch');
    return note;
}
const aad = (id, to) => Buffer.from((0, verify_1.jcs)({ sealed: exports.DURESS_NOTE_CONTEXT, id, to }), 'utf8');
const deriveKey = (sharedSecret, kemCt, id, to) => Buffer.from((0, crypto_1.hkdfSync)('sha256', sharedSecret, kemCt, Buffer.from(`${exports.DURESS_NOTE_CONTEXT}|${id}|${to}`, 'utf8'), 32));
/** Seals one note to every trusted person given (use `identityAlarmKeys(log)`), one sealed copy each. */
function sealNote(note, recipients) {
    const plain = Buffer.from((0, verify_1.jcs)(note), 'utf8');
    if (plain.length !== exports.NOTE_SIZE)
        throw new Error('note size mismatch');
    if (!Array.isArray(recipients) || recipients.length === 0)
        throw new Error('no alarm keys: nobody could read the note');
    const out = [];
    for (const r of recipients) {
        if (!isObj(r) || typeof r.trusted !== 'string' || !RE_KEYID.test(r.trusted))
            throw new Error('alarm key: trusted');
        const pub = unb64(r.ml_kem_768, KEM_PUBLIC_BYTES);
        if (!pub)
            throw new Error('alarm key: not an ML-KEM-768 public key');
        const { cipherText, sharedSecret } = ml_kem_js_1.ml_kem768.encapsulate(pub);
        const key = deriveKey(sharedSecret, cipherText, note.id, r.trusted);
        const nonce = (0, crypto_1.randomBytes)(12);
        const c = (0, crypto_1.createCipheriv)('aes-256-gcm', key, nonce);
        c.setAAD(aad(note.id, r.trusted));
        const box = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
        out.push({ sealed: exports.DURESS_NOTE_CONTEXT, id: note.id, to: r.trusted, kem: b64(cipherText), nonce: b64(nonce), box: b64(box) });
    }
    return out;
}
/** Opens a sealed note with the trusted person's alarm secret key, and checks the device signature against the
 *  identity log: the device must have been a device of this identity at the note's time. */
function openNote(sealed, me, log) {
    if (!isObj(sealed) || !keysAre(sealed, ['sealed', 'id', 'to', 'kem', 'nonce', 'box']) || sealed.sealed !== exports.DURESS_NOTE_CONTEXT ||
        typeof sealed.id !== 'string' || !RE_ID.test(sealed.id) || typeof sealed.to !== 'string')
        return { ok: false, code: 'SCHEMA' };
    if (sealed.to !== me.trusted)
        return { ok: false, code: 'NOT_FOR_ME' };
    if (!log.usable || !log.state || log.id !== sealed.id)
        return { ok: false, code: 'WRONG_ID' };
    const kemCt = unb64(sealed.kem, KEM_CT_BYTES);
    const nonce = unb64(sealed.nonce, 12);
    const box = unb64(sealed.box, exports.NOTE_SIZE + TAG_BYTES);
    if (!kemCt || !nonce || !box)
        return { ok: false, code: 'SCHEMA' };
    let plain;
    try {
        const ss = ml_kem_js_1.ml_kem768.decapsulate(kemCt, new Uint8Array(me.secretKey)); // a copy: the library may wipe what it is given
        const d = (0, crypto_1.createDecipheriv)('aes-256-gcm', deriveKey(ss, kemCt, sealed.id, sealed.to), Buffer.from(nonce));
        d.setAAD(aad(sealed.id, sealed.to));
        d.setAuthTag(Buffer.from(box.subarray(exports.NOTE_SIZE)));
        plain = Buffer.concat([d.update(Buffer.from(box.subarray(0, exports.NOTE_SIZE))), d.final()]);
    }
    catch {
        return { ok: false, code: 'CANNOT_OPEN' };
    }
    let n;
    try {
        n = JSON.parse(plain.toString('utf8'));
    }
    catch {
        return { ok: false, code: 'SCHEMA' };
    }
    if (!isObj(n) || !keysAre(n, ['note', 'id', 'device', 'status', 'receipt_id', 'at', 'pad', 'signature']) || n.note !== exports.DURESS_NOTE_CONTEXT ||
        n.id !== sealed.id || typeof n.device !== 'string' || !RE_KEYID.test(n.device) || (n.status !== 'ok' && n.status !== 'alarm') ||
        typeof n.receipt_id !== 'string' || !RE_RECEIPT.test(n.receipt_id) || typeof n.at !== 'string' || !RE_TIME.test(n.at) ||
        typeof n.pad !== 'string' || !/^A*$/.test(n.pad) || !isObj(n.signature) || !keysAre(n.signature, ['key', 'ml_dsa_65']) ||
        n.signature.key !== n.device || Buffer.byteLength((0, verify_1.jcs)(n), 'utf8') !== exports.NOTE_SIZE || (0, verify_1.jcs)(n) !== plain.toString('utf8')) {
        return { ok: false, code: 'SCHEMA' };
    }
    const dev = log.state.devices[n.device];
    const at = Date.parse(n.at);
    if (!dev || Date.parse(dev.since) > at || (dev.until !== undefined && Date.parse(dev.until) <= at))
        return { ok: false, code: 'UNKNOWN_DEVICE' };
    const sig = unb64(n.signature.ml_dsa_65, SIG_BYTES);
    const { signature: _s, ...body } = n;
    if (!sig || !ml_dsa_js_1.ml_dsa65.verify(sig, new TextEncoder().encode((0, verify_1.jcs)(body)), new Uint8Array(Buffer.from(dev.key.ml_dsa_65, 'base64url')), { context: CTX })) {
        return { ok: false, code: 'BAD_SIGNATURE' };
    }
    return { ok: true, status: n.status, id: n.id, device: n.device, receipt_id: n.receipt_id, at: n.at };
}
/** The witness "post office" in its simplest form (spec §12.5): a folder per trusted person. A witness keeps notes
 *  here until the person they are addressed to collects them; it cannot read them. Files are private (0600). */
class FileNoteMailbox {
    constructor(dir) {
        this.dir = dir;
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    box(to) {
        if (!RE_KEYID.test(to))
            throw new Error('bad key ID');
        return path.join(this.dir, to.slice(2));
    }
    post(n) {
        if (!isObj(n) || n.sealed !== exports.DURESS_NOTE_CONTEXT)
            throw new Error('not a sealed note');
        const d = this.box(n.to);
        fs.mkdirSync(d, { recursive: true, mode: 0o700 });
        const name = (0, crypto_1.randomBytes)(16).toString('hex') + '.json';
        fs.writeFileSync(path.join(d, name), JSON.stringify(n), { mode: 0o600, flag: 'wx' });
        return name;
    }
    /** Notes waiting for `to`, with their file names (to remove them once read). */
    collect(to) {
        const d = this.box(to);
        if (!fs.existsSync(d))
            return [];
        return fs.readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).sort()
            .map((name) => ({ name, note: JSON.parse(fs.readFileSync(path.join(d, name), 'utf8')) }));
    }
    remove(to, name) {
        if (!/^[0-9a-f]{32}\.json$/.test(name))
            throw new Error('bad note name');
        fs.rmSync(path.join(this.box(to), name), { force: true });
    }
}
exports.FileNoteMailbox = FileNoteMailbox;
//# sourceMappingURL=duressNote.js.map