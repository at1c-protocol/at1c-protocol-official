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
exports.identityAuthority = exports.MAX_HEIR_DEPTH = exports.FileIdentityMemory = exports.MemoryIdentityMemory = exports.DEFAULT_GUARDIAN_WAIT_S = exports.MIN_GUARDIAN_QUIET_S = exports.DEFAULT_GUARDIAN_QUIET_S = exports.DEFAULT_SUCCEED_WAIT_S = exports.MIN_CLAIM_WINDOW_S = exports.DEFAULT_CLAIM_WINDOW_S = exports.MIN_HEIR_QUIET_S = exports.DEFAULT_HEIR_QUIET_S = exports.STAND_DOWN_WAIT_S = exports.ALARM_KEY_CONTEXT = exports.DEFAULT_RULES = exports.IDENTITY_LOG_CONTEXT = exports.IDENTITY_WITNESS_CONTEXT = void 0;
exports.keyIdOf = keyIdOf;
exports.isDualPublicKey = isDualPublicKey;
exports.dualKeygen = dualKeygen;
exports.dualSign = dualSign;
exports.dualVerify = dualVerify;
exports.entryDigest = entryDigest;
exports.identityIdOf = identityIdOf;
exports.buildCreate = buildCreate;
exports.buildNext = buildNext;
exports.alarmKeyProof = alarmKeyProof;
exports.signEntry = signEntry;
exports.signStatement = signStatement;
exports.replayIdentity = replayIdentity;
exports.identityPinnedKeys = identityPinnedKeys;
exports.identityRoles = identityRoles;
exports.identityDualKeys = identityDualKeys;
exports.identityGuardians = identityGuardians;
exports.identityProtected = identityProtected;
exports.identityAlarmKeys = identityAlarmKeys;
exports.identityPausedAuthorities = identityPausedAuthorities;
// AT1C identity log, format 1 (spec/identity-log.md). Batch 1: create, add-device, remove-device, rotate (paper
// spare), veto, close, set-rules; witnesses (first seen wins), waiting periods with veto, freeze on conflict,
// checker memory, and the link from approval receipts to the log. Batch 2: check-in, set-heirs, set-guardian,
// guardian-start, succeed (inheritance with a dead man's switch: silence, then the heir and trusted people, then a
// wait anyone may veto), recover (trusted people; also settles a freeze). Stage 3 (spec §12, duress): set-alarm-keys,
// protect (one trusted person, at once), stand-down (trusted people and a device, after 24 h); sealed notes live in
// duressNote.ts.
//
// Every key is a dual key (ML-DSA-65 + SLH-DSA-SHA2-192s) and every signature is a dual signature: both halves must
// verify (AND, never OR). Log entries are signed under 'AT1C/identity-log/v1', witness statements under
// 'AT1C/identity-witness/v1', so neither can pass as the other or as an approval receipt ('AT1C/receipt/v3').
const crypto_1 = require("crypto");
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const slh_dsa_js_1 = require("@noble/post-quantum/slh-dsa.js");
const verify_1 = require("./verify");
Object.defineProperty(exports, "IDENTITY_LOG_CONTEXT", { enumerable: true, get: function () { return verify_1.IDENTITY_LOG_CONTEXT; } });
const approvalModes_1 = require("./approvalModes");
exports.IDENTITY_WITNESS_CONTEXT = 'AT1C/identity-witness/v1';
/** Safe defaults (owner, 8 Dec 2026): 24 h, 24 h, 72 h, 72 h, 72 h, 7 days; head statements fresh within 1 hour. */
exports.DEFAULT_RULES = {
    add_device_wait_s: 86400,
    remove_other_wait_s: 86400,
    rotate_wait_s: 259200,
    close_wait_s: 259200,
    set_rules_wait_s: 259200,
    recover_wait_s: 604800,
    head_fresh_s: 3600,
};
/** Label for the trusted person's proof that they hold an alarm key. */
exports.ALARM_KEY_CONTEXT = 'AT1C/alarm-key/v1';
/** How long a stand-down waits (spec §12.4): 24 hours of witness time. */
exports.STAND_DOWN_WAIT_S = 86400;
/** Safe defaults for the heir and guardian routes (owner, 12 Dec 2026). */
exports.DEFAULT_HEIR_QUIET_S = 15552000; // 180 days
exports.MIN_HEIR_QUIET_S = 7776000; // 90 days
exports.DEFAULT_CLAIM_WINDOW_S = 7776000; // 90 days
exports.MIN_CLAIM_WINDOW_S = 2592000; // 30 days
exports.DEFAULT_SUCCEED_WAIT_S = 2592000; // 30 days
exports.DEFAULT_GUARDIAN_QUIET_S = 1209600; // 14 days
exports.MIN_GUARDIAN_QUIET_S = 604800; // 7 days
exports.DEFAULT_GUARDIAN_WAIT_S = 604800; // 7 days
// ── Small helpers ───────────────────────────────────────────────────────────────────────────────────────────────
const RE_KEYID = /^k:[0-9a-f]{64}$/;
const RE_DIGEST = /^sha256:[0-9a-f]{64}$/;
const RE_ID = /^at1c-id:[0-9a-f]{64}$/;
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RE_B64U = /^[A-Za-z0-9_-]+$/;
const FAR_FUTURE = '9999-12-31T23:59:59Z';
const MAX_ENTRIES = 10000;
const MAX_STATEMENTS = 200000;
const MAX_LIST = 16;
const MAX_WAIT_S = 315360000; // 10 years
const CLOCK_SKEW_MS = 300000; // a witness time may run at most 5 minutes ahead of the checker's clock
const RULE_KEYS = Object.keys(exports.DEFAULT_RULES);
const LOG_CTX = new TextEncoder().encode(verify_1.IDENTITY_LOG_CONTEXT);
const WITNESS_CTX = new TextEncoder().encode(exports.IDENTITY_WITNESS_CONTEXT);
const b64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const enc = (u) => Buffer.from(u).toString('base64url');
const sha256hex = (s) => (0, crypto_1.createHash)('sha256').update(s, 'utf8').digest('hex');
const ms = (t) => Date.parse(t);
const iso = (n) => new Date(n).toISOString().replace(/\.\d{3}Z$/, 'Z');
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o, required, optional = []) => {
    const ks = Object.keys(o);
    return required.every((k) => ks.includes(k)) && ks.every((k) => required.includes(k) || optional.includes(k));
};
const isInt = (n, lo, hi) => Number.isInteger(n) && n >= lo && n <= hi;
const isTime = (t) => typeof t === 'string' && RE_TIME.test(t) && !Number.isNaN(ms(t));
const b64uLen = (s, n) => typeof s === 'string' && RE_B64U.test(s) && b64u(s).length === n && enc(b64u(s)) === s;
/** Key ID of a dual public key: "k:" + sha256 of its JCS form. */
function keyIdOf(pub) {
    return 'k:' + sha256hex((0, verify_1.jcs)({ ml_dsa_65: pub.ml_dsa_65, slh_dsa_sha2_192s: pub.slh_dsa_sha2_192s }));
}
function isDualPublicKey(p) {
    return isObj(p) && exactKeys(p, ['ml_dsa_65', 'slh_dsa_sha2_192s']) && b64uLen(p.ml_dsa_65, 1952) && b64uLen(p.slh_dsa_sha2_192s, 48);
}
function isDualSignature(s) {
    return isObj(s) && exactKeys(s, ['key', 'ml_dsa_65', 'slh_dsa_sha2_192s']) && typeof s.key === 'string' &&
        RE_KEYID.test(s.key) && b64uLen(s.ml_dsa_65, 3309) && b64uLen(s.slh_dsa_sha2_192s, 16224);
}
// ── Keys and signatures ─────────────────────────────────────────────────────────────────────────────────────────
/** Makes a dual key. Seeds are for tests and for restoring a key: ML-DSA-65 32 bytes, SLH-DSA-SHA2-192s 72 bytes. */
function dualKeygen(seeds = {}, rand = crypto_1.randomBytes) {
    const mlSeed = seeds.ml_dsa_65 ?? rand(32);
    const slhSeed = seeds.slh_dsa_sha2_192s ?? rand(72);
    if (mlSeed.length !== 32 || slhSeed.length !== 72)
        throw new Error('dual key seeds must be 32 and 72 bytes');
    const ml = ml_dsa_js_1.ml_dsa65.keygen(Uint8Array.from(mlSeed));
    const slh = slh_dsa_js_1.slh_dsa_sha2_192s.keygen(Uint8Array.from(slhSeed));
    const pub = { ml_dsa_65: enc(ml.publicKey), slh_dsa_sha2_192s: enc(slh.publicKey) };
    return { keyId: keyIdOf(pub), public: pub, secret: { ml_dsa_65: ml.secretKey, slh_dsa_sha2_192s: slh.secretKey } };
}
/** Internal: shared with keyCard.ts. Not exported from the package; callers sign through typed functions only. */
function dualSign(msg, key, context) {
    return {
        key: key.keyId,
        ml_dsa_65: enc(ml_dsa_js_1.ml_dsa65.sign(msg, key.secret.ml_dsa_65, { context })),
        slh_dsa_sha2_192s: enc(slh_dsa_js_1.slh_dsa_sha2_192s.sign(msg, key.secret.slh_dsa_sha2_192s, { context })),
    };
}
/** Both halves must verify, and the signature must name this key. Never throws. (Internal: shared with keyCard.ts.) */
function dualVerify(sig, msg, pub, context) {
    try {
        if (!isDualSignature(sig) || !isDualPublicKey(pub) || sig.key !== keyIdOf(pub))
            return false;
        if (!ml_dsa_js_1.ml_dsa65.verify(b64u(sig.ml_dsa_65), msg, b64u(pub.ml_dsa_65), { context }))
            return false;
        return slh_dsa_js_1.slh_dsa_sha2_192s.verify(b64u(sig.slh_dsa_sha2_192s), msg, b64u(pub.slh_dsa_sha2_192s), { context });
    }
    catch {
        return false;
    }
}
// ── Entries ─────────────────────────────────────────────────────────────────────────────────────────────────────
const unsignedBytes = (o, field) => {
    const copy = { ...o };
    delete copy[field];
    return new TextEncoder().encode((0, verify_1.jcs)(copy));
};
/** sha256 over the JCS form of the entry without its signatures. */
function entryDigest(entry) {
    const copy = { ...entry };
    delete copy.signatures;
    return 'sha256:' + sha256hex((0, verify_1.jcs)(copy));
}
/** The identity's ID: the digest of its create entry. */
function identityIdOf(create) {
    return 'at1c-id:' + entryDigest(create).slice('sha256:'.length);
}
/** Unsigned create entry. Sign it with every listed device (signEntry). */
function buildCreate(o) {
    const body = {
        devices: o.devices,
        next_spare: o.nextSpare,
        witnesses: o.witnesses,
        rules: { ...exports.DEFAULT_RULES, ...(o.rules ?? {}) },
    };
    if (o.trusted)
        body.trusted = o.trusted;
    return { log: verify_1.IDENTITY_LOG_CONTEXT, seq: 1, type: 'create', made_at: iso(o.madeAt.getTime()), body };
}
/** Unsigned entry that follows `prev`. */
function buildNext(prev, type, body, madeAt) {
    const id = prev.seq === 1 ? identityIdOf(prev) : prev.id;
    return { log: verify_1.IDENTITY_LOG_CONTEXT, id, seq: prev.seq + 1, prev: entryDigest(prev), type, made_at: iso(madeAt.getTime()), body };
}
/** Adds dual signatures (one per signer) under the identity-log label. */
/** What a trusted person signs to prove an alarm key is theirs, for this identity only (spec §12.3). */
function alarmKeyProofBytes(identityId, mlKem768) {
    return new TextEncoder().encode((0, verify_1.jcs)({ id: identityId, ml_kem_768: mlKem768 }));
}
/** A trusted person proves that an alarm key (ML-KEM-768 public key, base64url) is theirs, for one identity. Slow:
 *  SLH-DSA signing. Goes into a set-alarm-keys entry as { trusted_key, ml_kem_768, proof }. */
function alarmKeyProof(identityId, mlKem768, trusted) {
    if (!RE_ID.test(identityId))
        throw new Error('identity ID');
    if (!b64uLen(mlKem768, ML_KEM_768_PUBLIC_BYTES))
        throw new Error('an alarm key must be an ML-KEM-768 public key');
    return dualSign(alarmKeyProofBytes(identityId, mlKem768), trusted, ALARM_KEY_CTX);
}
function signEntry(entry, signers) {
    const msg = unsignedBytes(entry, 'signatures');
    return { ...entry, signatures: signers.map((k) => dualSign(msg, k, LOG_CTX)) };
}
/** A witness statement, signed under the identity-witness label. */
function signStatement(s, witness) {
    const unsigned = { witness: exports.IDENTITY_WITNESS_CONTEXT, id: s.id, kind: s.kind, seq: s.seq, digest: s.digest, at: iso(s.at.getTime()) };
    return { ...unsigned, signature: dualSign(new TextEncoder().encode((0, verify_1.jcs)(unsigned)), witness, WITNESS_CTX) };
}
class MemoryIdentityMemory {
    constructor() {
        this.m = new Map();
    }
    get(id) {
        const r = this.m.get(id);
        return r ? { ...r } : undefined;
    }
    set(id, rec) {
        this.m.set(id, { ...rec });
    }
}
exports.MemoryIdentityMemory = MemoryIdentityMemory;
/** One small JSON file per identity in `dir`. Written to a temporary file and renamed, so a crash leaves the old one. */
class FileIdentityMemory {
    constructor(dir) {
        this.dir = dir;
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    file(id) {
        if (!RE_ID.test(id))
            throw new Error('bad identity id');
        return path.join(this.dir, id.slice('at1c-id:'.length) + '.json');
    }
    get(id) {
        try {
            const r = JSON.parse(fs.readFileSync(this.file(id), 'utf8'));
            return isInt(r.seq, 1, MAX_ENTRIES) && typeof r.digest === 'string' ? r : undefined;
        }
        catch {
            return undefined;
        }
    }
    set(id, rec) {
        const f = this.file(id);
        const tmp = f + '.' + (0, crypto_1.randomBytes)(6).toString('hex') + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(rec) + '\n', { mode: 0o600 });
        fs.renameSync(tmp, f);
    }
}
exports.FileIdentityMemory = FileIdentityMemory;
// ── Body checks ─────────────────────────────────────────────────────────────────────────────────────────────────
function witnessesOk(w) {
    if (!isObj(w) || !exactKeys(w, ['threshold', 'members']) || !Array.isArray(w.members))
        return false;
    if (w.members.length < 2 || w.members.length > MAX_LIST || !w.members.every(isDualPublicKey))
        return false;
    const ids = new Set(w.members.map(keyIdOf));
    if (ids.size !== w.members.length)
        return false;
    return isInt(w.threshold, 1, w.members.length) && w.threshold * 2 > w.members.length; // a majority
}
function rulesOk(r) {
    if (!isObj(r) || !exactKeys(r, RULE_KEYS))
        return false;
    return RULE_KEYS.every((k) => isInt(r[k], k === 'head_fresh_s' ? 60 : 0, MAX_WAIT_S));
}
function trustedOk(t) {
    if (!isObj(t) || !exactKeys(t, ['threshold', 'members']) || !Array.isArray(t.members))
        return false;
    if (t.members.length < 1 || t.members.length > MAX_LIST || !t.members.every((k) => typeof k === 'string' && RE_KEYID.test(k)))
        return false;
    return new Set(t.members).size === t.members.length && isInt(t.threshold, 1, t.members.length);
}
function heirsOk(b) {
    if (!isObj(b) || !exactKeys(b, ['heirs', 'quiet_s', 'claim_window_s', 'wait_s'], ['paper', 'professional']))
        return false;
    if (!Array.isArray(b.heirs) || b.heirs.length > MAX_HEIRS)
        return false;
    const seen = new Set();
    for (const h of b.heirs) {
        if (!isObj(h) || !exactKeys(h, ['who', 'line']) || typeof h.line !== 'boolean' || typeof h.who !== 'string')
            return false;
        if (!RE_KEYID.test(h.who) && !RE_ID.test(h.who))
            return false;
        if (h.line && !RE_ID.test(h.who))
            return false; // only an identity can show its own handover
        if (seen.has(h.who))
            return false;
        seen.add(h.who);
    }
    if (!isInt(b.quiet_s, exports.MIN_HEIR_QUIET_S, MAX_WAIT_S) || !isInt(b.claim_window_s, exports.MIN_CLAIM_WINDOW_S, MAX_WAIT_S))
        return false;
    if (!isInt(b.wait_s, 86400, MAX_WAIT_S))
        return false;
    if (b.paper !== undefined && (typeof b.paper !== 'string' || !RE_DIGEST.test(b.paper)))
        return false;
    if (b.professional !== undefined && (!isObj(b.professional) || !exactKeys(b.professional, ['key', 'required']) ||
        typeof b.professional.key !== 'string' || !RE_KEYID.test(b.professional.key) || typeof b.professional.required !== 'boolean'))
        return false;
    return true;
}
function guardianSettingOk(b) {
    if (!isObj(b) || !exactKeys(b, ['guardians', 'quiet_s', 'wait_s', 'scope']))
        return false;
    if (!Array.isArray(b.guardians) || b.guardians.length > MAX_GUARDIANS || new Set(b.guardians).size !== b.guardians.length)
        return false;
    if (!b.guardians.every((k) => typeof k === 'string' && RE_KEYID.test(k)))
        return false;
    if (!isInt(b.quiet_s, exports.MIN_GUARDIAN_QUIET_S, MAX_WAIT_S) || !isInt(b.wait_s, 86400, MAX_WAIT_S))
        return false;
    return Array.isArray(b.scope) && b.scope.length <= MAX_SCOPE && b.scope.every(approvalModes_1.scopeItemOk);
}
function entryShapeOk(e) {
    if (!isObj(e))
        return false;
    const first = e.seq === 1;
    const req = first ? ['log', 'seq', 'type', 'made_at', 'body', 'signatures'] : ['log', 'id', 'seq', 'prev', 'type', 'made_at', 'body', 'signatures'];
    if (!exactKeys(e, req))
        return false;
    if (e.log !== verify_1.IDENTITY_LOG_CONTEXT || !isInt(e.seq, 1, MAX_ENTRIES) || !isTime(e.made_at) || !isObj(e.body))
        return false;
    if (!first && (typeof e.id !== 'string' || !RE_ID.test(e.id) || typeof e.prev !== 'string' || !RE_DIGEST.test(e.prev)))
        return false;
    if (!Array.isArray(e.signatures) || e.signatures.length < 1 || e.signatures.length > MAX_LIST || !e.signatures.every(isDualSignature))
        return false;
    try {
        (0, verify_1.jcs)(e); // floats or other values the canonical form refuses
    }
    catch {
        return false;
    }
    return true;
}
function statementShapeOk(s) {
    return isObj(s) && exactKeys(s, ['witness', 'id', 'kind', 'seq', 'digest', 'at', 'signature']) &&
        s.witness === exports.IDENTITY_WITNESS_CONTEXT && typeof s.id === 'string' && RE_ID.test(s.id) &&
        (s.kind === 'first-seen' || s.kind === 'head') && isInt(s.seq, 1, MAX_ENTRIES) &&
        typeof s.digest === 'string' && RE_DIGEST.test(s.digest) && isTime(s.at) && isDualSignature(s.signature);
}
/** Generations of heir logs a checker follows before refusing (also stops logs that name each other in a loop). */
exports.MAX_HEIR_DEPTH = 8;
const ERRORS = ['SCHEMA', 'BAD_SIGNATURE', 'WRONG_SIGNER', 'BROKEN_CHAIN', 'FROZEN', 'ROLLBACK', 'WRONG_ID',
    'NOT_SILENT', 'NOT_LISTED', 'HEIR_LOG_REFUSED', 'PROTECTED'];
const MAX_HEIRS = 8;
const MAX_GUARDIANS = 4;
const MAX_SCOPE = 32;
/** Entry types signed by several keys: the main signer, then co-signers (spec B1). */
const MULTI_SIGNED = ['guardian-start', 'succeed', 'recover', 'stand-down'];
/** Refused while the identity is protected (spec §12.4): everything that hands over control or loosens. */
const PROTECT_BLOCKS = ['add-device', 'rotate', 'set-rules', 'set-heirs', 'set-guardian', 'set-alarm-keys', 'close',
    'guardian-start', 'succeed'];
const ALARM_KEY_CTX = new TextEncoder().encode(exports.ALARM_KEY_CONTEXT);
const ML_KEM_768_PUBLIC_BYTES = 1184;
/** Entry types a trusted person may veto. */
const TRUSTED_VETO = ['rotate', 'close', 'set-rules', 'set-heirs', 'set-guardian', 'guardian-start', 'succeed',
    'set-alarm-keys', 'stand-down'];
function cloneState(s) {
    return JSON.parse(JSON.stringify(s));
}
/** Is `keyId` a current device of the identity whose log is given (spec B3)? Returns its role, or a refusal. */
function heirDeviceAt(o, who, keyId, at) {
    const log = o.heirLogs && Object.prototype.hasOwnProperty.call(o.heirLogs, who) ? o.heirLogs[who] : undefined;
    const depth = o.heirDepth ?? 0;
    if (!log || depth >= exports.MAX_HEIR_DEPTH)
        return { ok: false };
    // The heir's own log may have passed to *their* heir by identity, so the same heir logs travel down with it.
    const r = replayIdentity({ entries: log.entries, statements: log.statements, now: o.now, expectedId: who, heirLogs: o.heirLogs, heirDepth: depth + 1 });
    if (!r.usable || !r.state || r.code === 'CLOSED')
        return { ok: false };
    const d = r.state.devices[keyId];
    if (!d || ms(d.since) > at || (d.until !== undefined && ms(d.until) <= at))
        return { ok: false };
    return { ok: true, role: d.role === 'heir' ? 'heir' : 'owner', key: d.key };
}
function restore(target, from) {
    for (const k of Object.keys(target))
        delete target[k];
    Object.assign(target, from);
}
const currentDevices = (s) => Object.keys(s.devices).filter((k) => s.devices[k].until === undefined);
/** Replays a log from its first entry and returns which keys count now (spec/identity-log.md section 6). */
function replayIdentity(o) {
    const now = o.now.getTime();
    const out = (code, extra = {}) => ({
        code,
        usable: !ERRORS.includes(code),
        ...extra,
    });
    const entries = o.entries;
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_ENTRIES)
        return out('SCHEMA', { detail: 'no entries', usable: false });
    if (!Array.isArray(o.statements) || o.statements.length > MAX_STATEMENTS)
        return out('SCHEMA', { detail: 'statements must be a list' });
    for (const e of entries)
        if (!entryShapeOk(e))
            return out('SCHEMA', { detail: `entry ${e?.seq ?? '?'} is malformed` });
    // 1. create
    const c = entries[0];
    if (c.seq !== 1 || c.type !== 'create')
        return out('SCHEMA', { detail: 'the first entry must be create' });
    const cb = c.body;
    if (!exactKeys(cb, ['devices', 'next_spare', 'witnesses', 'rules'], ['trusted']) || !Array.isArray(cb.devices) ||
        cb.devices.length < 1 || cb.devices.length > MAX_LIST || !cb.devices.every(isDualPublicKey) ||
        typeof cb.next_spare !== 'string' || !RE_KEYID.test(cb.next_spare) || !witnessesOk(cb.witnesses) || !rulesOk(cb.rules) ||
        (cb.trusted !== undefined && !trustedOk(cb.trusted))) {
        return out('SCHEMA', { detail: 'create body is malformed' });
    }
    const createIds = cb.devices.map(keyIdOf);
    if (new Set(createIds).size !== createIds.length || createIds.includes(cb.next_spare)) {
        return out('SCHEMA', { detail: 'create lists a key twice' });
    }
    const id = identityIdOf(c);
    if (o.expectedId !== undefined && o.expectedId !== id)
        return out('WRONG_ID', { id });
    const createMsg = unsignedBytes(c, 'signatures');
    const signedBy = c.signatures.map((s) => s.key);
    if (signedBy.length !== createIds.length || new Set(signedBy).size !== signedBy.length || !createIds.every((k) => signedBy.includes(k))) {
        return out('WRONG_SIGNER', { id, detail: 'create must be signed by every device it lists, and only by them' });
    }
    for (const s of c.signatures) {
        const pub = cb.devices[createIds.indexOf(s.key)];
        if (!dualVerify(s, createMsg, pub, LOG_CTX))
            return out('BAD_SIGNATURE', { id, detail: 'entry 1' });
    }
    const state = {
        id,
        devices: {},
        nextSpare: cb.next_spare,
        witnesses: cb.witnesses,
        rules: cb.rules,
        ...(cb.trusted ? { trusted: cb.trusted } : {}),
        lastActiveAt: c.made_at,
        guardians: [],
        settled: [],
        alarmKeys: [],
    };
    for (let i = 0; i < createIds.length; i++)
        state.devices[createIds[i]] = { key: cb.devices[i], since: c.made_at };
    const everUsed = new Set([...createIds, cb.next_spare]);
    // Statements for this identity, valid shape only (signatures are checked when counted).
    const stmts = o.statements.filter((s) => statementShapeOk(s) && s.id === id);
    /** First-seen time per §5.1, or undefined if fewer than threshold counting witnesses. Duplicity is excluded. */
    const seenTime = (seq, digest, witnesses, excluded) => {
        const times = [];
        for (const w of witnesses.members) {
            const wid = keyIdOf(w);
            if (excluded.includes(wid))
                continue;
            const mine = stmts.filter((s) => s.kind === 'first-seen' && s.seq === seq && s.signature.key === wid);
            const valid = mine.filter((s) => dualVerify(s.signature, unsignedBytes(s, 'signature'), w, WITNESS_CTX));
            if (new Set(valid.map((s) => s.digest)).size > 1)
                continue; // a two-faced witness counts for nobody
            const hit = valid.find((s) => s.digest === digest);
            if (hit && ms(hit.at) <= now + CLOCK_SKEW_MS)
                times.push(ms(hit.at));
        }
        if (times.length < witnesses.threshold)
            return undefined;
        times.sort((a, b) => a - b);
        return times[witnesses.threshold - 1];
    };
    /** True if threshold counting witnesses say, recently, that this entry is the newest (§5.3). */
    const freshHead = (seq, digest, witnesses, excluded, notBefore) => {
        let n = 0;
        for (const w of witnesses.members) {
            const wid = keyIdOf(w);
            if (excluded.includes(wid))
                continue;
            const ok = stmts.some((s) => s.kind === 'head' && s.seq === seq && s.digest === digest && s.signature.key === wid &&
                ms(s.at) >= notBefore && ms(s.at) <= now + CLOCK_SKEW_MS && now - ms(s.at) <= state.rules.head_fresh_s * 1000 &&
                dualVerify(s.signature, unsignedBytes(s, 'signature'), w, WITNESS_CTX));
            if (ok)
                n++;
        }
        return n >= witnesses.threshold;
    };
    const digests = [entryDigest(c)];
    // The silence clock starts when the identity was made: witness time if witnessed, else its own time.
    const createSeen = seenTime(1, digests[0], state.witnesses, []);
    if (createSeen !== undefined)
        state.lastActiveAt = iso(createSeen);
    /** Ends an active guardianship at `at` (the owner is back, an heir took over, recovery, or close). */
    const endGuardianship = (at) => { for (const g of state.guardians)
        if (g.until === undefined)
            g.until = iso(at); };
    const before = [cloneState(state)]; // state just before entry seq (index seq-1)
    let pending;
    let accepted = 1;
    let tailCode = 'OK';
    let tailDetail;
    for (let i = 1; i < entries.length; i++) {
        const e = entries[i];
        const seq = i + 1;
        const fail = (code, detail) => out(code, { id, detail: `entry ${seq}: ${detail}`, usable: false });
        if (e.seq !== seq)
            return fail('BROKEN_CHAIN', 'numbers must run 1, 2, 3 without gaps');
        if (e.id !== id)
            return fail('BROKEN_CHAIN', 'belongs to another identity');
        if (e.prev !== digests[i - 1])
            return fail('BROKEN_CHAIN', 'does not point to the entry before it');
        if (state.closedAt !== undefined)
            return fail('CLOSED', 'the identity was closed');
        if (e.type === 'create')
            return fail('SCHEMA', 'create can only be entry 1');
        const multi = MULTI_SIGNED.includes(e.type);
        if (!multi && e.signatures.length !== 1)
            return fail('WRONG_SIGNER', 'exactly one signature expected');
        const digest = entryDigest(e);
        const msg = unsignedBytes(e, 'signatures');
        const sig = e.signatures[0];
        const b = e.body;
        const cur = currentDevices(state);
        // Who may sign, the signer's public key, and the change it makes (applied now or after the wait).
        let signerPub;
        let wait = 0;
        let apply = () => { };
        let quietS; // silence this entry needs before it (guardian-start, succeed)
        let cosigners = []; // signers after the first, in order (spec B1)
        let claimHeir; // succeed by an identity: checked once its seen time is known (spec B3)
        let active = false; // signed by a current device or the spare: resets the silence clock
        /** Trusted people co-signing: their keys, in order, each in the current trusted list, at least the threshold. */
        const trustedCosigners = (list) => {
            if (!state.trusted)
                return 'there are no trusted people';
            if (!Array.isArray(list) || list.length < 1 || list.length > MAX_LIST || !list.every(isDualPublicKey))
                return 'trusted_keys';
            const ids = list.map(keyIdOf);
            if (new Set(ids).size !== ids.length || !ids.every((k) => state.trusted.members.includes(k)))
                return 'every trusted key must be in the trusted list, once';
            if (ids.length < state.trusted.threshold)
                return 'not enough trusted people';
            return ids.map((k, j) => ({ id: k, pub: list[j] }));
        };
        /** New keys for a takeover: fresh, unique, and not the new spare. */
        const freshKeys = (list, spare) => {
            if (!Array.isArray(list) || list.length < 1 || list.length > MAX_LIST || !list.every(isDualPublicKey))
                return undefined;
            if (typeof spare !== 'string' || !RE_KEYID.test(spare))
                return undefined;
            const ids = list.map(keyIdOf);
            if (new Set(ids).size !== ids.length || ids.some((k) => everUsed.has(k)) || ids.includes(spare) || everUsed.has(spare))
                return undefined;
            return ids;
        };
        if (e.type === 'veto') {
            if (!exactKeys(b, ['vetoes'], ['by']) || typeof b.vetoes !== 'string' || !RE_DIGEST.test(b.vetoes))
                return fail('SCHEMA', 'veto body');
            if (!pending || b.vetoes !== pending.digest)
                return fail('BROKEN_CHAIN', 'a veto must name the waiting entry just before it');
            if (b.by !== undefined) {
                if (!isDualPublicKey(b.by))
                    return fail('SCHEMA', 'veto by');
                const byId = keyIdOf(b.by);
                const isTrusted = !!state.trusted && state.trusted.members.includes(byId);
                let ok = isTrusted && TRUSTED_VETO.includes(pending.entry.type);
                if (!ok && pending.entry.type === 'succeed' && state.heirs) {
                    // An heir earlier in the list may veto a later heir's claim (spec B2).
                    const claimed = pending.entry.body.heir;
                    for (let h = 0; h < claimed && !ok; h++) {
                        const who = state.heirs.heirs[h].who;
                        if (who === byId)
                            ok = true;
                        else if (RE_ID.test(who)) {
                            const dev = heirDeviceAt(o, who, byId, now);
                            ok = dev.ok && (dev.role === 'owner' || state.heirs.heirs[h].line);
                        }
                    }
                }
                if (!ok)
                    return fail('WRONG_SIGNER', 'a trusted person may veto only rotate, close, set-rules, set-heirs, set-guardian, guardian-start or succeed; an earlier heir only a later heir\'s claim');
                signerPub = b.by;
            }
            else {
                if (!cur.includes(sig.key) || sig.key === pending.signer)
                    return fail('WRONG_SIGNER', 'veto must come from another current device');
                signerPub = state.devices[sig.key].key;
                active = true;
            }
        }
        else {
            if (pending) {
                // While an entry waits, only its veto may follow. Anything else must come after the wait ended, so the
                // waiting entry has taken effect by then (and its witness set, if it changed them, counts for this one).
                const snap = cloneState(state);
                const usedSnap = new Set(everUsed);
                pending.apply(pending.effectAt);
                const t = seenTime(seq, digest, state.witnesses, [sig.key, ...e.signatures.slice(1).map((x) => x.key)]);
                if (t === undefined) {
                    if (i === entries.length - 1) {
                        restore(state, snap);
                        everUsed.clear();
                        usedSnap.forEach((k) => everUsed.add(k));
                        tailCode = 'NOT_WITNESSED';
                        tailDetail = `entry ${seq}: not enough witnesses yet`;
                        break;
                    }
                    return fail('NOT_WITNESSED', 'not enough witnesses');
                }
                if (t < pending.effectAt) {
                    // protect (spec §12.4) cancels whatever is waiting, like a veto; nothing else may come before the wait ends.
                    if (e.type !== 'protect')
                        return fail('BROKEN_CHAIN', 'only a veto or protect may follow an entry that is still waiting');
                    restore(state, snap);
                    everUsed.clear();
                    usedSnap.forEach((k) => everUsed.add(k));
                }
                pending = undefined;
            }
            if (state.protectedAt !== undefined && PROTECT_BLOCKS.includes(e.type)) {
                return fail('PROTECTED', `${e.type} is refused while the identity is protected (since ${state.protectedAt})`);
            }
            const curNow = currentDevices(state);
            if (e.type === 'add-device') {
                if (!exactKeys(b, ['device']) || !isDualPublicKey(b.device))
                    return fail('SCHEMA', 'add-device body');
                const nid = keyIdOf(b.device);
                if (everUsed.has(nid))
                    return fail('SCHEMA', 'a key can be added only once; use a new key');
                if (curNow.length >= MAX_LIST)
                    return fail('SCHEMA', 'too many devices');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = state.rules.add_device_wait_s;
                const dev = b.device;
                apply = (at) => { state.devices[nid] = { key: dev, since: iso(at) }; everUsed.add(nid); };
            }
            else if (e.type === 'remove-device') {
                if (!exactKeys(b, ['device']) || typeof b.device !== 'string' || !RE_KEYID.test(b.device))
                    return fail('SCHEMA', 'remove-device body');
                if (!curNow.includes(b.device))
                    return fail('SCHEMA', 'that device is not on the list');
                if (curNow.length === 1)
                    return fail('SCHEMA', 'cannot remove the last device');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = sig.key === b.device ? 0 : state.rules.remove_other_wait_s;
                const gone = b.device;
                apply = (at) => { state.devices[gone].until = iso(at); };
            }
            else if (e.type === 'rotate') {
                if (!exactKeys(b, ['spare', 'devices', 'next_spare']) || !isDualPublicKey(b.spare) || !Array.isArray(b.devices) ||
                    b.devices.length < 1 || b.devices.length > MAX_LIST || !b.devices.every(isDualPublicKey) ||
                    typeof b.next_spare !== 'string' || !RE_KEYID.test(b.next_spare))
                    return fail('SCHEMA', 'rotate body');
                const spareId = keyIdOf(b.spare);
                if (spareId !== state.nextSpare)
                    return fail('WRONG_SIGNER', 'that is not the recorded spare');
                if (sig.key !== spareId)
                    return fail('WRONG_SIGNER', 'rotate must be signed by the spare');
                const newIds = b.devices.map(keyIdOf);
                if (new Set(newIds).size !== newIds.length || newIds.some((k) => everUsed.has(k)) || newIds.includes(b.next_spare) ||
                    everUsed.has(b.next_spare))
                    return fail('SCHEMA', 'rotate must bring fresh keys and a fresh spare');
                signerPub = b.spare;
                wait = state.rules.rotate_wait_s;
                const devs = b.devices;
                const ns = b.next_spare;
                apply = (at) => {
                    for (const k of currentDevices(state))
                        state.devices[k].until = iso(at);
                    newIds.forEach((k, j) => { state.devices[k] = { key: devs[j], since: iso(at) }; everUsed.add(k); });
                    state.nextSpare = ns;
                    everUsed.add(ns);
                };
            }
            else if (e.type === 'close') {
                if (!exactKeys(b, []))
                    return fail('SCHEMA', 'close body must be empty');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = state.rules.close_wait_s;
                apply = (at) => {
                    state.closedAt = iso(at);
                    for (const k of currentDevices(state))
                        state.devices[k].until = iso(at);
                };
            }
            else if (e.type === 'set-rules') {
                const ks = Object.keys(b);
                if (ks.length < 1 || !exactKeys(b, [], ['witnesses', 'rules', 'trusted']) ||
                    (b.witnesses !== undefined && !witnessesOk(b.witnesses)) || (b.rules !== undefined && !rulesOk(b.rules)) ||
                    (b.trusted !== undefined && !trustedOk(b.trusted)))
                    return fail('SCHEMA', 'set-rules body');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = state.rules.set_rules_wait_s; // the rules in force before this entry decide its own wait
                const nb = b;
                apply = () => {
                    if (nb.witnesses)
                        state.witnesses = nb.witnesses;
                    if (nb.rules)
                        state.rules = nb.rules;
                    if (nb.trusted)
                        state.trusted = nb.trusted;
                };
            }
            else if (e.type === 'check-in') {
                if (!exactKeys(b, []))
                    return fail('SCHEMA', 'check-in body must be empty');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
            }
            else if (e.type === 'set-heirs') {
                if (!heirsOk(b))
                    return fail('SCHEMA', 'set-heirs body');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = state.rules.set_rules_wait_s; // as set-rules: the rules in force before it decide its wait
                const nb = b;
                apply = () => { if (nb.heirs.length)
                    state.heirs = nb;
                else
                    delete state.heirs; };
            }
            else if (e.type === 'set-guardian') {
                if (!guardianSettingOk(b))
                    return fail('SCHEMA', 'set-guardian body');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                signerPub = state.devices[sig.key].key;
                wait = state.rules.set_rules_wait_s;
                const nb = b;
                apply = () => { if (nb.guardians.length)
                    state.guardianSetting = nb;
                else
                    delete state.guardianSetting; };
            }
            else if (e.type === 'guardian-start') {
                if (!exactKeys(b, ['guardian', 'trusted_keys']) || !isDualPublicKey(b.guardian))
                    return fail('SCHEMA', 'guardian-start body');
                const gs = state.guardianSetting;
                const gid = keyIdOf(b.guardian);
                if (!gs || !gs.guardians.includes(gid))
                    return fail('NOT_LISTED', 'not a named guardian');
                if (state.guardians.some((g) => g.until === undefined))
                    return fail('SCHEMA', 'a guardian is already active');
                const co = trustedCosigners(b.trusted_keys);
                if (typeof co === 'string')
                    return fail(state.trusted ? 'WRONG_SIGNER' : 'NOT_LISTED', co);
                if (sig.key !== gid)
                    return fail('WRONG_SIGNER', 'the guardian signs first');
                signerPub = b.guardian;
                cosigners = co;
                wait = gs.wait_s;
                quietS = gs.quiet_s;
                const gkey = b.guardian;
                const scope = gs.scope;
                apply = (at) => { state.guardians.push({ keyId: gid, key: gkey, since: iso(at), scope }); };
            }
            else if (e.type === 'succeed') {
                if (!exactKeys(b, ['heir', 'claimant', 'heir_keys', 'next_spare', 'trusted_keys'], ['professional_key', 'death_record']) ||
                    !isDualPublicKey(b.claimant) || (b.death_record !== undefined && (typeof b.death_record !== 'string' || !RE_DIGEST.test(b.death_record))) ||
                    (b.professional_key !== undefined && !isDualPublicKey(b.professional_key)))
                    return fail('SCHEMA', 'succeed body');
                const hs = state.heirs;
                if (!hs || !isInt(b.heir, 0, hs.heirs.length - 1))
                    return fail('NOT_LISTED', 'not a named heir');
                const heir = hs.heirs[b.heir];
                const cid = keyIdOf(b.claimant);
                if (RE_KEYID.test(heir.who)) {
                    if (cid !== heir.who)
                        return fail('NOT_LISTED', 'the claimant is not the named heir');
                }
                else
                    claimHeir = heir;
                const newIds = freshKeys(b.heir_keys, b.next_spare);
                if (!newIds)
                    return fail('SCHEMA', 'succeed must bring fresh keys and a fresh spare');
                const co = trustedCosigners(b.trusted_keys);
                if (typeof co === 'string')
                    return fail(state.trusted ? 'WRONG_SIGNER' : 'NOT_LISTED', co);
                const prof = hs.professional;
                if (b.professional_key !== undefined) {
                    if (!prof || keyIdOf(b.professional_key) !== prof.key)
                        return fail('NOT_LISTED', 'that is not the named professional');
                    co.push({ id: prof.key, pub: b.professional_key });
                }
                else if (prof?.required)
                    return fail('WRONG_SIGNER', 'the named professional must co-sign');
                if (sig.key !== cid)
                    return fail('WRONG_SIGNER', 'the heir signs first');
                signerPub = b.claimant;
                cosigners = co;
                wait = hs.wait_s;
                quietS = hs.quiet_s + b.heir * hs.claim_window_s; // later heirs simply wait longer (spec B2.5)
                const devs = b.heir_keys;
                const ns = b.next_spare;
                apply = (at) => {
                    for (const k of currentDevices(state))
                        state.devices[k].until = iso(at);
                    newIds.forEach((k, j) => { state.devices[k] = { key: devs[j], since: iso(at), role: 'heir' }; everUsed.add(k); });
                    state.nextSpare = ns;
                    everUsed.add(ns);
                    endGuardianship(at);
                    delete state.heirs;
                    delete state.guardianSetting;
                    state.succeededAt = iso(at);
                };
            }
            else if (e.type === 'recover') {
                if (!exactKeys(b, ['devices', 'next_spare', 'trusted_keys'], ['settles']) ||
                    (b.settles !== undefined && (typeof b.settles !== 'string' || !RE_DIGEST.test(b.settles))))
                    return fail('SCHEMA', 'recover body');
                const newIds = freshKeys(b.devices, b.next_spare);
                if (!newIds)
                    return fail('SCHEMA', 'recover must bring fresh keys and a fresh spare');
                const co = trustedCosigners(b.trusted_keys);
                if (typeof co === 'string')
                    return fail(state.trusted ? 'WRONG_SIGNER' : 'NOT_LISTED', co);
                if (sig.key !== co[0].id)
                    return fail('WRONG_SIGNER', 'recover is signed by the trusted people, in the order listed');
                signerPub = co[0].pub;
                cosigners = co.slice(1);
                wait = state.rules.recover_wait_s;
                const devs = b.devices;
                const ns = b.next_spare;
                const settles = b.settles;
                apply = (at) => {
                    for (const k of currentDevices(state))
                        state.devices[k].until = iso(at);
                    newIds.forEach((k, j) => { state.devices[k] = { key: devs[j], since: iso(at) }; everUsed.add(k); });
                    state.nextSpare = ns;
                    everUsed.add(ns);
                    endGuardianship(at);
                    if (settles)
                        state.settled.push(settles);
                };
            }
            else if (e.type === 'set-alarm-keys') {
                if (!exactKeys(b, ['keys']) || !Array.isArray(b.keys) || b.keys.length > MAX_LIST)
                    return fail('SCHEMA', 'set-alarm-keys body');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'must be signed by a current device');
                const keys = [];
                for (const k of b.keys) {
                    if (!isObj(k) || !exactKeys(k, ['trusted_key', 'ml_kem_768', 'proof']) || !isDualPublicKey(k.trusted_key) ||
                        typeof k.ml_kem_768 !== 'string' || !isDualSignature(k.proof))
                        return fail('SCHEMA', 'set-alarm-keys item');
                    if (!b64uLen(k.ml_kem_768, ML_KEM_768_PUBLIC_BYTES))
                        return fail('SCHEMA', 'an alarm key must be an ML-KEM-768 public key');
                    const tid = keyIdOf(k.trusted_key);
                    if (!state.trusted || !state.trusted.members.includes(tid))
                        return fail('NOT_LISTED', 'an alarm key must belong to a trusted person');
                    if (keys.some((x) => x.trusted === tid))
                        return fail('SCHEMA', 'one alarm key per trusted person');
                    // The trusted person signs their own alarm key for this identity, so an alarm cannot be redirected.
                    if (k.proof.key !== tid || !dualVerify(k.proof, alarmKeyProofBytes(id, k.ml_kem_768), k.trusted_key, ALARM_KEY_CTX)) {
                        return fail('BAD_SIGNATURE', 'the trusted person\'s proof for their alarm key does not verify');
                    }
                    keys.push({ trusted: tid, ml_kem_768: k.ml_kem_768 });
                }
                signerPub = state.devices[sig.key].key;
                wait = state.rules.set_rules_wait_s; // as set-rules: who hears an alarm is as sensitive as the rules
                apply = () => { state.alarmKeys = keys; };
            }
            else if (e.type === 'protect') {
                if (!exactKeys(b, ['by']) || !isDualPublicKey(b.by))
                    return fail('SCHEMA', 'protect body');
                const byId = keyIdOf(b.by);
                if (!state.trusted || !state.trusted.members.includes(byId))
                    return fail('NOT_LISTED', 'only a trusted person may protect');
                if (sig.key !== byId)
                    return fail('WRONG_SIGNER', 'protect is signed by the trusted person it names');
                signerPub = b.by;
                apply = (at) => { if (state.protectedAt === undefined) {
                    state.protectedAt = iso(at);
                    state.protectedBy = byId;
                } };
            }
            else if (e.type === 'stand-down') {
                if (!exactKeys(b, ['trusted_keys']))
                    return fail('SCHEMA', 'stand-down body');
                if (state.protectedAt === undefined)
                    return fail('SCHEMA', 'the identity is not protected');
                if (!curNow.includes(sig.key))
                    return fail('WRONG_SIGNER', 'a current device signs first');
                const co = trustedCosigners(b.trusted_keys);
                if (typeof co === 'string')
                    return fail(state.trusted ? 'WRONG_SIGNER' : 'NOT_LISTED', co);
                signerPub = state.devices[sig.key].key;
                cosigners = co;
                wait = exports.STAND_DOWN_WAIT_S;
                active = true;
                apply = () => { delete state.protectedAt; delete state.protectedBy; };
            }
            else {
                return fail('SCHEMA', 'unknown entry type');
            }
            if (['add-device', 'remove-device', 'rotate', 'close', 'set-rules', 'check-in', 'set-heirs', 'set-guardian'].includes(e.type))
                active = true;
        }
        if (!signerPub || sig.key !== keyIdOf(signerPub))
            return fail('WRONG_SIGNER', 'signature names another key');
        if (!dualVerify(sig, msg, signerPub, LOG_CTX))
            return fail('BAD_SIGNATURE', 'signature does not verify');
        if (multi) {
            if (e.signatures.length !== 1 + cosigners.length)
                return fail('WRONG_SIGNER', 'wrong number of signatures');
            // One person, one signature: a guardian, heir or professional who is also a trusted person counts once only.
            if (new Set([sig.key, ...cosigners.map((x) => x.id)]).size !== 1 + cosigners.length)
                return fail('WRONG_SIGNER', 'the same key cannot sign twice');
            for (let j = 0; j < cosigners.length; j++) {
                const cs = e.signatures[j + 1];
                if (cs.key !== cosigners[j].id)
                    return fail('WRONG_SIGNER', 'co-signatures must follow the order of the keys given');
                if (!dualVerify(cs, msg, cosigners[j].pub, LOG_CTX))
                    return fail('BAD_SIGNATURE', 'a co-signature does not verify');
            }
        }
        const signers = [sig.key, ...cosigners.map((x) => x.id)];
        // Witnesses in force for this entry; no signer ever counts as a witness for its own entry (fork 6).
        const witnesses = state.witnesses;
        const t = seenTime(seq, digest, witnesses, signers);
        if (t === undefined) {
            if (i === entries.length - 1) {
                tailCode = 'NOT_WITNESSED';
                tailDetail = `entry ${seq}: not enough witnesses yet`;
                break;
            }
            return fail('NOT_WITNESSED', 'not enough witnesses');
        }
        if (quietS !== undefined && t - ms(state.lastActiveAt) < quietS * 1000) {
            return fail('NOT_SILENT', `needs ${quietS} s of silence since the last entry signed by a device (${state.lastActiveAt})`);
        }
        if (claimHeir) {
            const dev = heirDeviceAt(o, claimHeir.who, sig.key, t);
            if (!dev.ok)
                return fail('HEIR_LOG_REFUSED', 'the claimant is not a current device of the named heir\'s identity');
            if (dev.role === 'heir' && !claimHeir.line)
                return fail('NOT_LISTED', 'this heir\'s line may not claim in their place');
        }
        before.push(cloneState(state));
        digests.push(digest);
        accepted = seq;
        if (active) {
            state.lastActiveAt = iso(t); // any entry signed by a device or the spare resets the silence clock
            endGuardianship(t); // and the owner being back ends a guardianship, with no wait (fork 3)
        }
        if (e.type === 'veto') {
            if (t < pending.effectAt) {
                pending = undefined; // the waiting entry is void; it stays in the log and changes nothing
            }
            else {
                pending.apply(pending.effectAt); // too late: the wait had already ended
                pending = undefined;
            }
            continue;
        }
        if (wait === 0) {
            apply(t);
        }
        else {
            pending = { entry: e, digest, signer: sig.key, signers, effectAt: t + wait * 1000, apply, witnesses };
        }
    }
    let pendingInfo;
    if (pending) {
        const lastSeq = pending.entry.seq;
        if (lastSeq === accepted && freshHead(lastSeq, pending.digest, pending.witnesses, pending.signers, pending.effectAt)) {
            pending.apply(pending.effectAt);
        }
        else {
            pendingInfo = { seq: pending.entry.seq, type: pending.entry.type, effect_at: iso(pending.effectAt) };
            if (tailCode === 'OK')
                tailCode = 'PENDING';
        }
    }
    // 2. Conflicts learned from other copies (fork 3, layer 3): two validly signed entries with one number.
    for (const x of o.otherEntries ?? []) {
        if (!entryShapeOk(x) || x.seq < 2 || x.seq > accepted || x.id !== id)
            continue;
        const xd = entryDigest(x);
        if (xd === digests[x.seq - 1] || x.prev !== digests[x.seq - 2])
            continue;
        if (state.settled.includes(digests[x.seq - 1]))
            continue; // a recover settled this fork in favour of our version
        const st = before[x.seq - 1];
        const s = x.signatures[0];
        const pub = st.devices[s.key] && st.devices[s.key].until === undefined ? st.devices[s.key].key
            : x.type === 'rotate' && isObj(x.body) && isDualPublicKey(x.body.spare) && keyIdOf(x.body.spare) === st.nextSpare ? x.body.spare
                : undefined;
        if (pub && x.signatures.length === 1 && dualVerify(s, unsignedBytes(x, 'signatures'), pub, LOG_CTX)) {
            o.memory?.set(id, { seq: accepted, digest: digests[accepted - 1], frozen: true });
            return out('FROZEN', { id, detail: `two signed versions of entry ${x.seq}` });
        }
    }
    // 3. Checker memory (fork 3, layer 1).
    if (o.memory) {
        let m = o.memory.get(id);
        // A recover that has taken effect and names one of our entries settles a freeze this checker remembered (B2.6).
        if (m && state.settled.some((d) => digests.includes(d))) {
            const at = digests.indexOf(state.settled.find((d) => digests.includes(d)));
            if (m.frozen || (m.seq > at && digests[m.seq - 1] !== m.digest))
                m = undefined;
        }
        if (m?.frozen)
            return out('FROZEN', { id, detail: 'this checker has seen two versions of this log' });
        if (m) {
            if (m.seq > accepted)
                return out('ROLLBACK', { id, detail: `this checker has already seen entry ${m.seq}` });
            if (digests[m.seq - 1] !== m.digest) {
                o.memory.set(id, { ...m, frozen: true });
                return out('FROZEN', { id, detail: `entry ${m.seq} differs from the one this checker saw before` });
            }
        }
        if (!m || accepted > m.seq)
            o.memory.set(id, { seq: accepted, digest: digests[accepted - 1] });
    }
    const head = { seq: accepted, digest: digests[accepted - 1] };
    if (state.closedAt !== undefined)
        return out('CLOSED', { id, state, head, detail: `closed at ${state.closedAt}` });
    return out(tailCode, { id, state, head, pending: pendingInfo, detail: tailDetail });
}
// ── Link to approval receipts (spec section 7) ──────────────────────────────────────────────────────────────────
/** The authority string a receipt uses for a device key of an identity: "at1c-id:<hex>#k:<hex>". */
const identityAuthority = (id, keyId) => `${id}#${keyId}`;
exports.identityAuthority = identityAuthority;
/**
 * Turns a replayed log into pinned key records a Gate or verifyReceiptV3 can use, one per device ever listed, each
 * valid only while that device was on the list. Merge them with any other pinned keys. A frozen or refused log gives
 * nothing, so its receipts fail as UNKNOWN_AUTHORITY.
 */
function identityPinnedKeys(r) {
    const out = {};
    if (!r.usable || !r.state || !r.id)
        return out;
    for (const [k, d] of Object.entries(r.state.devices)) {
        out[(0, exports.identityAuthority)(r.id, k)] = {
            alg: 'ML-DSA-65',
            public_key: d.key.ml_dsa_65,
            valid_from: d.since,
            valid_until: d.until ?? FAR_FUTURE,
            revoked: false,
        };
    }
    return out;
}
/** Each device's role (spec B1): 'owner' for the owner's own devices, 'heir' for devices added by succeed. */
function identityRoles(r) {
    const out = {};
    if (!r.usable || !r.state || !r.id)
        return out;
    for (const [k, d] of Object.entries(r.state.devices))
        out[(0, exports.identityAuthority)(r.id, k)] = d.role === 'heir' ? 'heir' : 'owner';
    return out;
}
/** Device keys with both halves, for a ModeGate (approval-mode records need both signatures). */
function identityDualKeys(r) {
    const out = {};
    if (!r.usable || !r.state || !r.id)
        return out;
    for (const [k, d] of Object.entries(r.state.devices)) {
        out[(0, exports.identityAuthority)(r.id, k)] = {
            alg: 'ML-DSA-65',
            public_key: d.key.ml_dsa_65,
            slh_dsa_sha2_192s: d.key.slh_dsa_sha2_192s,
            valid_from: d.since,
            valid_until: d.until ?? FAR_FUTURE,
            revoked: false,
        };
    }
    return out;
}
function identityGuardians(r) {
    const out = {};
    if (!r.usable || !r.state || !r.id)
        return out;
    for (const g of r.state.guardians) {
        const a = (0, exports.identityAuthority)(r.id, g.keyId);
        // The same guardian may have served more than once; the newest guardianship decides.
        if (out[a] && ms(out[a].key.valid_from) > ms(g.since))
            continue;
        out[a] = {
            key: {
                alg: 'ML-DSA-65',
                public_key: g.key.ml_dsa_65,
                slh_dsa_sha2_192s: g.key.slh_dsa_sha2_192s,
                valid_from: g.since,
                valid_until: g.until ?? FAR_FUTURE,
                revoked: false,
            },
            scope: g.scope,
        };
    }
    return out;
}
/** Is the identity in protective mode (spec §12.4)? */
function identityProtected(r) {
    return !!(r.usable && r.state && r.state.protectedAt !== undefined);
}
/** The trusted people's alarm keys for sealing duress notes (spec §12.3), only for people still on the trusted list. */
function identityAlarmKeys(r) {
    if (!r.usable || !r.state || !r.state.trusted)
        return [];
    const members = r.state.trusted.members;
    return r.state.alarmKeys.filter((k) => members.includes(k.trusted));
}
/** For a ModeGate's `paused` option (spec §12.4): while the identity is protected, every authority of it (devices,
 *  past and present, and guardians), so its standing and everyday records are paused. Empty when not protected. */
function identityPausedAuthorities(r) {
    const out = new Set();
    if (!identityProtected(r) || !r.id)
        return out;
    for (const k of Object.keys(r.state.devices))
        out.add((0, exports.identityAuthority)(r.id, k));
    for (const g of r.state.guardians)
        out.add((0, exports.identityAuthority)(r.id, g.keyId));
    return out;
}
//# sourceMappingURL=identityLog.js.map