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
exports.ModeGate = exports.ModeStateDir = exports.DUAL_ALGS = exports.GATE_POLICY_CONTEXT = exports.MANDATE_CANCEL_CONTEXT = exports.MANDATE_CONTEXT = void 0;
exports.newRecordId = newRecordId;
exports.modeRecordShapeOk = modeRecordShapeOk;
exports.cancelShapeOk = cancelShapeOk;
exports.policyShapeOk = policyShapeOk;
exports.scopeItemOk = scopeItemOk;
exports.renderModeRecord = renderModeRecord;
exports.makeModeRecord = makeModeRecord;
exports.makeCancel = makeCancel;
exports.makeGatePolicy = makeGatePolicy;
exports.checkModeRecord = checkModeRecord;
exports.checkCancel = checkCancel;
exports.checkGatePolicy = checkGatePolicy;
exports.policyLoosens = policyLoosens;
exports.inGuardianScope = inGuardianScope;
exports.withPartnerKey = withPartnerKey;
// AT1C approval modes, format 1 (spec/approval-modes.md). A human sets limits once in a signed mode record
// (standing, everyday or never); a gate then runs matching actions without asking, checks every action against the
// signed limits and keeps the count itself. Anything outside the limits goes back to "ask every time" (a receipt).
//
// Mode records, cancels and the gate's policy are signed by a DUAL key (ML-DSA-65 + SLH-DSA-SHA2-192s): both halves
// must verify (AND, never OR). Each kind has its own signing label, so none can pass as another or as a receipt.
// An invalid record is ignored, never half-used: a broken record can only lead to "ask".
const crypto_1 = require("crypto");
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const slh_dsa_js_1 = require("@noble/post-quantum/slh-dsa.js");
const verify_1 = require("./verify");
exports.MANDATE_CONTEXT = 'AT1C/mandate/v1';
exports.MANDATE_CANCEL_CONTEXT = 'AT1C/mandate-cancel/v1';
exports.GATE_POLICY_CONTEXT = 'AT1C/gate-policy/v1';
exports.DUAL_ALGS = ['ML-DSA-65', 'SLH-DSA-SHA2-192s'];
// ── Small helpers ───────────────────────────────────────────────────────────────────────────────────────────────
const RE_MDT = /^mdt_[0-9A-HJKMNP-TV-Z]{26}$/;
const RE_HASH = /^sha256:[0-9a-f]{64}$/;
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RE_B64U = /^[A-Za-z0-9_-]+$/;
const RE_NONCE = /^[A-Za-z0-9_-]{43}$/;
const RE_FIELD = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const CATEGORIES = ['everyday', 'money', 'personal_data', 'higher'];
const PERIOD_S = { day: 86400, week: 604800, month: 2592000 };
const DAY_S = 86400;
const CAP_HIGHER_S = 90 * DAY_S; // money, personal data, higher (owner, 10 Dec Q4)
const CAP_LOW_S = 365 * DAY_S; // everyday and never
const MAX_RESOURCES = 64;
const MAX_TYPES = 256;
const MIN_LOOSEN_WAIT_S = 3600;
const DEFAULT_LOOSEN_WAIT_S = 86400;
const MAX_AMOUNT = Number.MAX_SAFE_INTEGER;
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
const isTime = (t) => typeof t === 'string' && RE_TIME.test(t) && !Number.isNaN(ms(t));
const isInt = (n, lo, hi) => Number.isInteger(n) && n >= lo && n <= hi;
const b64uLen = (s, n) => typeof s === 'string' && RE_B64U.test(s) && b64u(s).length === n && enc(b64u(s)) === s;
const nonEmpty = (s, max = 512) => typeof s === 'string' && s.length > 0 && s.length <= max;
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
/** Plain-name rule (receipt.md 2.3): no login and no query string in signed plain text. */
function plainName(s) {
    if (!nonEmpty(s))
        return false;
    if (/[\u0000-\u001f\u007f]/.test(s))
        return false;
    if (s.includes('?'))
        return false;
    if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/]*@/.test(s))
        return false;
    return true;
}
const unsignedBytes = (o) => {
    const copy = { ...o };
    delete copy.signature;
    return new TextEncoder().encode((0, verify_1.jcs)(copy));
};
const isSig = (s) => isObj(s) && exactKeys(s, ['ml_dsa_65', 'slh_dsa_sha2_192s']) && b64uLen(s.ml_dsa_65, 3309) && b64uLen(s.slh_dsa_sha2_192s, 16224);
const algsOk = (a) => Array.isArray(a) && a.length === 2 && a[0] === exports.DUAL_ALGS[0] && a[1] === exports.DUAL_ALGS[1];
function dualSignRecord(unsigned, signer, context) {
    const msg = unsignedBytes(unsigned);
    const ctx = new TextEncoder().encode(context);
    return {
        ml_dsa_65: enc(ml_dsa_js_1.ml_dsa65.sign(msg, signer.ml_dsa_65, { context: ctx })),
        slh_dsa_sha2_192s: enc(slh_dsa_js_1.slh_dsa_sha2_192s.sign(msg, signer.slh_dsa_sha2_192s, { context: ctx })),
    };
}
/** Checks the signer is a pinned dual key valid at `now`, then BOTH signature halves. Never throws. */
function checkDualSignature(rec, context, pinned, now) {
    try {
        if (!own(pinned, rec.authority))
            return 'UNKNOWN_AUTHORITY';
        const k = pinned[rec.authority];
        if (!isObj(k) || k.alg !== 'ML-DSA-65' || k.revoked !== false || !isTime(k.valid_from) || !isTime(k.valid_until))
            return 'KEY_NOT_VALID';
        const t = now.getTime();
        if (!(ms(k.valid_from) <= t && t < ms(k.valid_until)))
            return 'KEY_NOT_VALID';
        if (!b64uLen(k.public_key, 1952))
            return 'KEY_NOT_VALID';
        if (!b64uLen(k.slh_dsa_sha2_192s, 48))
            return 'NOT_DUAL_KEY';
        const msg = unsignedBytes(rec);
        const ctx = new TextEncoder().encode(context);
        if (!ml_dsa_js_1.ml_dsa65.verify(b64u(rec.signature.ml_dsa_65), msg, b64u(k.public_key), { context: ctx }))
            return 'BAD_SIGNATURE';
        if (!slh_dsa_js_1.slh_dsa_sha2_192s.verify(b64u(rec.signature.slh_dsa_sha2_192s), msg, b64u(k.slh_dsa_sha2_192s), { context: ctx }))
            return 'BAD_SIGNATURE';
        return 'OK';
    }
    catch {
        return 'BAD_SIGNATURE';
    }
}
// ── Ids ─────────────────────────────────────────────────────────────────────────────────────────────────────────
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
/** `mdt_` + ULID, its time part rounded down to whole seconds (as receipt ids). */
function newRecordId(now = new Date(), rand = crypto_1.randomBytes) {
    let t = Math.floor(now.getTime() / 1000) * 1000;
    let time = '';
    for (let i = 0; i < 10; i++) {
        time = CROCKFORD[t % 32] + time;
        t = Math.floor(t / 32);
    }
    const r = rand(10);
    let bits = 0n;
    for (const b of r)
        bits = (bits << 8n) | BigInt(b);
    let rnd = '';
    for (let i = 0; i < 16; i++) {
        rnd = CROCKFORD[Number(bits & 31n)] + rnd;
        bits >>= 5n;
    }
    return 'mdt_' + time + rnd;
}
// ── Shape checks ────────────────────────────────────────────────────────────────────────────────────────────────
/** Shape of a mode record (spec section 2). Signatures are not checked here. */
function modeRecordShapeOk(r) {
    if (!isObj(r))
        return false;
    const base = ['record', 'record_id', 'mode', 'issued_at', 'expires_at', 'audience', 'agent_id', 'action', 'display_digest', 'authority', 'algs', 'nonce', 'signature'];
    if (!exactKeys(r, base, ['limits']))
        return false;
    if (r.record !== exports.MANDATE_CONTEXT || typeof r.record_id !== 'string' || !RE_MDT.test(r.record_id))
        return false;
    if (r.mode !== 'standing' && r.mode !== 'everyday' && r.mode !== 'never')
        return false;
    if (!isTime(r.issued_at) || !isTime(r.expires_at) || !(ms(r.expires_at) > ms(r.issued_at)))
        return false;
    if (!plainName(r.audience) || !nonEmpty(r.agent_id) || !nonEmpty(r.authority))
        return false;
    if (!isObj(r.action) || !exactKeys(r.action, ['type', 'resources']) || !nonEmpty(r.action.type))
        return false;
    const res = r.action.resources;
    if (!Array.isArray(res) || res.length < 1 || res.length > MAX_RESOURCES || !res.every(plainName))
        return false;
    for (let i = 1; i < res.length; i++)
        if (!(res[i - 1] < res[i]))
            return false; // sorted, unique
    if (typeof r.display_digest !== 'string' || !RE_HASH.test(r.display_digest))
        return false;
    if (!algsOk(r.algs) || typeof r.nonce !== 'string' || !RE_NONCE.test(r.nonce) || !isSig(r.signature))
        return false;
    if (r.mode === 'standing') {
        if (!own(r, 'limits'))
            return false;
        const l = r.limits;
        if (!isObj(l) || !exactKeys(l, ['period', 'count_per_period'], ['per_action_max', 'per_period_max']))
            return false;
        if (l.period !== 'day' && l.period !== 'week' && l.period !== 'month')
            return false;
        if (!isInt(l.count_per_period, 1, 1000000))
            return false;
        const hasA = own(l, 'per_action_max'), hasP = own(l, 'per_period_max');
        if (hasA !== hasP)
            return false; // both amount caps, or neither (no amount field)
        if (hasA && (!isInt(l.per_action_max, 1, MAX_AMOUNT) || !isInt(l.per_period_max, 1, MAX_AMOUNT)))
            return false;
    }
    else if (own(r, 'limits')) {
        return false;
    }
    return true;
}
function cancelShapeOk(c) {
    return isObj(c) && exactKeys(c, ['record', 'cancels', 'audience', 'issued_at', 'authority', 'algs', 'nonce', 'signature']) &&
        c.record === exports.MANDATE_CANCEL_CONTEXT && typeof c.cancels === 'string' && RE_MDT.test(c.cancels) && plainName(c.audience) &&
        isTime(c.issued_at) && nonEmpty(c.authority) && algsOk(c.algs) && typeof c.nonce === 'string' && RE_NONCE.test(c.nonce) && isSig(c.signature);
}
function policyShapeOk(p) {
    if (!isObj(p))
        return false;
    if (!exactKeys(p, ['record', 'audience', 'seq', 'issued_at', 'categories', 'amount_fields', 'loosen_wait_s', 'authority', 'algs', 'signature']))
        return false;
    if (p.record !== exports.GATE_POLICY_CONTEXT || !plainName(p.audience) || !isInt(p.seq, 1, 1000000000) || !isTime(p.issued_at))
        return false;
    if (!isInt(p.loosen_wait_s, MIN_LOOSEN_WAIT_S, 315360000) || !nonEmpty(p.authority) || !algsOk(p.algs) || !isSig(p.signature))
        return false;
    if (!isObj(p.categories) || Object.keys(p.categories).length > MAX_TYPES)
        return false;
    for (const [t, c] of Object.entries(p.categories))
        if (!nonEmpty(t) || !CATEGORIES.includes(c))
            return false;
    if (!isObj(p.amount_fields) || Object.keys(p.amount_fields).length > MAX_TYPES)
        return false;
    for (const [t, f] of Object.entries(p.amount_fields))
        if (!nonEmpty(t) || typeof f !== 'string' || !RE_FIELD.test(f))
            return false;
    return true;
}
/** Shape of one guardian scope item (identity log batch 2, spec B2.3): an action, exact resources and, optionally,
 *  caps shaped like a standing record's limits. */
function scopeItemOk(x) {
    if (!isObj(x) || !exactKeys(x, ['type', 'resources'], ['limits']) || !nonEmpty(x.type))
        return false;
    const res = x.resources;
    if (!Array.isArray(res) || res.length < 1 || res.length > MAX_RESOURCES || !res.every(plainName))
        return false;
    for (let i = 1; i < res.length; i++)
        if (!(res[i - 1] < res[i]))
            return false;
    if (own(x, 'limits')) {
        const l = x.limits;
        if (!isObj(l) || !exactKeys(l, ['period', 'count_per_period'], ['per_action_max', 'per_period_max']))
            return false;
        if (l.period !== 'day' && l.period !== 'week' && l.period !== 'month')
            return false;
        if (!isInt(l.count_per_period, 1, 1000000))
            return false;
        const hasA = own(l, 'per_action_max'), hasP = own(l, 'per_period_max');
        if (hasA !== hasP)
            return false;
        if (hasA && (!isInt(l.per_action_max, 1, MAX_AMOUNT) || !isInt(l.per_period_max, 1, MAX_AMOUNT)))
            return false;
    }
    return true;
}
// ── Building and signing (the human's side) ─────────────────────────────────────────────────────────────────────
const unitText = (n, field) => (field ? `${n} (${field})` : String(n));
/** The fixed-form text the human is shown, built only from the record's own fields (spec section 7). Never agent text.
 *  Pass the gate's policy to show which action types are everyday there and the amount field's unit. */
function renderModeRecord(r, policy) {
    const lines = [];
    const word = r.mode === 'standing' ? 'STANDING APPROVAL' : r.mode === 'everyday' ? 'EVERYDAY APPROVAL' : 'NEVER (block)';
    lines.push(`AT1C ${word}`);
    lines.push(`For gate:  ${JSON.stringify(r.audience)}`);
    lines.push(`Agent:     ${JSON.stringify(r.agent_id)}`);
    lines.push(`Action:    ${JSON.stringify(r.action.type)}`);
    lines.push(`On:        ${r.action.resources.map((x) => JSON.stringify(x)).join(', ')}`);
    if (r.mode === 'standing' && r.limits) {
        const f = policy?.amount_fields[r.action.type];
        const per = r.limits.period === 'day' ? '24 hours' : r.limits.period === 'week' ? '7 days' : '30 days';
        if (r.limits.per_action_max !== undefined)
            lines.push(`Up to:     ${unitText(r.limits.per_action_max, f)} each time`);
        if (r.limits.per_period_max !== undefined)
            lines.push(`At most:   ${unitText(r.limits.per_period_max, f)} in any ${per}`);
        lines.push(`Count:     at most ${r.limits.count_per_period} times in any ${per}`);
    }
    if (r.mode === 'everyday' && policy) {
        const ed = Object.keys(policy.categories).filter((t) => policy.categories[t] === 'everyday').sort();
        lines.push(`Everyday at this gate now: ${ed.length ? ed.map((x) => JSON.stringify(x)).join(', ') : '(none)'}`);
    }
    lines.push(`From:      ${r.issued_at}`);
    lines.push(`Ends:      ${r.expires_at}  (then back to "ask every time")`);
    if (r.mode === 'never')
        lines.push('The gate refuses this without asking, even with a one-off approval, until you cancel the block.');
    else
        lines.push('You can cancel at any time; a cancel takes effect at once.');
    return lines.join('\n');
}
const lifetimeCap = (mode, category) => mode === 'standing' && category !== 'everyday' ? CAP_HIGHER_S : CAP_LOW_S;
/** Builds and dual-signs a mode record. Refuses a record the gate would ignore (too long, malformed). `category` is
 *  the gate's category for the action type; without it a standing record is held to the strict 90-day cap. */
function makeModeRecord(o) {
    const rand = o.rand ?? crypto_1.randomBytes;
    const issued = Math.floor(o.issued_at.getTime() / 1000) * 1000;
    const expires = Math.floor(o.expires_at.getTime() / 1000) * 1000;
    const category = o.category ?? (o.policy ? (o.policy.categories[o.type] ?? 'higher') : 'higher');
    if (o.mode === 'everyday' && category !== 'everyday')
        throw new Error(`"${o.type}" is not an everyday action at this gate`);
    if ((expires - issued) / 1000 > lifetimeCap(o.mode, category))
        throw new Error('end date is past the longest life allowed for this record');
    const base = {
        record: exports.MANDATE_CONTEXT,
        record_id: newRecordId(new Date(issued), rand),
        mode: o.mode,
        issued_at: iso(issued),
        expires_at: iso(expires),
        audience: o.audience,
        agent_id: o.agent_id,
        action: { type: o.type, resources: [...new Set(o.resources)].sort() },
    };
    if (o.mode === 'standing')
        base.limits = o.limits;
    const display = renderModeRecord(base, o.policy);
    const unsigned = {
        ...base,
        display_digest: 'sha256:' + sha256hex(display),
        authority: o.signer.authority,
        algs: [...exports.DUAL_ALGS],
        nonce: enc(rand(32)),
    };
    const record = { ...unsigned, signature: dualSignRecord(unsigned, o.signer, exports.MANDATE_CONTEXT) };
    if (!modeRecordShapeOk(record))
        throw new Error('mode record is malformed (check limits, resources and names)');
    return { record, display };
}
function makeCancel(o) {
    const rand = o.rand ?? crypto_1.randomBytes;
    const unsigned = {
        record: exports.MANDATE_CANCEL_CONTEXT, cancels: o.cancels, audience: o.audience, issued_at: iso(Math.floor(o.at.getTime() / 1000) * 1000),
        authority: o.signer.authority, algs: [...exports.DUAL_ALGS], nonce: enc(rand(32)),
    };
    const c = { ...unsigned, signature: dualSignRecord(unsigned, o.signer, exports.MANDATE_CANCEL_CONTEXT) };
    if (!cancelShapeOk(c))
        throw new Error('cancel record is malformed');
    return c;
}
function makeGatePolicy(o) {
    const unsigned = {
        record: exports.GATE_POLICY_CONTEXT, audience: o.audience, seq: o.seq, issued_at: iso(Math.floor(o.at.getTime() / 1000) * 1000),
        categories: o.categories, amount_fields: o.amount_fields ?? {}, loosen_wait_s: o.loosen_wait_s ?? DEFAULT_LOOSEN_WAIT_S,
        authority: o.signer.authority, algs: [...exports.DUAL_ALGS],
    };
    const p = { ...unsigned, signature: dualSignRecord(unsigned, o.signer, exports.GATE_POLICY_CONTEXT) };
    if (!policyShapeOk(p))
        throw new Error('gate policy is malformed');
    return p;
}
// ── Checking (the gate's side) ──────────────────────────────────────────────────────────────────────────────────
/** Checks a mode record for this gate at `now`. `category` is the gate's category for its action type (policy in
 *  force), used for the lifetime cap. Cancellation is checked by the caller (ModeGate). */
function checkModeRecord(r, o) {
    if (!modeRecordShapeOk(r))
        return 'SCHEMA';
    const sig = checkDualSignature(r, exports.MANDATE_CONTEXT, o.pinned, o.now);
    if (sig !== 'OK')
        return sig;
    if (r.audience !== o.audience)
        return 'AUDIENCE_MISMATCH';
    if ((ms(r.expires_at) - ms(r.issued_at)) / 1000 > lifetimeCap(r.mode, o.category))
        return 'TOO_LONG';
    const t = o.now.getTime();
    if (t < ms(r.issued_at))
        return 'NOT_YET_VALID';
    if (t >= ms(r.expires_at))
        return 'EXPIRED';
    return 'OK';
}
function checkCancel(c, o) {
    if (!cancelShapeOk(c))
        return 'SCHEMA';
    const sig = checkDualSignature(c, exports.MANDATE_CANCEL_CONTEXT, o.pinned, o.now);
    if (sig !== 'OK')
        return sig;
    if (c.audience !== o.audience)
        return 'AUDIENCE_MISMATCH';
    return 'OK';
}
function checkGatePolicy(p, o) {
    if (!policyShapeOk(p))
        return 'SCHEMA';
    const sig = checkDualSignature(p, exports.GATE_POLICY_CONTEXT, o.pinned, o.now);
    if (sig !== 'OK')
        return sig;
    if (p.audience !== o.audience)
        return 'AUDIENCE_MISMATCH';
    return 'OK';
}
const policyDigest = (p) => 'sha256:' + sha256hex((0, verify_1.jcs)(p));
/** True if `next` widens anything compared with `cur` (spec section 4): a type becomes everyday that was not; an amount
 *  field is removed or renamed; the loosening wait gets shorter. Anything else is tightening. */
function policyLoosens(cur, next) {
    for (const [t, c] of Object.entries(next.categories))
        if (c === 'everyday' && cur.categories[t] !== 'everyday')
            return true;
    for (const [t, f] of Object.entries(cur.amount_fields))
        if (next.amount_fields[t] !== f)
            return true;
    if (next.loosen_wait_s < cur.loosen_wait_s)
        return true;
    return false;
}
/** Durable state for one gate: policy in force, add-only cancelled ids, per-record tallies. Single host only. */
class ModeStateDir {
    constructor(dir) {
        this.dir = dir;
        fs.mkdirSync(path.join(dir, 'tally'), { recursive: true, mode: 0o700 });
    }
    file(name) { return path.join(this.dir, name); }
    readJson(name, fallback) {
        const f = this.file(name);
        if (!fs.existsSync(f))
            return fallback;
        return JSON.parse(fs.readFileSync(f, 'utf8')); // a corrupt file throws: the gate fails closed
    }
    writeJson(name, v) {
        const f = this.file(name);
        const tmp = f + '.tmp-' + process.pid;
        fs.writeFileSync(tmp, JSON.stringify(v), { mode: 0o600 });
        fs.renameSync(tmp, f); // atomic replace
    }
    /** Runs fn while holding the gate's lock (a directory made with mkdir, which is atomic). */
    withLock(fn) {
        const lock = this.file('.lock');
        const until = Date.now() + 5000;
        for (;;) {
            try {
                fs.mkdirSync(lock);
                break;
            }
            catch (e) {
                if (!e || e.code !== 'EEXIST')
                    throw e;
                if (Date.now() > until)
                    throw new Error('gate state is locked (another run, or a stale .lock directory)');
                const w = Date.now() + 20;
                while (Date.now() < w) { /* short wait */ }
            }
        }
        try {
            return fn();
        }
        finally {
            fs.rmdirSync(lock);
        }
    }
}
exports.ModeStateDir = ModeStateDir;
/** Is a guardian's standing record inside their scope (spec B4)? Same type, resources a subset, caps no larger,
 *  same period. */
function inGuardianScope(r, scope) {
    if (r.mode !== 'standing' || !r.limits)
        return false;
    const l = r.limits;
    return scope.some((it) => {
        if (it.type !== r.action.type || !r.action.resources.every((x) => it.resources.includes(x)))
            return false;
        if (!it.limits)
            return true;
        const c = it.limits;
        if (l.period !== c.period || l.count_per_period > c.count_per_period)
            return false;
        if (c.per_action_max === undefined)
            return true;
        return l.per_action_max !== undefined && l.per_period_max !== undefined &&
            l.per_action_max <= c.per_action_max && l.per_period_max <= c.per_period_max;
    });
}
const GUARDIAN_CAP_S = 90 * 86400;
/** The approval-modes side of a gate (spec section 3). Holds only public keys. */
class ModeGate {
    constructor(o) {
        this.o = o;
        if (typeof o?.audience !== 'string' || o.audience.length === 0)
            throw new Error('ModeGate: `audience` is required');
        if (typeof o.records !== 'function')
            throw new Error('ModeGate: `records` is required (a function returning mode records)');
        this.state = new ModeStateDir(o.stateDir);
    }
    now() { return (this.o.now ?? (() => new Date()))(); }
    guardianList() {
        if (!this.o.guardians)
            return {};
        const g = this.o.guardians();
        if (!isObj(g))
            throw new Error('guardians() must return an object');
        return g;
    }
    /** Checks a record signed by the owner (pinned) or by a guardian, with the guardian rules (spec B4). */
    checkRecord(r, now, category, guardians) {
        const ctx = { audience: this.o.audience, now, category };
        if (own(this.o.pinned, r.authority) || !own(guardians, r.authority)) {
            const code = checkModeRecord(r, { ...ctx, pinned: this.o.pinned });
            // A block outlives the key that made it (an ending never widens): a "never" record made while its key was
            // valid keeps blocking after that key ends (device removed, owner succeeded by an heir), until cancelled.
            if (code === 'KEY_NOT_VALID' && r.mode === 'never' && own(this.o.pinned, r.authority)) {
                const k = this.o.pinned[r.authority];
                if (isObj(k) && isTime(k.valid_from) && isTime(k.valid_until) && k.revoked === false &&
                    ms(r.issued_at) >= ms(k.valid_from) && ms(r.issued_at) < ms(k.valid_until)) {
                    return checkModeRecord(r, { ...ctx, pinned: { [r.authority]: { ...k, valid_until: '9999-12-31T23:59:59Z' } } });
                }
            }
            return code;
        }
        const g = guardians[r.authority];
        if (!isObj(g) || !isObj(g.key) || !isTime(g.key.valid_from) || !isTime(g.key.valid_until))
            return 'KEY_NOT_VALID';
        const from = ms(g.key.valid_from), until = ms(g.key.valid_until);
        const issued = ms(r.issued_at);
        if (issued < from || issued >= until)
            return 'KEY_NOT_VALID'; // made outside the guardianship
        if (r.mode === 'never') {
            // A block made during the guardianship stays until someone cancels it.
            return checkModeRecord(r, { ...ctx, pinned: { [r.authority]: { ...g.key, valid_until: '9999-12-31T23:59:59Z' } } });
        }
        if (r.mode !== 'standing' || !Array.isArray(g.scope) || !inGuardianScope(r, g.scope))
            return 'OUT_OF_SCOPE';
        if (ms(r.expires_at) - issued > GUARDIAN_CAP_S * 1000)
            return 'TOO_LONG';
        return checkModeRecord(r, { ...ctx, pinned: { [r.authority]: g.key } }); // ends when the guardianship ends
    }
    /** Offers a signed gate policy (spec section 4). The first policy is accepted as is (set-up). After that:
     *  an older seq is refused (rollback); tightening takes effect at once; loosening waits loosen_wait_s of the
     *  policy in force, from when this gate first saw it; a type ever marked money or personal_data can never become
     *  everyday here. Returns what happened. Throws only on state errors. */
    offerPolicy(p) {
        const now = this.now();
        const code = checkGatePolicy(p, { audience: this.o.audience, pinned: this.o.pinned, now });
        if (code !== 'OK')
            return code;
        const pol = p;
        return this.state.withLock(() => {
            const st = this.state.readJson('policy-state.json', null);
            const higher = (q) => Object.keys(q.categories).filter((t) => q.categories[t] === 'money' || q.categories[t] === 'personal_data');
            if (!st) {
                this.state.writeJson('policy-state.json', { current: pol, ever_higher_risk: [...new Set(higher(pol))].sort() });
                return 'ACCEPTED';
            }
            const settled = this.settle(st, now);
            if (pol.seq < settled.current.seq)
                return 'ROLLBACK';
            if (pol.seq === settled.current.seq)
                return policyDigest(pol) === policyDigest(settled.current) ? 'SAME' : 'CONFLICT';
            if (settled.pending && pol.seq === settled.pending.policy.seq) {
                return policyDigest(pol) === policyDigest(settled.pending.policy) ? 'PENDING' : 'CONFLICT';
            }
            if (settled.pending && pol.seq < settled.pending.policy.seq)
                return 'ROLLBACK';
            for (const t of settled.ever_higher_risk)
                if (pol.categories[t] === 'everyday')
                    return 'FLOOR';
            const ever = [...new Set([...settled.ever_higher_risk, ...higher(pol)])].sort();
            if (policyLoosens(settled.current, pol)) {
                this.state.writeJson('policy-state.json', { current: settled.current, pending: { policy: pol, seen_at: iso(now.getTime()) }, ever_higher_risk: ever });
                return 'PENDING';
            }
            // Tightening replaces the policy in force at once and drops any waiting loosening (it was based on the old one).
            this.state.writeJson('policy-state.json', { current: pol, ever_higher_risk: ever });
            return 'ACCEPTED';
        });
    }
    /** A waiting loosening takes effect once its wait (from the policy in force) has passed by this gate's clock. */
    settle(st, now) {
        if (st.pending && now.getTime() >= ms(st.pending.seen_at) + st.current.loosen_wait_s * 1000) {
            const next = { current: st.pending.policy, ever_higher_risk: st.ever_higher_risk };
            this.state.writeJson('policy-state.json', next);
            return next;
        }
        return st;
    }
    /** The policy in force now (after settling a loosening whose wait has passed). Throws if none was ever accepted. */
    policyInForce() {
        return this.state.withLock(() => {
            const st = this.state.readJson('policy-state.json', null);
            if (!st)
                throw new Error('no gate policy accepted yet (offerPolicy first)');
            return this.settle(st, this.now()).current;
        });
    }
    /** Category of an action type under the policy in force. Not listed → 'higher' (strictest). */
    categoryOf(type) {
        const p = this.policyInForce();
        return own(p.categories, type) ? p.categories[type] : 'higher';
    }
    /** Add-only list of cancelled record ids (spec section 8): signed cancels and operator revocations are folded in,
     *  and nothing ever leaves it. */
    cancelledIds(now) {
        const have = new Set(this.state.readJson('cancelled.json', []));
        const before = have.size;
        const pinned = {};
        for (const [a, g] of Object.entries(this.guardianList()))
            if (isObj(g))
                pinned[a] = g.key; // active guardians may cancel
        Object.assign(pinned, this.o.pinned); // the owner's keys win
        for (const c of this.o.cancels ? this.o.cancels() : []) {
            if (checkCancel(c, { audience: this.o.audience, pinned, now }) === 'OK')
                have.add(c.cancels);
        }
        if (this.o.revoked) {
            const r = this.o.revoked();
            if (!(r instanceof Set))
                throw new Error('revoked() must return a Set');
            for (const id of r)
                if (typeof id === 'string' && RE_MDT.test(id))
                    have.add(id);
        }
        if (have.size !== before)
            this.state.writeJson('cancelled.json', [...have].sort());
        return have;
    }
    /** True if a valid NEVER record blocks this action. Used by the receipt path too: a "never" beats a one-off
     *  approval (spec section 3). Throws on state errors (the caller fails closed). */
    isBlocked(a) {
        return this.state.withLock(() => {
            const now = this.now();
            const cat = this.categoryOfLocked(a.type, now);
            const cancelled = this.cancelledIds(now);
            const guardians = this.guardianList();
            for (const r of this.o.records()) {
                if (!modeRecordShapeOk(r) || r.mode !== 'never')
                    continue;
                if (!this.matches(r, a) || cancelled.has(r.record_id))
                    continue;
                if (this.checkRecord(r, now, cat, guardians) === 'OK')
                    return r.record_id;
            }
            return null;
        });
    }
    categoryOfLocked(type, now) {
        const st = this.state.readJson('policy-state.json', null);
        if (!st)
            throw new Error('no gate policy accepted yet (offerPolicy first)');
        const p = this.settle(st, now).current;
        return own(p.categories, type) ? p.categories[type] : 'higher';
    }
    matches(r, a) {
        return r.agent_id === a.agent_id && r.action.type === a.type && r.action.resources.includes(a.resource);
    }
    /** Decides a request that came WITHOUT a receipt (spec section 3), and for a RUN records it in the tally first
     *  (check and record are one step under the gate's lock; a run that then fails still counts). */
    decide(a, payload) {
        try {
            return this.state.withLock(() => this.decideLocked(a, payload));
        }
        catch (e) {
            return { result: 'GATE_ERROR', detail: String(e && e.message ? e.message : e) };
        }
    }
    decideLocked(a, payload) {
        const now = this.now();
        const st = this.state.readJson('policy-state.json', null);
        if (!st)
            throw new Error('no gate policy accepted yet (offerPolicy first)');
        const policy = this.settle(st, now).current;
        const category = own(policy.categories, a.type) ? policy.categories[a.type] : 'higher';
        const cancelled = this.cancelledIds(now);
        const guardians = this.guardianList();
        const all = this.o.records();
        if (!Array.isArray(all))
            throw new Error('records() must return an array');
        const usable = [];
        let sawSameAgentType = false, sawEnded = false;
        for (const r of all) {
            if (!modeRecordShapeOk(r) || r.agent_id !== a.agent_id || r.action.type !== a.type)
                continue;
            if (r.audience !== this.o.audience)
                continue;
            const code = cancelled.has(r.record_id) ? 'CANCELLED' : this.checkRecord(r, now, category, guardians);
            if (code === 'EXPIRED' || code === 'CANCELLED') {
                if (r.action.resources.includes(a.resource))
                    sawEnded = true;
                continue;
            }
            if (code !== 'OK')
                continue;
            sawSameAgentType = true;
            if (r.action.resources.includes(a.resource))
                usable.push(r);
        }
        // 1. Never wins.
        const never = usable.find((r) => r.mode === 'never');
        if (never)
            return { result: 'NEVER', record_id: never.record_id, category };
        // 2. Protective mode: records from a paused identity do not run (spec §12.4).
        const pausedSet = this.o.paused ? this.o.paused() : new Set();
        if (!(pausedSet instanceof Set))
            throw new Error('paused() must return a Set');
        const pausedHit = usable.some((r) => r.mode !== 'never' && pausedSet.has(r.authority));
        for (let i = usable.length - 1; i >= 0; i--)
            if (usable[i].mode !== 'never' && pausedSet.has(usable[i].authority))
                usable.splice(i, 1);
        // 3. Everyday.
        const everyday = usable.filter((r) => r.mode === 'everyday');
        if (everyday.length && category === 'everyday') {
            const r = everyday.sort((x, y) => (x.record_id < y.record_id ? -1 : 1))[0];
            this.addTally(r.record_id, { at: iso(now.getTime()) });
            return { result: 'RUN_EVERYDAY', record_id: r.record_id, category };
        }
        // 4. Standing, within every cap.
        const standing = usable.filter((r) => r.mode === 'standing').sort((x, y) => (x.record_id < y.record_id ? -1 : 1));
        let reason = null;
        if (standing.length) {
            const field = own(policy.amount_fields, a.type) ? policy.amount_fields[a.type] : undefined;
            for (const r of standing) {
                const l = r.limits;
                let amount;
                if (l.per_action_max !== undefined) {
                    const v = field !== undefined && isObj(payload) && own(payload, field) ? payload[field] : undefined;
                    if (!isInt(v, 0, MAX_AMOUNT)) {
                        reason = reason ?? 'AMOUNT_UNREADABLE';
                        continue;
                    }
                    amount = v;
                }
                const since = now.getTime() - PERIOD_S[l.period] * 1000;
                const recent = this.readTally(r.record_id).filter((e) => ms(e.at) > since);
                if (amount !== undefined && amount > l.per_action_max) {
                    reason = 'OVER_ACTION_CAP';
                    continue;
                }
                if (amount !== undefined && recent.reduce((s, e) => s + (e.amount ?? 0), 0) + amount > l.per_period_max) {
                    reason = 'OVER_PERIOD_CAP';
                    continue;
                }
                if (recent.length + 1 > l.count_per_period) {
                    reason = 'OVER_COUNT';
                    continue;
                }
                this.addTally(r.record_id, amount === undefined ? { at: iso(now.getTime()) } : { at: iso(now.getTime()), amount });
                return { result: 'RUN_STANDING', record_id: r.record_id, category, ...(amount === undefined ? {} : { amount }) };
            }
        }
        // 5. Ask, with one reason.
        if (!reason) {
            if (pausedHit)
                reason = 'PROTECTED';
            else if (everyday.length && category !== 'everyday')
                reason = 'NOT_EVERYDAY';
            else if (sawEnded && !usable.length)
                reason = 'RECORD_ENDED';
            else if (sawSameAgentType && !usable.length)
                reason = 'NEW_RESOURCE';
            else
                reason = 'NO_RECORD';
        }
        return { result: 'ASK', reason, category };
    }
    tallyFile(id) {
        if (!RE_MDT.test(id))
            throw new Error('bad record id');
        return path.join('tally', id + '.json');
    }
    readTally(id) {
        const t = this.state.readJson(this.tallyFile(id), []);
        if (!Array.isArray(t))
            throw new Error('tally must be an array');
        return t;
    }
    addTally(id, e) {
        const now = this.now().getTime();
        const keep = this.readTally(id).filter((x) => ms(x.at) > now - PERIOD_S.month * 1000); // longest period is 30 days
        keep.push(e);
        this.state.writeJson(this.tallyFile(id), keep);
    }
    /** Decide, then run `fn` with the payload re-parsed from its canonical form (what was checked is what runs).
     *  `fn` never runs unless the decision is RUN_STANDING or RUN_EVERYDAY. */
    async run(a, payload, fn) {
        let canonical;
        try {
            canonical = (0, verify_1.jcs)(payload);
        }
        catch {
            return { status: 'refused', decision: { result: 'GATE_ERROR', detail: 'payload is not plain data' } };
        }
        const d = this.decide(a, JSON.parse(canonical));
        if (d.result !== 'RUN_STANDING' && d.result !== 'RUN_EVERYDAY')
            return { status: 'refused', decision: d };
        return { status: 'executed', decision: d, result: await fn(JSON.parse(canonical)) };
    }
}
exports.ModeGate = ModeGate;
/** A pinned dual key record from a keys.md record and an SLH-DSA-SHA2-192s public key (base64url, 48 bytes). */
function withPartnerKey(k, slhPublicKey) {
    if (!b64uLen(slhPublicKey, 48))
        throw new Error('SLH-DSA-SHA2-192s public key must be 48 bytes, base64url');
    return { ...k, slh_dsa_sha2_192s: slhPublicKey };
}
//# sourceMappingURL=approvalModes.js.map