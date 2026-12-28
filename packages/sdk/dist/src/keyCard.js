"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_CARD_DAYS = exports.DEFAULT_CARD_DAYS = exports.KEY_CARD_PURPOSES = exports.KEY_CARD_ACCEPT_CONTEXT = exports.KEY_CARD_CONTEXT = void 0;
exports.cardKeyId = cardKeyId;
exports.buildKeyCard = buildKeyCard;
exports.verifyKeyCard = verifyKeyCard;
// AT1C key cards, format 1 (spec/key-card.md). One human has one home key (a dual key, kept at home and rarely used)
// and a separate everyday key for each use: Royalty, Keys of Life, approving agents. A card says "this everyday key
// is also mine, for this purpose". Two signatures, both required:
//   - the HOME key signs the card (ML-DSA-65 AND SLH-DSA-SHA2-192s), so nobody else can hand out cards in its name;
//   - the EVERYDAY key signs it back, so nobody can claim a key that belongs to another human.
// Each uses its own label, so a card can never pass as a receipt, a log entry or a mode record. A card gives no
// authority over any action: receipts and gates work as before.
const crypto_1 = require("crypto");
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const verify_1 = require("./verify");
const identityLog_1 = require("./identityLog");
exports.KEY_CARD_CONTEXT = 'AT1C/key-card/v1';
exports.KEY_CARD_ACCEPT_CONTEXT = 'AT1C/key-card-accept/v1';
/** Fixed list, no free text: a card must not be able to carry a hidden message. */
exports.KEY_CARD_PURPOSES = ['keys-of-life', 'royalty', 'agent-approval'];
exports.DEFAULT_CARD_DAYS = 730;
exports.MAX_CARD_DAYS = 3653;
const DAY_MS = 86400000;
const SKEW_MS = 300000;
const RE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RE_CARD_KEY = /^m:[0-9a-f]{64}$/;
const ACCEPT = new TextEncoder().encode(exports.KEY_CARD_ACCEPT_CONTEXT);
const HOME = new TextEncoder().encode(exports.KEY_CARD_CONTEXT);
const bytes = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const text = (u) => Buffer.from(u).toString('base64url');
const iso = (n) => new Date(n).toISOString().replace(/\.\d{3}Z$/, 'Z');
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const keys = (o, want) => (0, verify_1.jcs)(Object.keys(o).sort()) === (0, verify_1.jcs)([...want].sort());
const isB64 = (s, n) => typeof s === 'string' && /^[A-Za-z0-9_-]+$/.test(s) && bytes(s).length === n && text(bytes(s)) === s;
const isTime = (t) => typeof t === 'string' && RE_TIME.test(t) && !Number.isNaN(Date.parse(t)) && iso(Date.parse(t)) === t;
const isPurpose = (p) => exports.KEY_CARD_PURPOSES.includes(p);
/** ID of an everyday key: "m:" + sha256 of the raw ML-DSA-65 public key. "k:" is kept for dual keys. */
function cardKeyId(publicKey) {
    if (!isB64(publicKey, 1952))
        throw new Error('not an ML-DSA-65 public key');
    return 'm:' + (0, crypto_1.createHash)('sha256').update(bytes(publicKey)).digest('hex');
}
/** What both keys sign: the whole card without its signatures. The home key is inside, so an acceptance cannot be moved to another home. */
function message(card) {
    const { signatures: _drop, ...rest } = card;
    return new TextEncoder().encode((0, verify_1.jcs)(rest));
}
/** Makes a card. Needs both secrets, so it runs only on the human's own device. */
function buildKeyCard(o) {
    const days = o.days ?? exports.DEFAULT_CARD_DAYS;
    if (!isPurpose(o.purpose))
        throw new Error('unknown card purpose');
    if (!Number.isInteger(days) || days < 1 || days > exports.MAX_CARD_DAYS)
        throw new Error(`a card lasts 1 to ${exports.MAX_CARD_DAYS} days`);
    const start = Math.floor(o.now.getTime() / 1000) * 1000;
    const body = {
        card: exports.KEY_CARD_CONTEXT,
        home: o.home.public,
        key: { alg: 'ML-DSA-65', public_key: text(o.key.publicKey) },
        purpose: o.purpose,
        made_at: iso(start),
        ends_at: iso(start + days * DAY_MS),
        ...(o.replaces === undefined ? {} : { replaces: o.replaces }),
    };
    const m = message(body);
    const made = { ...body, signatures: { home: (0, identityLog_1.dualSign)(m, o.home, HOME), key: text(ml_dsa_js_1.ml_dsa65.sign(m, o.key.secretKey, { context: ACCEPT })) } };
    if (!shapeOk(made))
        throw new Error('this card would not be valid');
    if (!signaturesOk(made))
        throw new Error('the keys given do not match their public halves');
    return made;
}
function shapeOk(c) {
    try {
        if (!isObj(c) || !keys(c, ['card', 'home', 'key', 'purpose', 'made_at', 'ends_at', 'signatures', ...('replaces' in c ? ['replaces'] : [])]))
            return false;
        if (c.card !== exports.KEY_CARD_CONTEXT || !(0, identityLog_1.isDualPublicKey)(c.home) || !isPurpose(c.purpose))
            return false;
        if (!isObj(c.key) || !keys(c.key, ['alg', 'public_key']) || c.key.alg !== 'ML-DSA-65' || !isB64(c.key.public_key, 1952))
            return false;
        // The home key stays at home: it can never be handed out as an everyday key.
        if (c.key.public_key === c.home.ml_dsa_65)
            return false;
        if (!isTime(c.made_at) || !isTime(c.ends_at))
            return false;
        const life = Date.parse(c.ends_at) - Date.parse(c.made_at);
        if (life <= 0 || life > exports.MAX_CARD_DAYS * DAY_MS)
            return false;
        if ('replaces' in c && (typeof c.replaces !== 'string' || !RE_CARD_KEY.test(c.replaces) || c.replaces === cardKeyId(c.key.public_key)))
            return false;
        return isObj(c.signatures) && keys(c.signatures, ['home', 'key']) && isObj(c.signatures.home) && isB64(c.signatures.key, 3309);
    }
    catch {
        return false;
    }
}
function signaturesOk(c) {
    try {
        const m = message(c);
        return ml_dsa_js_1.ml_dsa65.verify(bytes(c.signatures.key), m, bytes(c.key.public_key), { context: ACCEPT }) && (0, identityLog_1.dualVerify)(c.signatures.home, m, c.home, HOME);
    }
    catch {
        return false;
    }
}
/** Checks a card. Never throws. `ok` means: whoever holds this home key also held this everyday key and meant it for this purpose. */
function verifyKeyCard(card, o) {
    const no = (code, ids = {}) => ({ ok: false, code, ...ids });
    const now = o.now instanceof Date ? o.now.getTime() : NaN;
    if (Number.isNaN(now) || !isPurpose(o.purpose) || !shapeOk(card))
        return no('SCHEMA');
    const home = (0, identityLog_1.keyIdOf)(card.home), key = cardKeyId(card.key.public_key);
    if (o.home !== undefined && o.home !== home)
        return no('WRONG_HOME');
    if (card.purpose !== o.purpose)
        return no('WRONG_PURPOSE');
    if (!signaturesOk(card))
        return no('BAD_SIGNATURE');
    const ids = { home, key };
    if (Date.parse(card.made_at) > now + SKEW_MS)
        return no('NOT_YET', ids);
    if (Date.parse(card.ends_at) <= now)
        return no('ENDED', ids);
    // A replaced key never comes back, even after the newer card has ended.
    for (const other of o.others ?? []) {
        if (shapeOk(other) && other.replaces === key && other.purpose === card.purpose && (0, identityLog_1.keyIdOf)(other.home) === home && signaturesOk(other))
            return no('REPLACED', ids);
    }
    return { ok: true, code: 'OK', ...ids };
}
//# sourceMappingURL=keyCard.js.map