// The AT1C helper, step 3: it can hold a real key, brought in with import-key.cjs. It runs as its own system user and holds the key, so no
// program of the human's, and no agent, can read it. See README.md here for what it does and does not do yet.
//
// systemd makes the counter (a socket only the enrolled human's user may open) and hands it over as file descriptor 3.
// One JSON object per line in, one per line out. No command gives out the key.
//
// The deposit box: agents drop requests into /srv/at1c/box. They can put things in but cannot list or read it. The
// helper takes each request out, writes it in its own words, and signs only after the human types the code. The
// signed answer goes to /srv/at1c/answers under the name the agent chose for its request.
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const crypto = require('node:crypto')
const sdk = require('./sdk/dist/src/keyFile.js')
const { LocalKeyApprover } = require('./sdk/dist/src/approver.js')
const chip = require('./chip.cjs')
const { bigMerge } = require('./big.cjs')
const { WORDS } = require('./sdk/dist/src/wordlist.js')
const { jcs } = require('./sdk/dist/src/verify.js')
const fromSdk = (m) => require(require.resolve(m, { paths: [path.join(__dirname, 'sdk')] }))
const { ml_dsa65 } = fromSdk('@noble/post-quantum/ml-dsa.js')
const { slh_dsa_sha2_192s } = fromSdk('@noble/post-quantum/slh-dsa.js')

const STATE = process.env.STATE_DIRECTORY
if (!STATE || process.env.LISTEN_FDS !== '1') { console.error('This is started by systemd, not by hand.'); process.exit(2) }
const PRACTICE_FILE = path.join(STATE, 'practice-key.json')
const REAL_FILE = path.join(STATE, 'key.json') // a real key, brought in with import-key.cjs
const RING_FILE = path.join(STATE, 'ring.json') // extra keys, locked with the same six words (add-key)
const CHIP_DIR = path.join(STATE, 'chip') // the two chip locks and the locked copy (chip.cjs)
const CHIP_TRIES = 3 // wrong codes in a row before the six words are needed again; the chip keeps its own count too
let chipWrong = 0
const FILE = () => (fs.existsSync(REAL_FILE) ? REAL_FILE : PRACTICE_FILE)
const BOX = process.env.AT1C_BOX || '/srv/at1c/box'
const ANSWERS = process.env.AT1C_ANSWERS || '/srv/at1c/answers'
const PRACTICE = 'practice#1'
const AUTHORITY_RE = /^did:web:[a-z0-9.-]+#[a-z0-9-]{1,40}$/
const GATE = 'at1c-practice-gate'
const MAX_LINE = 64 * 1024 // a merge request lists every changed file
const MAX_REQUEST = 2048
const QUIET_MS = 30 * 1000 // for a caller that knocks and says nothing; people are never waited on here

let key // the opened key, or undefined
let ring = [] // extra keys while open: { name, alg, label, seed (Buffer) }

// ── The ring of extra keys. Locked like the key file: scrypt of the six words, AES-256-GCM. ─────────────────────
const RING_LABEL = 'AT1C/key-ring/v1'
const RING_KDF = { name: 'scrypt', n: 131072, r: 8, p: 1 }
const tidy = (p) => p.normalize('NFKC').toLowerCase().trim().split(/\s+/).join(' ')
const ringKey = (phrase, salt) => crypto.scryptSync(Buffer.from(tidy(phrase), 'utf8'), salt, 32, { N: RING_KDF.n, r: RING_KDF.r, p: RING_KDF.p, maxmem: 256 * 1024 * 1024 })
const ringOut = () => ring.map((k) => ({ name: k.name, alg: k.alg, label: k.label, seed_hex: k.seed.toString('hex') }))
const ringIn = (list) => (Array.isArray(list) ? list : []).map((k) => ({ name: k.name, alg: k.alg, label: k.label, seed: Buffer.from(k.seed_hex, 'hex') }))
function writeRing(phrase) {
  const salt = crypto.randomBytes(32)
  const nonce = crypto.randomBytes(12)
  const k = ringKey(phrase, salt)
  const c = crypto.createCipheriv('aes-256-gcm', k, nonce)
  c.setAAD(Buffer.from(RING_LABEL))
  const plain = Buffer.from(JSON.stringify({ keys: ringOut() }))
  const box = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])
  plain.fill(0); k.fill(0)
  const tmp = RING_FILE + '.new'
  fs.writeFileSync(tmp, JSON.stringify({ file: RING_LABEL, kdf: { ...RING_KDF, salt: salt.toString('base64url') }, nonce: nonce.toString('base64url'), box: box.toString('base64url') }) + '\n', { mode: 0o600 })
  fs.renameSync(tmp, RING_FILE)
}
function readRing(phrase) {
  if (!fs.existsSync(RING_FILE)) return []
  const f = JSON.parse(fs.readFileSync(RING_FILE, 'utf8'))
  if (f.file !== RING_LABEL || f.kdf?.n !== RING_KDF.n || f.kdf?.r !== RING_KDF.r || f.kdf?.p !== RING_KDF.p) throw new Error('RING')
  const k = ringKey(phrase, Buffer.from(f.kdf.salt, 'base64url'))
  const box = Buffer.from(f.box, 'base64url')
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', k, Buffer.from(f.nonce, 'base64url'))
    d.setAAD(Buffer.from(RING_LABEL))
    d.setAuthTag(box.subarray(box.length - 16))
    return ringIn(JSON.parse(Buffer.concat([d.update(box.subarray(0, box.length - 16)), d.final()]).toString('utf8')).keys)
  } finally { k.fill(0) }
}
const wipeRing = () => { for (const k of ring) k.seed.fill(0); ring = [] }
const ringPublic = (k) => k.alg === 'ML-DSA-65'
  ? Buffer.from(ml_dsa65.keygen(k.seed).publicKey).toString('base64url')
  : Buffer.from(slh_dsa_sha2_192s.keygen(k.seed).publicKey).toString('base64url')
let pending // the one request being shown to the human: { id, friendly, text, digest, decide, done, toBox, window, room, wait, seen }

// ── The window (window.cjs), a separate program that shows requests in a browser. The helper only notes whether it is
//    there, so the gate knows where to send the human. ────────────────────────────────────────────────────────────
const WINDOW_LIVE_MS = 5000 // the window looks every second
const ASKER_GONE_MS = 10000 // so does a gate waiting for an answer; after this it has given up
let windowSeen = -Infinity
let answered // the last answer given in the window, kept until the gate that asked collects it: { id, ...answer }
const now = () => performance.now()
const windowLive = () => now() - windowSeen < WINDOW_LIVE_MS
/** A gate that stopped waiting (Ctrl+C) leaves no ghost on the screen: its request is refused and thrown away. */
async function dropGhost() {
  if (pending?.wait && now() - pending.seen > ASKER_GONE_MS) { pending.decide(false); await settle(); answered = undefined }
}
/** Three wrong codes: from here only the six words open the key, not the chip. */
const noteLocked = (a) => { if (a.result === 'locked') chipWrong = CHIP_TRIES; return a }

// ── The quiet room (quiet.cjs): a plain screen outside the desktop, with its own door that only its own system user
//    may open. Once it has been set up there, a yes to a BIG decision (big.cjs) is taken from nowhere else. ────────
const ROOM_FILE = path.join(STATE, 'room.json') // its existence means the room is on; it holds the room sign
const ROOM_DOOR = process.env.RUNTIME_DIRECTORY && path.join(process.env.RUNTIME_DIRECTORY, 'quiet.sock')
let roomSeen = -Infinity
const roomLive = () => now() - roomSeen < WINDOW_LIVE_MS
const roomOn = () => fs.existsSync(ROOM_FILE)
let roomSign
function roomWords() {
  if (roomOn()) return JSON.parse(fs.readFileSync(ROOM_FILE, 'utf8')).sign
  roomSign ??= [0, 1, 2].map(() => WORDS[crypto.randomInt(WORDS.length)]).join(' ')
  return roomSign
}
const isPractice = () => key?.authority === PRACTICE

const state = () => {
  if (key && key.state() !== 'locked') return key.state()
  if (key) wipeRing() // locked after three wrong codes: the extra keys go too
  return fs.existsSync(REAL_FILE) || fs.existsSync(PRACTICE_FILE) ? 'locked' : 'none'
}
const sha256 = (s) => 'sha256:' + crypto.createHash('sha256').update(s, 'utf8').digest('hex')

// ── What the helper knows how to ask about. Its own words, from the payload alone, never from the agent's text. ────
const KINDS = {
  'heating-oil': {
    type: 'house.heating-oil.order',
    resource: 'house:heating-oil',
    check: (r) => Number.isSafeInteger(r.litres) && r.litres >= 1 && r.litres <= 10000 &&
      Number.isSafeInteger(r.price_pence) && r.price_pence >= 1 && r.price_pence <= 10000000,
    payload: (r) => ({ litres: r.litres, price_pence: r.price_pence }),
    words: (p) => `Order ${p.litres} litres of heating oil, £${(p.price_pence / 100).toFixed(2)}`,
  },
}

/** Who owns each number on this computer, from the system's own list. */
function userName(uid) {
  for (const line of fs.readFileSync('/etc/passwd', 'utf8').split('\n')) {
    const f = line.split(':')
    if (f.length > 2 && Number(f[2]) === uid && /^[a-z_][a-z0-9_-]*$/.test(f[0])) return f[0]
  }
  return undefined
}

/** Takes the oldest request out of the box. Anything odd is thrown away unread, never shown. */
function takeFromBox() {
  let names
  try { names = fs.readdirSync(BOX) } catch { return { why: 'NO_BOX' } }
  const found = []
  for (const n of names) {
    const p = path.join(BOX, n)
    let st
    try { st = fs.lstatSync(p) } catch { continue }
    found.push({ n, p, st })
  }
  found.sort((a, b) => a.st.mtimeMs - b.st.mtimeMs)
  for (const { n, p, st } of found) {
    const id = n.endsWith('.json') ? n.slice(0, -5) : ''
    let text
    try {
      const ok = st.isFile() && st.nlink === 1 && st.size <= MAX_REQUEST && st.uid !== process.getuid() && /^[a-z0-9]{16,64}$/.test(id)
      if (ok) {
        const fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
        try {
          const again = fs.fstatSync(fd)
          if (again.ino === st.ino && again.uid === st.uid) text = fs.readFileSync(fd, 'utf8')
        } finally { fs.closeSync(fd) }
      }
    } catch { text = undefined }
    try { fs.unlinkSync(p) } catch {}
    if (text === undefined || fs.existsSync(path.join(ANSWERS, n))) continue
    let r
    try { r = JSON.parse(text) } catch { continue }
    const kind = r && typeof r === 'object' && !Array.isArray(r) && r.request === 'AT1C/practice-request/v1' && Object.prototype.hasOwnProperty.call(KINDS, r.kind) ? KINDS[r.kind] : undefined
    const agent = userName(st.uid)
    if (!kind || !agent || !kind.check(r) || Object.keys(r).length !== 4) continue
    return { id, agent, kind, payload: kind.payload(r) }
  }
  return { why: 'EMPTY' }
}

/** Starts the SDK's approver on a request. It writes the exact text, and waits for the human's answer. */
function startApproval(req, approvalRequest, friendly, toBox) {
  let decide
  const answered = new Promise((resolve) => { decide = resolve })
  let shown
  const textReady = new Promise((resolve) => { shown = resolve })
  const approver = key.useSeed((seed) => new LocalKeyApprover({
    authority: key.authority, seed,
    prompt: (text) => { shown(text); return answered },
  }))
  const done = approver.approve(approvalRequest)
  // A request the approver refuses (bad shape) fails here, before the human is asked.
  return Promise.race([textReady, done.then(() => new Promise(() => {}))])
    .then((text) => ({ id: req.id, friendly, text, digest: sha256(text), decide, done, toBox }))
}

function writeAnswer(id, value) {
  const f = path.join(ANSWERS, id + '.json')
  const fd = fs.openSync(f, 'wx', 0o644)
  try {
    fs.writeFileSync(fd, JSON.stringify(value, null, 2) + '\n')
    fs.fchmodSync(fd, 0o644) // the agent may read its own answer; it cannot list the folder to find others'
  } finally { fs.closeSync(fd) }
}

/** The public half of the key, as a verifier pins it. Safe to share. */
const publicRecord = () => key.useSeed((seed) => new LocalKeyApprover({ authority: key.authority, seed, prompt: async () => false })
  .publicRecord('2026-01-01T00:00:00Z', '2027-12-31T23:59:59Z'))

function publishPublicKey() {
  const f = path.join(ANSWERS, 'practice-key.pub.json')
  if (fs.existsSync(f) || !isPractice()) return
  writeAnswer('practice-key.pub', { authority: PRACTICE, record: publicRecord() })
}

const show = (p) => ({ ok: true, id: p.id, friendly: p.friendly, text: p.text, digest: p.digest })

const commands = {
  status: () => ({ ok: true, chip: chip.enrolled(CHIP_DIR), window: windowLive(), room: roomOn(), room_live: roomLive() }),
  /** For the window, every second: where things stand, and the request to show, if there is one. Requests being
   *  answered in a terminal are left to that terminal. */
  look: async () => {
    windowSeen = now()
    await dropGhost()
    if (!pending && isPractice() && state() === 'open') await commands.next()
    const request = pending && (pending.toBox || pending.window) ? show(pending) : undefined
    const room = pending?.room ? { friendly: pending.friendly, live: roomLive() } : undefined
    return { ok: true, chip: chip.enrolled(CHIP_DIR), words: chipWrong >= CHIP_TRIES, request, room }
  },
  /** For the gate, while the human reads the request in the window or the quiet room. The answer is handed over once. */
  collect: ({ id }) => {
    if (answered && answered.id === id) { const r = answered; answered = undefined; return { ...r, ok: true } }
    if (!pending?.wait || pending.id !== id) return { ok: false, why: 'GONE' }
    pending.seen = now()
    return { ok: false, why: 'WAITING', window: windowLive(), room: pending.room === true, room_live: roomLive() }
  },
  /** After a restart: opens the key with the 6-digit code and the security chip, instead of the six words. This
   *  approves nothing: it only brings the key back into the helper's memory. */
  'chip-open': ({ code }) => {
    if (state() !== 'locked') return { ok: false, why: state() === 'none' ? 'MISSING' : 'ALREADY_OPEN' }
    if (!chip.enrolled(CHIP_DIR)) return { ok: false, why: 'NOT_ENROLLED' }
    if (chipWrong >= CHIP_TRIES) return { ok: false, why: 'USE_WORDS' }
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return { ok: false, why: 'wrong', tries_left: CHIP_TRIES - chipWrong }
    const r = chip.open(CHIP_DIR, code)
    if (r.why === 'wrong') {
      chipWrong++
      return chipWrong >= CHIP_TRIES ? { ok: false, why: 'USE_WORDS' } : { ok: false, why: 'wrong', tries_left: CHIP_TRIES - chipWrong }
    }
    if (!r.contents) return { ok: false, why: r.why }
    try {
      key = new sdk.UnlockedKey(r.contents)
    } finally { r.contents.seed.fill(0) }
    wipeRing()
    ring = ringIn(r.ring)
    chipWrong = 0
    publishPublicKey()
    return { ok: true }
  },
  /** Sets up the chip for the open key. Needs the code once more, typed now, so nobody does this behind the human's
   *  back. Replaces any earlier chip set-up. */
  'chip-enrol': ({ code }) => {
    if (state() !== 'open') return { ok: false, why: state() }
    const u = chip.usable()
    if (!u.ok) return { ok: false, why: u.why }
    const a = noteLocked(key.checkCode(code))
    if (a.result !== 'ok' && a.result !== 'duress') return { ok: false, why: a.result, tries_left: a.tries_left }
    // The two codes as the key holds them. The helper already holds them in memory; they never leave it.
    const contents = { authority: key.authority, seed: key.useSeed((s) => Uint8Array.from(s)), normalCode: key.normal.toString('utf8') }
    if (key.duress) contents.duressCode = key.duress.toString('utf8')
    try {
      chip.enrol(CHIP_DIR, contents, ringOut())
    } catch (e) {
      return { ok: false, why: e.code === 'NO_TOOLS' ? 'NO_CHIP_TOOLS' : 'CHIP_ERROR' }
    } finally { contents.seed.fill(0) }
    chipWrong = 0
    return { ok: true }
  },
  /** Makes the practice key in here. The long phrase is shown once and never again. */
  make: ({ code }) => {
    if (state() !== 'none') return { ok: false, why: 'EXISTS' }
    const problem = sdk.codeProblem(code)
    if (problem) return { ok: false, why: 'CODE', problem }
    const phrase = sdk.newLongPhrase()
    const seed = new Uint8Array(crypto.randomBytes(32))
    try {
      sdk.writeKeyFile(PRACTICE_FILE, sdk.lockKey({ authority: PRACTICE, seed, normalCode: code }, phrase))
    } finally { seed.fill(0) }
    return { ok: true, phrase }
  },
  /** Brings in a real key. The helper locks it with six new words, which are shown once. The caller must then remove
   *  its own unlocked copy: from here on the key lives only in here, and in the owner's locked backups. */
  import: ({ authority, seed_hex, code }) => {
    if (state() !== 'none') return { ok: false, why: 'EXISTS' }
    if (typeof authority !== 'string' || !AUTHORITY_RE.test(authority)) return { ok: false, why: 'AUTHORITY' }
    if (typeof seed_hex !== 'string' || !/^[0-9a-f]{64}$/.test(seed_hex)) return { ok: false, why: 'SEED' }
    const problem = sdk.codeProblem(code)
    if (problem) return { ok: false, why: 'CODE', problem }
    const phrase = sdk.newLongPhrase()
    chip.forget(CHIP_DIR) // a chip set-up belongs to the key it was made for
    try { fs.unlinkSync(RING_FILE) } catch {}
    const seed = new Uint8Array(Buffer.from(seed_hex, 'hex'))
    try {
      sdk.writeKeyFile(REAL_FILE, sdk.lockKey({ authority, seed, normalCode: code }, phrase))
    } finally { seed.fill(0) }
    return { ok: true, phrase }
  },
  /** Who the keys are, and their public halves. Needs the key open. Never a secret half. */
  public: () => (state() === 'open'
    ? { ok: true, authority: key.authority, record: publicRecord(), ring: ring.map((k) => ({ name: k.name, alg: k.alg, label: k.label, public_key: ringPublic(k) })) }
    : { ok: false, why: state() }),
  /** Adds an extra key, locked with the same six words, which the human types now, and the same code. */
  'add-key': ({ phrase, code, alg, label, seed_hex }) => {
    if (state() !== 'open') return { ok: false, why: state() }
    const proof = typeof phrase === 'string' ? sdk.openKeyFile(FILE(), phrase) : { ok: false }
    if (!proof.ok) return { ok: false, why: 'CANNOT_OPEN' }
    proof.key.lock() // it only proved the words; the open key is already here
    const a = noteLocked(key.checkCode(code))
    if (a.result !== 'ok' && a.result !== 'duress') return { ok: false, why: a.result, tries_left: a.tries_left }
    if (typeof label !== 'string' || !AUTHORITY_RE.test(label)) return { ok: false, why: 'AUTHORITY' }
    const len = { 'ML-DSA-65': 64, 'SLH-DSA-SHA2-192s': 144 }[alg]
    if (!len || typeof seed_hex !== 'string' || !new RegExp(`^[0-9a-f]{${len}}$`).test(seed_hex)) return { ok: false, why: 'SEED' }
    const name = alg === 'ML-DSA-65' ? label : `${label} (SLH-DSA partner)`
    if (name === key.authority || ring.some((k) => k.name === name)) return { ok: false, why: 'EXISTS' }
    ring.push({ name, alg, label, seed: Buffer.from(seed_hex, 'hex') })
    writeRing(phrase)
    if (chip.enrolled(CHIP_DIR)) { // the chip's copy must hold the new key too
      const contents = { authority: key.authority, seed: key.useSeed((s) => Uint8Array.from(s)), normalCode: key.normal.toString('utf8') }
      if (key.duress) contents.duressCode = key.duress.toString('utf8')
      try { chip.enrol(CHIP_DIR, contents, ringOut()) } catch { return { ok: true, name, chip: false } } finally { contents.seed.fill(0) }
    }
    return { ok: true, name, chip: chip.enrolled(CHIP_DIR) }
  },
  /** An agent certificate, signed by an extra key (the registry key) after the human reads it and types the code. */
  'sign-cert': async ({ cert }) => {
    if (state() !== 'open') return { ok: false, why: state() }
    await dropGhost()
    if (pending) return { ok: false, why: 'BUSY' }
    const want = ['version', 'type', 'agent_id', 'agent_alg', 'agent_public_key', 'name', 'owner', 'permissions', 'tier', 'issued_at', 'expires_at', 'issuer', 'alg']
    const ok = cert && typeof cert === 'object' && Object.keys(cert).sort().join(',') === [...want].sort().join(',') &&
      cert.version === '1' && cert.type === 'agent_certificate' && cert.alg === 'ML-DSA-65' && Array.isArray(cert.permissions) &&
      want.filter((f) => f !== 'permissions').every((f) => typeof cert[f] === 'string') && cert.permissions.every((p) => typeof p === 'string')
    if (!ok) return { ok: false, why: 'BAD_REQUEST' }
    const signer = ring.find((k) => k.alg === 'ML-DSA-65' && k.label === cert.issuer)
    if (!signer) return { ok: false, why: 'NO_SUCH_KEY' }
    const text = [
      'AT1C agent certificate',
      `Issued by:   ${JSON.stringify(cert.issuer)}`,
      `Agent:       ${JSON.stringify(cert.agent_id)}`,
      `Name:        ${JSON.stringify(cert.name)}`,
      `Owner:       ${JSON.stringify(cert.owner)}`,
      `Permissions: ${cert.permissions.map((p) => JSON.stringify(p)).join(', ')}`,
      `Tier:        ${JSON.stringify(cert.tier)}`,
      `Valid:       ${JSON.stringify(cert.issued_at)} to ${JSON.stringify(cert.expires_at)}`,
    ].join('\n')
    let decide
    const answered = new Promise((resolve) => { decide = resolve })
    const signed = Buffer.from(jcs(cert), 'utf8')
    const done = answered.then((a) => (a === true || a === 'duress'
      ? { decision: 'approved', signature: Buffer.from(ml_dsa65.sign(signed, ml_dsa65.keygen(signer.seed).secretKey)).toString('base64url') }
      : { decision: 'denied' }))
    pending = { id: crypto.randomBytes(16).toString('hex'), friendly: `Issue a certificate for ${JSON.stringify(cert.name)}`, text, digest: sha256(text), decide, done, toBox: false }
    pending.room = pending.wait = roomOn() // a new agent is always a big decision
    pending.seen = now()
    return { ...show(pending), room: pending.room }
  },
  /** A repository merge, asked for by the owner's own gate over this counter. Shown and answered like any request;
   *  the signed answer comes back here instead of going to the answers folder. */
  sign: async ({ request, window }) => {
    if (state() !== 'open') return { ok: false, why: state() }
    await dropGhost()
    if (pending && (pending.toBox || pending.wait)) return { ok: false, why: 'BUSY' }
    if (pending) { pending.decide(false); await settle() } // an earlier gate request left unanswered: a signed no, thrown away
    if (!request || typeof request !== 'object' || request.type !== 'repo.merge' || typeof request.audience !== 'string') return { ok: false, why: 'BAD_REQUEST' }
    try {
      pending = await startApproval({ id: crypto.randomBytes(16).toString('hex') }, request, `Your gate asks: merge into ${JSON.stringify(request.resource)}`, false)
    } catch { return { ok: false, why: 'BAD_REQUEST' } }
    pending.room = roomOn() && bigMerge(request.payload)
    pending.window = !pending.room && window === true && windowLive()
    pending.wait = pending.room || pending.window
    pending.seen = now()
    return { ...show(pending), window: pending.window, room: pending.room }
  },
  open: ({ phrase }) => {
    if (state() === 'none') return { ok: false, why: 'MISSING' }
    if (state() !== 'locked') return { ok: false, why: 'ALREADY_OPEN' }
    if (typeof phrase !== 'string') return { ok: false, why: 'CANNOT_OPEN' }
    const r = sdk.openKeyFile(FILE(), phrase)
    if (!r.ok) return { ok: false, why: r.code }
    key = r.key
    chipWrong = 0
    wipeRing()
    try { ring = readRing(phrase) } catch { ring = [] }
    publishPublicKey()
    return { ok: true }
  },
  /** The next request from the deposit box, in the helper's words. The same one again until it is answered. */
  next: async () => {
    if (pending) return show(pending)
    if (state() !== 'open') return { ok: false, why: state() }
    if (!isPractice()) return { ok: false, why: 'EMPTY' } // the practice box is for practice keys only, for now
    const req = takeFromBox()
    if (req.why) return { ok: false, why: req.why }
    pending = await startApproval(req, {
      audience: GATE, agent_id: req.agent, agent_public_key: '', type: req.kind.type, class: 'compensable',
      resource: req.kind.resource, payload: req.payload,
    }, `"${req.agent}" asks: ${req.kind.words(req.payload)}`, true)
    return show(pending)
  },
  /** The human's answer. Yes needs the code. No needs no code, and is signed too. */
  answer: async ({ id, digest, yes, code }, inRoom = false) => {
    if (!pending || id !== pending.id || digest !== pending.digest) return { ok: false, why: 'NOT_SHOWN' }
    // A big decision, outside the quiet room: the code is not even looked at. A no is taken from anywhere.
    if (yes === true && pending.room && !inRoom) return { ok: false, why: 'QUIET_ROOM' }
    if (yes === true) {
      const a = noteLocked(key ? key.checkCode(code) : { result: 'locked' })
      if (a.result !== 'ok' && a.result !== 'duress') {
        if (a.result === 'locked') { pending.decide(false); const s = await settle(); return { ok: false, why: 'locked', bundle: s.bundle } }
        return { ok: false, why: a.result, tries_left: a.tries_left }
      }
      pending.decide(a.result === 'duress' ? 'duress' : true)
    } else if (yes === false) {
      pending.decide(false)
    } else return { ok: false, why: 'BAD_REQUEST' }
    const { decision, bundle, signature } = await settle()
    return bundle ? { ok: true, decision, bundle } : signature ? { ok: true, decision, signature } : { ok: true, decision }
  },
  /** Throws away a PRACTICE key, so a real one can be brought in. A real key is never thrown away from here. */
  forget: () => {
    if (fs.existsSync(REAL_FILE)) return { ok: false, why: 'REAL_KEY' }
    if (pending) return { ok: false, why: 'BUSY' }
    key?.lock(); key = undefined; wipeRing()
    try { fs.unlinkSync(PRACTICE_FILE) } catch {}
    try { fs.unlinkSync(RING_FILE) } catch {}
    chip.forget(CHIP_DIR)
    try { fs.unlinkSync(path.join(ANSWERS, 'practice-key.pub.json')) } catch {}
    return { ok: true }
  },
  rest: () => { key?.rest(); return { ok: true } },
  lock: () => { key?.lock(); key = undefined; wipeRing(); return { ok: true } },
}
// Both codes get the same reply: anything else would show which one was typed.
const answerOf = (a) => (a.result === 'ok' || a.result === 'duress' ? { ok: true } : { ok: false, why: a.result, tries_left: a.tries_left })
commands.wake = ({ code }) => answerOf(noteLocked(key ? key.wake(code) : { result: 'locked' }))

/** Waits for the signature, posts it to the answers folder, and clears the counter. */
async function settle() {
  const p = pending
  pending = undefined
  const bundle = await p.done
  if (p.wait && !bundle.receipt) { answered = { id: p.id, ...bundle }; return { decision: bundle.decision } }
  if (!bundle.receipt) return bundle // a certificate: { decision, signature }
  if (p.wait) { answered = { id: p.id, decision: bundle.receipt.decision, bundle }; return { decision: bundle.receipt.decision } }
  if (!p.toBox) return { decision: bundle.receipt.decision, bundle }
  writeAnswer(p.id, bundle)
  return { decision: bundle.receipt.decision }
}

// What the quiet room may ask. Nothing else gets through its door.
const roomCommands = {
  look: async () => {
    roomSeen = now()
    await dropGhost()
    return { ok: true, on: roomOn(), sign: roomWords(), chip: chip.enrolled(CHIP_DIR), words: chipWrong >= CHIP_TRIES, request: pending?.room ? show(pending) : undefined }
  },
  answer: (m) => commands.answer(m, true),
  wake: commands.wake,
  'chip-open': commands['chip-open'],
  /** Turns the room on, once the human has seen the sign there and typed the code there. */
  'room-on': ({ code }) => {
    if (state() !== 'open') return { ok: false, why: state() }
    if (roomOn()) return { ok: true }
    const a = noteLocked(key.checkCode(code))
    if (a.result === 'ok' || a.result === 'duress') fs.writeFileSync(ROOM_FILE, JSON.stringify({ sign: roomWords() }) + '\n', { mode: 0o600, flag: 'wx' })
    return answerOf(a)
  },
}

async function handle(line, commands) {
  let m
  try { m = JSON.parse(line) } catch { return { ok: false, why: 'BAD_REQUEST' } }
  if (typeof m !== 'object' || m === null || !Object.prototype.hasOwnProperty.call(commands, m.do)) return { ok: false, why: 'BAD_REQUEST' }
  try {
    const r = await commands[m.do](m)
    return { ...r, state: state() }
  } catch (e) {
    console.error(`could not do "${m.do}": ${e.code ?? e.name}`) // never the request: it may hold a phrase or a code
    return { ok: false, why: 'ERROR', state: state() }
  }
}

let queue = Promise.resolve() // one thing at a time, in the order asked
const counter = (commands) => net.createServer((c) => {
  let waiting = ''
  c.setEncoding('utf8')
  c.setTimeout(QUIET_MS, () => c.destroy())
  c.on('error', () => {})
  c.on('data', (d) => {
    waiting += d
    for (let i; (i = waiting.indexOf('\n')) >= 0;) {
      const line = waiting.slice(0, i)
      waiting = waiting.slice(i + 1)
      if (line.length > MAX_LINE) return c.destroy()
      queue = queue.then(() => handle(line, commands)).then((r) => { if (!c.destroyed) c.write(JSON.stringify(r) + '\n') })
    }
    if (waiting.length > MAX_LINE) c.destroy()
  })
})
// systemd made the human's counter. The quiet room's door is in a folder only the helper's own group may enter.
if (ROOM_DOOR) {
  try { fs.unlinkSync(ROOM_DOOR) } catch {}
  const door = counter(roomCommands)
  door.maxConnections = 4
  door.on('error', (e) => console.error(`the quiet room has no door: ${e.code}`))
  door.listen(ROOM_DOOR, () => fs.chmodSync(ROOM_DOOR, 0o660))
}
const server = counter(commands)
server.maxConnections = 4
server.listen({ fd: 3 }, () => console.log('AT1C helper ready.'))
const close = () => { key?.lock(); process.exit(0) }
process.on('SIGTERM', close)
process.on('SIGINT', close)
