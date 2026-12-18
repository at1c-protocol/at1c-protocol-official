// The AT1C helper ("the clerk"), step 2: PRACTICE KEYS ONLY. It runs as its own system user and holds the key, so no
// program of the human's, and no agent, can read it. See README.md here for what it does and does not do yet.
//
// systemd makes the counter (a socket only the enrolled human's user may open) and hands it over as file descriptor 3.
// One JSON object per line in, one per line out. No command gives out the key.
//
// The deposit box: agents drop requests into /srv/at1c/box. They can put things in but cannot list or read it. The
// clerk takes each request out, writes it in its own words, and signs only after the human types the code. The
// signed answer goes to /srv/at1c/answers under the name the agent chose for its request.
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const crypto = require('node:crypto')
const sdk = require('./sdk/dist/src/keyFile.js')
const { LocalKeyApprover } = require('./sdk/dist/src/approver.js')

const STATE = process.env.STATE_DIRECTORY
if (!STATE || process.env.LISTEN_FDS !== '1') { console.error('This is started by systemd, not by hand.'); process.exit(2) }
const FILE = path.join(STATE, 'practice-key.json')
const BOX = process.env.AT1C_BOX || '/srv/at1c/box'
const ANSWERS = process.env.AT1C_ANSWERS || '/srv/at1c/answers'
const AUTHORITY = 'practice#1'
const GATE = 'at1c-practice-gate'
const MAX_LINE = 1024
const MAX_REQUEST = 2048
const QUIET_MS = 30 * 1000 // for a caller that knocks and says nothing; people are never waited on here

let key // the opened key, or undefined
let pending // the one request being shown to the human: { id, agent, friendly, text, digest, decide, done }

const state = () => {
  if (key && key.state() !== 'locked') return key.state()
  return fs.existsSync(FILE) ? 'locked' : 'none'
}
const sha256 = (s) => 'sha256:' + crypto.createHash('sha256').update(s, 'utf8').digest('hex')

// ── What the clerk knows how to ask about. Its own words, from the payload alone, never from the agent's text. ────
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
function startApproval(req) {
  let decide
  const answered = new Promise((resolve) => { decide = resolve })
  let shown
  const textReady = new Promise((resolve) => { shown = resolve })
  const approver = key.useSeed((seed) => new LocalKeyApprover({
    authority: AUTHORITY, seed,
    prompt: (text) => { shown(text); return answered },
  }))
  const done = approver.approve({
    audience: GATE, agent_id: req.agent, agent_public_key: '', type: req.kind.type, class: 'compensable',
    resource: req.kind.resource, payload: req.payload,
  })
  return textReady.then((text) => ({ id: req.id, agent: req.agent, friendly: `"${req.agent}" asks: ${req.kind.words(req.payload)}`, text, digest: sha256(text), decide, done }))
}

function writeAnswer(id, value) {
  const f = path.join(ANSWERS, id + '.json')
  const fd = fs.openSync(f, 'wx', 0o644)
  try {
    fs.writeFileSync(fd, JSON.stringify(value, null, 2) + '\n')
    fs.fchmodSync(fd, 0o644) // the agent may read its own answer; it cannot list the folder to find others'
  } finally { fs.closeSync(fd) }
}

function publishPublicKey() {
  const f = path.join(ANSWERS, 'practice-key.pub.json')
  if (fs.existsSync(f) || !key) return
  const rec = key.useSeed((seed) => new LocalKeyApprover({ authority: AUTHORITY, seed, prompt: async () => false }).publicRecord('2026-01-01T00:00:00Z', '2027-12-31T23:59:59Z'))
  writeAnswer('practice-key.pub', { authority: AUTHORITY, record: rec })
}

const show = (p) => ({ ok: true, id: p.id, friendly: p.friendly, text: p.text, digest: p.digest })

const commands = {
  status: () => ({ ok: true }),
  /** Makes the practice key in here. The long phrase is shown once and never again. */
  make: ({ code }) => {
    if (state() !== 'none') return { ok: false, why: 'EXISTS' }
    const problem = sdk.codeProblem(code)
    if (problem) return { ok: false, why: 'CODE', problem }
    const phrase = sdk.newLongPhrase()
    const seed = new Uint8Array(crypto.randomBytes(32))
    try {
      sdk.writeKeyFile(FILE, sdk.lockKey({ authority: AUTHORITY, seed, normalCode: code }, phrase))
    } finally { seed.fill(0) }
    return { ok: true, phrase }
  },
  open: ({ phrase }) => {
    if (state() === 'none') return { ok: false, why: 'MISSING' }
    if (state() !== 'locked') return { ok: false, why: 'ALREADY_OPEN' }
    if (typeof phrase !== 'string') return { ok: false, why: 'CANNOT_OPEN' }
    const r = sdk.openKeyFile(FILE, phrase)
    if (!r.ok) return { ok: false, why: r.code }
    key = r.key
    publishPublicKey()
    return { ok: true }
  },
  /** The next request from the deposit box, in the clerk's words. The same one again until it is answered. */
  next: async () => {
    if (pending) return show(pending)
    if (state() !== 'open') return { ok: false, why: state() }
    const req = takeFromBox()
    if (req.why) return { ok: false, why: req.why }
    pending = await startApproval(req)
    return show(pending)
  },
  /** The human's answer. Yes needs the code. No needs no code, and is signed too. */
  answer: async ({ id, digest, yes, code }) => {
    if (!pending || id !== pending.id || digest !== pending.digest) return { ok: false, why: 'NOT_SHOWN' }
    if (yes === true) {
      const a = key ? key.checkCode(code) : { result: 'locked' }
      if (a.result !== 'ok' && a.result !== 'duress') {
        if (a.result === 'locked') { pending.decide(false); await settle() }
        return { ok: false, why: a.result, tries_left: a.tries_left }
      }
      pending.decide(a.result === 'duress' ? 'duress' : true)
    } else if (yes === false) {
      pending.decide(false)
    } else return { ok: false, why: 'BAD_REQUEST' }
    const decision = await settle()
    return { ok: true, decision }
  },
  rest: () => { key?.rest(); return { ok: true } },
  lock: () => { key?.lock(); key = undefined; return { ok: true } },
}
const answerOf = (a) => (a.result === 'ok' ? { ok: true } : { ok: false, why: a.result, tries_left: a.tries_left })
commands.wake = ({ code }) => answerOf(key ? key.wake(code) : { result: 'locked' })

/** Waits for the signature, posts it to the answers folder, and clears the counter. */
async function settle() {
  const p = pending
  pending = undefined
  const bundle = await p.done
  writeAnswer(p.id, bundle)
  return bundle.receipt.decision
}

async function handle(line) {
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
const server = net.createServer((c) => {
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
      queue = queue.then(() => handle(line)).then((r) => { if (!c.destroyed) c.write(JSON.stringify(r) + '\n') })
    }
    if (waiting.length > MAX_LINE) c.destroy()
  })
})
server.maxConnections = 4
server.listen({ fd: 3 }, () => console.log('AT1C helper ready. Practice keys only.'))
const close = () => { key?.lock(); process.exit(0) }
process.on('SIGTERM', close)
process.on('SIGINT', close)
