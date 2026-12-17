// The AT1C helper ("the clerk"), step 1: PRACTICE KEYS ONLY. It runs as its own system user and holds the key, so no
// program of the human's, and no agent, can read it. See README.md here for what it does and does not do yet.
//
// systemd makes the counter (a socket only the enrolled human's user may open) and hands it over as file descriptor 3.
// One JSON object per line in, one per line out. There is no command that gives out the key, and none that signs yet.
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const crypto = require('node:crypto')
const sdk = require('./sdk/dist/src/keyFile.js')

const STATE = process.env.STATE_DIRECTORY
if (!STATE || process.env.LISTEN_FDS !== '1') { console.error('This is started by systemd, not by hand.'); process.exit(2) }
const FILE = path.join(STATE, 'practice-key.json')
const MAX_LINE = 1024
const QUIET_MS = 30 * 1000 // for a caller that knocks and says nothing; people are never waited on here

let key // the opened key, or undefined

const state = () => {
  if (key && key.state() !== 'locked') return key.state()
  return fs.existsSync(FILE) ? 'locked' : 'none'
}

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
      sdk.writeKeyFile(FILE, sdk.lockKey({ authority: 'practice#1', seed, normalCode: code }, phrase))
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
    return { ok: true }
  },
  /** Checks a code as if for one approval. Nothing is signed in step 1. */
  yes: ({ code }) => answer(key ? key.checkCode(code) : { result: 'locked' }),
  wake: ({ code }) => answer(key ? key.wake(code) : { result: 'locked' }),
  rest: () => { key?.rest(); return { ok: true } },
  lock: () => { key?.lock(); key = undefined; return { ok: true } },
}
const answer = (a) => (a.result === 'ok' ? { ok: true } : { ok: false, why: a.result, tries_left: a.tries_left })

function handle(line) {
  let m
  try { m = JSON.parse(line) } catch { return { ok: false, why: 'BAD_REQUEST' } }
  if (typeof m !== 'object' || m === null || !Object.prototype.hasOwnProperty.call(commands, m.do)) return { ok: false, why: 'BAD_REQUEST' }
  try {
    const r = commands[m.do](m)
    return { ...r, state: state() }
  } catch (e) {
    console.error(`could not do "${m.do}": ${e.code ?? e.name}`) // never the request: it may hold a phrase or a code
    return { ok: false, why: 'ERROR', state: state() }
  }
}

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
      c.write(JSON.stringify(handle(line)) + '\n')
    }
    if (waiting.length > MAX_LINE) c.destroy()
  })
})
server.maxConnections = 4
server.listen({ fd: 3 }, () => console.log('AT1C helper ready. Practice keys only.'))
const close = () => { key?.lock(); process.exit(0) }
process.on('SIGTERM', close)
process.on('SIGINT', close)
