// The AT1C quiet room: a plain text screen outside the desktop, for big decisions. Started by systemd on its own
// screen (at1c-quiet.service), as its own system user. It holds no key. The helper gives it the room sign and the
// request, and takes a yes to a big decision from nowhere else.
const fs = require('node:fs')
const net = require('node:net')
const HELPER = process.env.AT1C_QUIET_SOCKET || '/run/at1c-quiet/quiet.sock'
if (!process.stdin.isTTY) { console.error('This is started by systemd, on its own screen.'); process.exit(2) }

const ask = (m) => new Promise((resolve) => {
  let reply = ''
  const c = net.connect(HELPER)
  const done = (r) => { c.destroy(); resolve(r) }
  c.setEncoding('utf8')
  c.setTimeout(25000, () => done({ state: 'asleep' }))
  c.on('error', () => done({ state: 'asleep' }))
  c.on('close', () => done({ state: 'asleep' }))
  c.on('data', (d) => {
    reply += d
    if (!reply.endsWith('\n')) return
    try { done(JSON.parse(reply)) } catch { done({ state: 'asleep' }) }
  })
  c.write(JSON.stringify(m) + '\n')
})

// Text from a request is shown as plain letters only: no control codes that could move the cursor or hide a line.
const plain = (s) => String(s).replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, '?')
const cols = () => Math.max(40, Math.min(process.stdout.columns || 80, 100))
const wrap = (s) => plain(s).split('\n').flatMap((l) => {
  const out = []
  const chars = [...l]
  do out.push(chars.splice(0, cols() - 2).join('')); while (chars.length)
  return out
})

// The way back: the screen that was in front before this one was.
let home
const mine = process.env.AT1C_QUIET_TTY || 'tty9'
const front = () => { try { return fs.readFileSync('/sys/class/tty/tty0/active', 'utf8').trim() } catch { return '' } }
const wayBack = () => (home ? `To go back to your desktop: Ctrl + Alt + F${home}` : 'To go back to your desktop: Ctrl + Alt + F2 (or F1, or F3)')

let view = { state: 'asleep' }
let mode = '' // what a code is for: open, wake, on, yes
let shownId // the request on the screen
let page = 0
let seenAll = false
let typed = ''
let busy = false
let last = '' // the outcome of the last answer
let say = ''
let drawn = ''

const BIG_ROWS = 15 // lines kept for everything around the request
const pages = () => {
  const lines = wrap(view.request.text)
  const n = Math.max(5, (process.stdout.rows || 25) - BIG_ROWS)
  const out = []
  for (let i = 0; i < lines.length; i += n) out.push(lines.slice(i, i + n))
  return out
}

function draw() {
  const v = view
  const out = []
  out.push('AT1C  THE QUIET ROOM', '='.repeat(cols() - 2))
  if (v.sign && v.on) out.push(`Your room sign:  ${v.sign.toUpperCase()}`, 'Not your sign? Then this is not the room. Do not type your code.', '')
  if (last) out.push(last, '')
  const code = (what) => `${what}  ${[0, 1, 2, 3, 4, 5].map((i) => (i < typed.length ? '[*]' : '[ ]')).join(' ')}`
  const req = v.on && v.state === 'open' ? v.request : undefined
  if (req) {
    const p = pages()
    page = Math.min(page, p.length - 1)
    if (page === p.length - 1) seenAll = true
    out.push(...wrap(req.friendly), '', `Exactly what will be signed (page ${page + 1} of ${p.length}):`, ...p[page].map((l) => ' ' + l), '')
    if (!seenAll) out.push('Press SPACE for the next page. You can say yes after the last one.', 'To say no, press N.')
    else {
      out.push(code('To say YES, type your 6-digit code, then Enter:'))
      out.push(`To say NO, press N.${p.length > 1 ? '  SPACE shows the pages again.' : ''}`)
    }
  } else if (v.state === 'locked' && v.chip && !v.words) out.push('AT1C is locked. Type your code to open it. This approves nothing.', '', code('Code, then Enter:'))
  else if (v.state === 'locked') out.push('Your six words are needed. Go back to your desktop, open a terminal and run:', '', '  node /usr/lib/at1c/open-key.cjs')
  else if (v.state === 'resting') out.push(v.request ? 'A big decision is waiting for you.' : 'AT1C is resting.', 'Type your code to carry on. This approves nothing.', '', code('Code, then Enter:'))
  else if (v.state === 'open' && !v.on) {
    out.push('Set up the quiet room. You do this once.', '', 'This is your room sign. From now on it is at the top of this screen:', '',
      `     ${v.sign.toUpperCase()}`, '', 'Write it down. It is never shown anywhere else, so it tells you this room is real.',
      'Do not photograph it, and do not type it into your computer.', '', code('When you have it on paper, type your code, then Enter:'))
  } else if (v.state === 'open') out.push('Nothing is waiting for you.', 'Big decisions appear here.')
  else if (v.state === 'none') out.push('AT1C holds no key yet.')
  else out.push('AT1C is asleep. Click the AT1C icon on your desktop, then come back here.')
  out.push('', say, wayBack())
  const text = out.join('\r\n')
  if (text === drawn) return
  drawn = text
  process.stdout.write('\x1b[0m\x1b[H\x1b[2J\x1b[3J' + text)
}

function take(v) {
  view = v
  const id = v.request?.id
  const was = mode
  mode = v.on && v.state === 'open' && v.request ? 'yes'
    : v.state === 'locked' && v.chip && !v.words ? 'open'
    : v.state === 'resting' ? 'wake'
    : v.state === 'open' && !v.on ? 'on' : ''
  if (id !== shownId || mode !== was) { shownId = id; page = 0; seenAll = false; typed = ''; say = '' } // a code is never carried over
}

async function look() {
  if (busy) return
  const t = /^tty([0-9]+)$/.exec(front())
  if (t && t[0] !== mine) home = Number(t[1]) <= 12 ? t[1] : undefined
  const v = await ask({ do: 'look' })
  if (!busy) { take(v); draw() }
}

async function send(m, after) {
  busy = true
  typed = ''
  say = 'One moment...'
  draw()
  const r = await ask(m)
  say = ''
  after(r)
  busy = false
  const keep = say
  await look()
  if (keep && !say) { say = keep; draw() }
}
const wrong = (r) => {
  if (r.why === 'wrong') say = `That code is not right. Tries left: ${r.tries_left}`
  else if (r.why === 'locked' || r.why === 'USE_WORDS') last = 'Three wrong codes. AT1C has locked. Nothing was approved.'
  else if (r.why === 'NOT_SHOWN') last = 'That request has gone. Nothing was approved.'
  else if (r.why !== 'resting') last = 'That did not work. Nothing was approved.'
}
const answered = (words) => (r) => {
  if (!r.ok) return wrong(r)
  last = `You said ${r.decision === 'approved' ? 'YES' : 'NO'}. Signed: ${wrap(words).join(' ')}`
}

function press(ch) {
  if (busy) return
  const req = mode === 'yes' ? view.request : undefined
  if (req && (ch === 'n' || ch === 'N')) return void send({ do: 'answer', id: req.id, digest: req.digest, yes: false }, answered(req.friendly))
  if (req && ch === ' ') { page = (page + 1) % pages().length; typed = ''; return draw() }
  if (!mode || (req && !seenAll)) return
  if (ch === '\x7f' || ch === '\b') typed = typed.slice(0, -1)
  else if (/^[0-9]$/.test(ch) && typed.length < 6) { typed += ch; say = '' }
  else if ((ch === '\r' || ch === '\n') && typed.length === 6) { // an unfinished code is never sent
    const code = typed
    if (mode === 'yes') return void send({ do: 'answer', id: req.id, digest: req.digest, yes: true, code }, answered(req.friendly))
    const m = { open: 'chip-open', wake: 'wake', on: 'room-on' }[mode]
    return void send({ do: m, code }, (r) => { if (r.ok) last = m === 'room-on' ? 'The quiet room is ready. Big decisions now wait for you here.' : ''; else wrong(r) })
  }
  draw()
}

process.stdin.setRawMode(true)
process.stdin.setEncoding('utf8')
process.stdin.on('data', (d) => { if (d.startsWith('\x1b')) return; for (const ch of d) press(ch) }) // arrow and F-keys are ignored
process.stdin.on('end', () => process.exit(0))
process.stdout.on('resize', () => { drawn = ''; draw() })
process.on('SIGTERM', () => { process.stdout.write('\x1b[H\x1b[2J\x1b[3J'); process.exit(0) })
;(async () => { for (;;) { await look(); await new Promise((r) => setTimeout(r, 1000)) } })()
