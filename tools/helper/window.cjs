// The AT1C window ("the receptionist"). Opened by the AT1C icon, or: node /usr/lib/at1c/window.cjs
// It shows the helper's words in a clean browser window and carries the human's answer back. It never holds a key, a
// receipt or the six words. The helper (helper.cjs) has no network at all; this program is the only part that speaks to
// a browser, it runs only while the window is open, and it runs as the human, who may reach the helper anyway.
//
// Who is kept out, and how:
//   - another user on this computer (an agent): can find the port, but has no pass. The pass is in a file only the
//     human can read, works once, and is never on a command line.
//   - a website in another tab or browser: has no pass, and requests from any other address are refused.
//   - browser add-ons: the window uses a new, empty browser profile, deleted afterwards.
// Not kept out: a program running as the human (see README.md, limit 1).
const fs = require('node:fs')
const net = require('node:net')
const http = require('node:http')
const path = require('node:path')
const crypto = require('node:crypto')
const { spawn, spawnSync } = require('node:child_process')
const { pathToFileURL } = require('node:url')

const HELPER = process.env.AT1C_SOCKET || '/run/at1c/human.sock'
const PASS_MS = 2 * 60 * 1000 // an old computer can take a while to open a browser
const DOUBLE_CLICK_MS = 5000 // clicks this soon after the first are the same click
const MAX_BODY = 1024

const quit = (m) => { // the icon has no terminal, so say it on the desktop too
  console.error(m)
  try { spawnSync('notify-send', ['AT1C', m], { timeout: 3000, stdio: 'ignore' }) } catch {}
  process.exit(1)
}
if (process.getuid() === 0) quit('Open AT1C as yourself, not with sudo.')

// ── Talking to the helper ────────────────────────────────────────────────────────────────────────────────────────
const askHelper = (m) => new Promise((resolve) => {
  let reply = ''
  const c = net.connect(HELPER)
  const done = (r) => { c.destroy(); resolve(r) }
  c.setEncoding('utf8')
  c.setTimeout(25000, () => done({ ok: false, why: 'UNREACHABLE', state: 'unreachable' }))
  c.on('error', () => done({ ok: false, why: 'UNREACHABLE', state: 'unreachable' }))
  c.on('close', () => done({ ok: false, why: 'UNREACHABLE', state: 'unreachable' }))
  c.on('data', (d) => {
    reply += d
    if (!reply.endsWith('\n')) return
    try { done(JSON.parse(reply)) } catch { done({ ok: false, why: 'UNREACHABLE', state: 'unreachable' }) }
  })
  c.write(JSON.stringify(m) + '\n')
})

// The only things the page can ask for. Each message to the helper is built here, never passed through.
const text = (v) => (typeof v === 'string' && v.length <= 100 ? v : '')
const PAGE_MAY = {
  look: () => ({ do: 'look' }),
  open: (b) => ({ do: 'chip-open', code: text(b.code) }),
  wake: (b) => ({ do: 'wake', code: text(b.code) }),
  yes: (b) => ({ do: 'answer', id: text(b.id), digest: text(b.digest), yes: true, code: text(b.code) }),
  no: (b) => ({ do: 'answer', id: text(b.id), digest: text(b.digest), yes: false }),
  rest: () => ({ do: 'rest' }),
}
// The only things that go back to the page. The signed receipt is for the gate that asked, not for a web page.
const forPage = (r) => {
  const out = {}
  for (const k of ['ok', 'why', 'state', 'tries_left', 'decision', 'chip', 'words']) if (r[k] !== undefined) out[k] = r[k]
  if (r.room) out.room = { friendly: r.room.friendly, live: r.room.live }
  if (r.request) out.request = { id: r.request.id, friendly: r.request.friendly, text: r.request.text, digest: r.request.digest }
  return out
}

// ── The page and its pass ───────────────────────────────────────────────────────────────────────────────────────
const PAGE = fs.readFileSync(path.join(__dirname, 'window.html'), 'utf8')
const secret = () => crypto.randomBytes(32).toString('base64url')
const same = (a, b) => {
  const h = (s) => crypto.createHash('sha256').update(String(s)).digest()
  return typeof b === 'string' && crypto.timingSafeEqual(h(a), h(b))
}
let pass = secret()
const passUntil = Date.now() + PASS_MS
let session // given once, in exchange for the pass; lives in the page's memory only

let port = 0
const web = http.createServer({ maxHeaderSize: 8192, requestTimeout: 10000, headersTimeout: 5000 }, (req, res) => {
  const home = `127.0.0.1:${port}`
  const nonce = crypto.randomBytes(16).toString('base64')
  const send = (status, body, type = 'application/json') => {
    res.writeHead(status, {
      'Content-Type': `${type}; charset=utf-8`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`,
    })
    res.end(body)
  }
  const no = () => send(403, '{"ok":false,"why":"REFUSED"}')
  // A fixed Host stops a website from pointing its own name at this computer.
  if (req.headers.host !== home) return no()
  if (req.method === 'GET' && req.url === '/') return send(200, PAGE.replaceAll('@NONCE@', nonce), 'text/html')
  if (req.method !== 'POST' || req.headers.origin !== `http://${home}` || req.headers['content-type'] !== 'application/json') return no()
  let body = ''
  let big = false
  req.setEncoding('utf8')
  req.on('data', (d) => { body += d; if (body.length > MAX_BODY && !big) { big = true; no(); req.destroy() } })
  req.on('error', () => {})
  req.on('end', async () => {
    if (big) return
    let b
    try { b = JSON.parse(body) } catch { return no() }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return no()
    if (req.url === '/start') {
      if (!pass || Date.now() > passUntil || !same(pass, b.pass)) return no()
      pass = undefined
      session = secret()
      try { fs.rmSync(startFile, { force: true }) } catch {}
      return send(200, JSON.stringify({ ok: true, session }))
    }
    if (req.url !== '/do' || !session || !same(session, req.headers['x-at1c-session'])) return no()
    if (!Object.prototype.hasOwnProperty.call(PAGE_MAY, b.do)) return no()
    const r = await askHelper(PAGE_MAY[b.do](b))
    if (!res.destroyed) send(200, JSON.stringify(forPage(r)))
  })
})

// ── One window at a time ────────────────────────────────────────────────────────────────────────────────────────
const runtime = process.env.XDG_RUNTIME_DIR // the system's private folder for this user, kept in memory, not on disk
if (!runtime) quit('AT1C needs a normal desktop login to open its window.')
const base = path.join(runtime, 'at1c-window')
try { fs.mkdirSync(base, { mode: 0o700 }) } catch (e) { if (e.code !== 'EEXIST') quit(`Could not open AT1C (${e.code}).`) }
const st = fs.lstatSync(base)
if (!st.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o077)) quit('AT1C\'s private folder is not private. The window was not opened.')
const DOOR = path.join(base, 'door.sock')
const started = Date.now()
let room // this window's own folder: the pass file and the empty browser profile
let startFile
let browser
let closing = false

const stopBrowser = (signal) => { try { process.kill(-browser.pid, signal) } catch {} }
const sweep = () => { for (const n of fs.readdirSync(base)) if (n.startsWith('w-')) try { fs.rmSync(path.join(base, n), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }) } catch {} }

function close(code = 0) {
  if (closing) return
  closing = true
  session = undefined; pass = undefined
  web.close(); web.closeAllConnections()
  if (browser && browser.exitCode === null) stopBrowser('SIGTERM')
  const end = () => {
    if (browser?.pid) stopBrowser('SIGKILL') // any part still running
    setTimeout(() => {
      sweep()
      door.close(() => process.exit(code))
      setTimeout(() => process.exit(code), 500)
    }, 150)
  }
  askHelper({ do: 'rest' }).then(() => { // closing the window rests the key: the next yes needs waking first
    if (!browser || browser.exitCode !== null || browser.signalCode !== null) return end()
    browser.once('exit', end)
    setTimeout(() => stopBrowser('SIGKILL'), 3000)
  })
}

const door = net.createServer((c) => { // another click on the icon
  c.on('error', () => {})
  if (Date.now() - started < DOUBLE_CLICK_MS) return c.end('OPENING\n')
  c.write('CLOSING\n')
  close()
})
function takeDoor(tries = 0) {
  door.once('error', (e) => {
    if (e.code !== 'EADDRINUSE' || tries > 40) quit(`Could not open AT1C (${e.code}).`)
    const c = net.connect(DOOR)
    let said = ''
    c.on('data', (d) => { said += d })
    c.on('error', (x) => { if (x.code === 'ECONNREFUSED') { try { fs.unlinkSync(DOOR) } catch {} } }) // left behind by a crash
    c.on('close', () => { if (said.startsWith('OPENING')) process.exit(0); setTimeout(() => takeDoor(tries + 1), 200) })
  })
  door.listen(DOOR)
}
// Set once, not at every try, or a second try would open two windows.
door.once('listening', () => { door.removeAllListeners('error'); door.on('error', () => {}); sweep(); openWindow() }) // sweep: left behind by a crash

// ── The clean browser ───────────────────────────────────────────────────────────────────────────────────────────
const FIREFOX_PREFS = {
  'extensions.enabledScopes': 1, 'extensions.autoDisableScopes': 15, 'xpinstall.enabled': false, // no add-ons
  'signon.rememberSignons': false, 'browser.formfill.enable': false, 'places.history.enabled': false,
  'browser.sessionstore.resume_from_crash': false, 'browser.sessionstore.privacy_level': 2,
  'browser.aboutwelcome.enabled': false, 'browser.startup.homepage_override.mstone': 'ignore', 'browser.startup.page': 0,
  'trailhead.firstrun.didSeeAboutWelcome': true, 'browser.shell.checkDefaultBrowser': false,
  'datareporting.policy.dataSubmissionEnabled': false, 'datareporting.healthreport.uploadEnabled': false,
  'toolkit.telemetry.enabled': false, 'app.normandy.enabled': false, 'network.captive-portal-service.enabled': false,
  'network.connectivity-service.enabled': false, 'network.proxy.type': 0,
}
function findBrowser() {
  const has = (n) => ['/usr/bin', '/usr/local/bin'].map((d) => path.join(d, n)).find((p) => fs.existsSync(p))
  const f = has('firefox')
  if (f) return { cmd: f, args: (profile, url) => ['--new-instance', '--no-remote', '--profile', profile, '--name', 'at1c', '--class', 'at1c', url] }
  const c = ['chromium-browser', 'chromium', 'google-chrome', 'brave-browser'].map(has).find(Boolean)
  if (c) return { cmd: c, args: (profile, url) => [`--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync', '--disable-background-networking', '--no-proxy-server', '--password-store=basic', '--window-size=760,860', `--app=${url}`] }
  return undefined
}
function openWindow() {
  web.on('error', (e) => quit(`Could not open AT1C (${e.code}).`))
  web.listen(0, '127.0.0.1', () => {
    port = web.address().port
    room = fs.mkdtempSync(path.join(base, 'w-'))
    startFile = path.join(room, 'start.html')
    // The browser is given this file's name, never the pass: command lines can be read by other users.
    fs.writeFileSync(startFile, `<!doctype html><meta charset="utf-8"><title>AT1C</title><script>location.replace(${JSON.stringify(`http://127.0.0.1:${port}/#${pass}`)})</script>`, { mode: 0o600 })
    if (process.env.AT1C_NO_BROWSER) return console.log(startFile) // for tests
    const b = findBrowser()
    if (!b) { console.error('No browser found.'); close(1); return }
    const profile = path.join(room, 'profile')
    fs.mkdirSync(profile, { mode: 0o700 })
    fs.writeFileSync(path.join(profile, 'user.js'), Object.entries(FIREFOX_PREFS).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n') + '\n')
    browser = spawn(b.cmd, b.args(profile, pathToFileURL(startFile).href), { stdio: 'ignore', detached: true }) // its own group, so all its parts can be stopped together
    browser.on('error', () => close(1))
    browser.on('exit', () => close(0)) // the human closed the window
  })
}
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => close(0))
process.on('exit', () => { if (browser && browser.exitCode === null) stopBrowser('SIGKILL') })
takeDoor()
