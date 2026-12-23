#!/usr/bin/env node
// npx @at1c/sdk setup : from nothing to your first yes. Makes your key, pins it for this folder, and lets a pretend
// agent ask you something. It never sends anything anywhere, and never prints or overwrites a secret key.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'

const [major, minor] = process.versions.node.split('.').map(Number)
if (major < 20 || (major === 20 && minor < 19) || (major === 22 && minor < 12) || major === 21) {
  console.error(`AT1C needs Node 20.19 or newer (22.12 or newer on Node 22). This is Node ${process.versions.node}.`)
  process.exit(1)
}
const { AT1C, LocalKeyApprover, sanitiseAuthority } = createRequire(import.meta.url)('../dist/index.js')

const USAGE = `AT1C: your AI agent asks, you answer, a signed receipt proves it.

  npx @at1c/sdk setup          make your key, set up this folder, and try your first yes
  npx @at1c/sdk try            try it again

Options for setup:
  --name <name>      the name on your key (default: local#me). For example did:web:example.com#user-1
  --gate <name>      the name of this gate (default: this folder's name)
  --no-try           set up only, without the first question`

const stop = (m) => { console.error('\nSTOP: ' + m); process.exit(1) }
const args = process.argv.slice(2)
const cmd = args.shift()
const opt = { name: undefined, gate: undefined, try: true }
while (args.length) {
  const a = args.shift()
  if (a === '--no-try') opt.try = false
  else if ((a === '--name' || a === '--gate') && args[0] && !args[0].startsWith('--')) opt[a.slice(2)] = args.shift()
  else { console.error(USAGE); process.exit(1) }
}
if (!['setup', 'try'].includes(cmd)) { console.log(USAGE); process.exit(cmd === undefined || cmd === 'help' || cmd === '--help' ? 0 : 1) }
for (const k of ['name', 'gate']) if (opt[k] !== undefined && !/^[\w.:#@/ -]{1,120}$/.test(opt[k])) stop(`--${k} may only use letters, numbers, spaces and . : # @ / _ -`)

const TRUST = 'trusted-keys.json'
const NOTE = 'at1c.json' // which key and gate this folder uses; no secrets
const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')
const readJson = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { stop(`${f} cannot be read (${e.code ?? 'not valid JSON'}). Nothing was changed.`) } }
const home = (f) => (f.startsWith(os.homedir() + path.sep) ? '~' + f.slice(os.homedir().length) : f)

/** Your secret key: kept in your home folder, outside every project, readable only by you. An existing one is reused. */
function ownKey(name) {
  const dir = path.join(os.homedir(), 'at1c-secrets')
  const file = path.join(dir, sanitiseAuthority(name) + '.mldsa65.json')
  let made = false
  if (!fs.existsSync(file)) {
    // Never make a new key where an old one is trusted but missing: the old one may be in your backup.
    if (fs.existsSync(TRUST) && Object.hasOwn(readJson(TRUST).keys ?? {}, name)) stop(`${TRUST} already trusts a key called "${name}", but ${home(file)} is missing. Put it back from your backup, or use --name to pick another name. Nothing was changed.`)
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const secret = { alg: 'ML-DSA-65', authority: name, created: iso(new Date()), seed_hex: crypto.randomBytes(32).toString('hex') }
    fs.writeFileSync(file, JSON.stringify(secret, null, 2) + '\n', { mode: 0o600, flag: 'wx' })
    made = true
  }
  const j = readJson(file)
  if (j.alg !== 'ML-DSA-65' || j.authority !== name || !/^[0-9a-f]{64}$/.test(j.seed_hex ?? '')) stop(`${home(file)} is not a key for "${name}". Nothing was changed.`)
  const from = new Date()
  const record = new LocalKeyApprover({ authority: name, seed: Uint8Array.from(Buffer.from(j.seed_hex, 'hex')), prompt: async () => false })
    .publicRecord(iso(from), iso(new Date(from.getTime() + 365 * 86400 * 1000)))
  return { file, made, record }
}

/** The public half goes in this folder's trust list. Other keys already there are left alone. */
function pin(name, record) {
  const t = fs.existsSync(TRUST) ? readJson(TRUST) : { allowed_algs: ['ML-DSA-65'], keys: {} }
  if (!Array.isArray(t.allowed_algs) || typeof t.keys !== 'object' || t.keys === null) stop(`${TRUST} is not a trust list. Nothing was changed.`)
  const old = Object.hasOwn(t.keys, name) ? t.keys[name] : undefined
  if (old && old.public_key !== record.public_key) stop(`${TRUST} already trusts a different key called "${name}". Nothing was changed. Use --name to pick another name.`)
  if (old) return false
  t.keys[name] = record
  fs.writeFileSync(TRUST, JSON.stringify(t, null, 2) + '\n')
  return true
}

/** receipts.json holds what you approved in plain view, so it must not be committed by accident. */
function ignore() {
  if (!fs.existsSync('.git') && !fs.existsSync('.gitignore')) return false
  const now = fs.existsSync('.gitignore') ? fs.readFileSync('.gitignore', 'utf8') : ''
  const add = ['receipts.json', '.at1c/'].filter((l) => !now.split(/\r?\n/).includes(l))
  if (add.length) fs.appendFileSync('.gitignore', (now && !now.endsWith('\n') ? '\n' : '') + add.join('\n') + '\n')
  return add.length > 0
}

async function firstYes(name, gate) {
  console.log('\nNow a pretend agent asks you something. Nothing real happens, whatever you answer.')
  if (!process.stdin.isTTY) return console.log('(Not a terminal, so there is nobody to ask. Run it yourself: npx @at1c/sdk try)')
  const at1c = new AT1C({ authority: name, audience: gate })
  const r = await at1c.enforce(
    { agentId: 'pretend-agent', action: 'say_hello', resource: 'your terminal', class: 'retriable', payload: { words: 'Hello, human.' } },
    (p) => console.log(`\n  The agent says: ${p.words}`),
  )
  if (r.status === 'approved') console.log(`\nYou said YES, so it ran. Your signed receipt: ${r.receipt.receipt_id}\nIt works once, for exactly that. It is kept in receipts.json.`)
  else if (r.reason === 'user_rejected') console.log(`\nYou said NO, so nothing ran. Your no is signed too: ${r.receipt.receipt_id}`)
  else stop(`the gate refused (${r.reason}). Nothing ran.`)
}

if (cmd === 'setup') {
  // A folder that is already set up keeps its own key name and gate name.
  const note = fs.existsSync(NOTE) ? readJson(NOTE) : undefined
  if (note && opt.name && opt.name !== note.authority) stop(`this folder already uses the key "${note.authority}" (${NOTE}). Nothing was changed.`)
  if (note && opt.gate && opt.gate !== note.audience) stop(`this folder is already the gate "${note.audience}" (${NOTE}). Nothing was changed.`)
  opt.name = note?.authority ?? opt.name ?? 'local#me'
  opt.gate = note?.audience ?? opt.gate ?? (path.basename(process.cwd()).replace(/[^\w.-]/g, '-') || 'my-gate')
  const { file, made, record } = ownKey(opt.name)
  const pinned = pin(opt.name, record)
  if (!note) fs.writeFileSync(NOTE, JSON.stringify({ authority: opt.name, audience: opt.gate }, null, 2) + '\n')
  const ignored = ignore()
  console.log(`${made ? 'Made your key' : 'Found your key'}:  ${home(file)}\n   ${made ? 'Back it up. ' : ''}Never share it, and never put it in a project.`)
  if (process.platform === 'win32') console.log('   On Windows, check that only your own account can open that file.')
  console.log(`${pinned ? 'This folder now trusts it' : 'This folder already trusts it'}:  ${TRUST} (public, safe to share)`)
  if (ignored) console.log('Git will ignore receipts.json and .at1c/, which hold what you approved.')
  if (opt.try) await firstYes(opt.name, opt.gate)
  console.log(`
In your own code (npm install @at1c/sdk):

  import { AT1C } from '@at1c/sdk'
  const at1c = new AT1C(${JSON.stringify({ authority: opt.name, audience: opt.gate }).replace(/"(\w+)":/g, ' $1: ').replace('}', ' }')})

  await at1c.enforce(
    { agentId: 'my-agent', action: 'send_email', resource: 'sam@example.com', payload: { text: 'Hi' } },
    (payload) => sendEmail(payload), // runs only if you say yes
  )

The key and your agent share one computer account here. That stops mistakes, not a hijacked agent.
To keep the key out of an agent's reach: https://github.com/at1c-protocol/at1c-protocol-official/tree/main/tools/helper`)
} else {
  if (!fs.existsSync(NOTE)) stop('this folder is not set up yet. Run: npx @at1c/sdk setup')
  const n = readJson(NOTE)
  await firstYes(n.authority, n.audience)
}
