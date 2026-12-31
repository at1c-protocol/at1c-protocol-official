#!/usr/bin/env node
// npx @at1c/sdk setup : from nothing to your first yes. Makes your key, pins it for this folder, and lets a pretend
// agent ask you something. It never sends anything anywhere, and never prints or overwrites a secret key.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import readline from 'node:readline'
import { execFileSync } from 'node:child_process'

const [major, minor] = process.versions.node.split('.').map(Number)
if (major < 20 || (major === 20 && minor < 19) || (major === 22 && minor < 12) || major === 21) {
  console.error(`AT1C needs Node 20.19 or newer (22.12 or newer on Node 22). This is Node ${process.versions.node}.`)
  process.exit(1)
}
const sdk = createRequire(import.meta.url)('../dist/index.js')
const { AT1C, LocalKeyApprover, sanitiseAuthority } = sdk

const USAGE = `AT1C: your AI agent asks, you answer, a signed receipt proves it.

  npx @at1c/sdk setup          make your key, set up this folder, and try your first yes
  npx @at1c/sdk try            try it again
  npx @at1c/sdk merge <branch> read what your agent changed, say yes, merge it with a signed receipt

Options for setup:
  --name <name>      the name on your key (default: local#me). For example did:web:example.com#user-1
  --gate <name>      the name of this gate (default: this folder's name)
  --no-try           set up only, without the first question`

const stop = (m) => { console.error('\nSTOP: ' + m); process.exit(1) }
const args = process.argv.slice(2)
const cmd = args.shift()
const opt = { name: undefined, gate: undefined, try: true }
const branchArg = cmd === 'merge' ? args.shift() : undefined
while (args.length) {
  const a = args.shift()
  if (a === '--no-try') opt.try = false
  else if ((a === '--name' || a === '--gate') && args[0] && !args[0].startsWith('--')) opt[a.slice(2)] = args.shift()
  else { console.error(USAGE); process.exit(1) }
}
if (!['setup', 'try', 'merge'].includes(cmd)) { console.log(USAGE); process.exit(cmd === undefined || cmd === 'help' || cmd === '--help' ? 0 : 1) }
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

/** Read the agent's branch, ask you, sign, and move your branch forward to exactly what you read.
 *  It works on a throwaway bare copy, and trusts only the public half of your own key, never a file in the project.
 *  LIMIT: it shares one computer account with the agent, so it records your yes; it cannot stop a git merge by hand. */
async function mergeBranch(agentBranch) {
  const git = (dir, a) => execFileSync('git', ['-C', dir, ...a], { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim()
  const ok = (dir, a) => { try { git(dir, a); return true } catch { return false } }
  if (!agentBranch || agentBranch.startsWith('-')) stop('say which branch: npx @at1c/sdk merge <branch>')
  if (!process.stdin.isTTY) stop('a human must answer this, in a terminal. Nothing merged.')
  if (!ok('.', ['rev-parse', '--show-toplevel'])) stop('this is not a git project.')
  const top = git('.', ['rev-parse', '--show-toplevel'])
  process.chdir(top)
  if (!fs.existsSync(NOTE)) stop('this project is not set up yet. Run: npx @at1c/sdk setup --no-try')
  const { authority, audience } = readJson(NOTE)
  if (!ok(top, ['symbolic-ref', '--short', 'HEAD'])) stop('go to the branch you want to merge into first.')
  const branch = git(top, ['symbolic-ref', '--short', 'HEAD'])
  if (git(top, ['status', '--porcelain', '--untracked-files=no'])) stop('you have changes that are not committed (setup may have added two lines to .gitignore). Commit them first.')
  if (!ok(top, ['rev-parse', '--verify', '--quiet', `refs/heads/${agentBranch}`])) stop(`there is no branch called "${agentBranch}".`)
  if (!ok(top, ['merge-base', '--is-ancestor', branch, agentBranch])) stop(`"${agentBranch}" does not start from the latest ${branch}. Ask your agent to update it first.`)

  const keyFile = path.join(os.homedir(), 'at1c-secrets', sanitiseAuthority(authority) + '.mldsa65.json')
  if (!fs.existsSync(keyFile)) stop(`your key ${home(keyFile)} is missing. Nothing merged.`)
  const { record } = ownKey(authority)

  // Spent and cancelled receipts are remembered in your home folder, one place for each project.
  const state = path.join(os.homedir(), 'at1c-gate', crypto.createHash('sha256').update(top).digest('hex').slice(0, 16))
  fs.mkdirSync(path.join(state, 'denials'), { recursive: true, mode: 0o700 })
  const revoked = sdk.fileRevocationList(path.join(state, 'revoked.json'))
  const nonces = new sdk.FileNonceStore(path.join(state, 'nonces'))

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-merge-'))
  const bare = path.join(tmp, 'gate.git')
  const work = path.join(tmp, 'work')
  process.on('exit', () => fs.rmSync(tmp, { recursive: true, force: true }))
  try {
    execFileSync('git', ['clone', '-q', '--bare', top, bare], { stdio: 'pipe' })
    const tip = git(bare, ['rev-parse', `refs/heads/${agentBranch}`])
    const repo = path.basename(top).replace(/[^\w.-]/g, '-') || 'project'
    const payload = sdk.repoPayloadFor(bare, `refs/heads/${branch}`, tip)
    console.log(`To read the full change first, in another terminal:  git diff ${branch} ${agentBranch}\n`)
    const seed = Uint8Array.from(Buffer.from(readJson(keyFile).seed_hex, 'hex'))
    const approver = new LocalKeyApprover({
      authority, seed,
      prompt: (text) => new Promise((resolve) => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
        console.log(text + '\n')
        rl.question('Type yes to merge, anything else to refuse: ', (a) => { rl.close(); resolve(a.trim() === 'yes') })
      }),
    })
    seed.fill(0)
    const bundle = await approver.approve(sdk.repoApprovalRequest({ audience, repo, branch, agent_id: 'agent', agent_public_key: '', payload }))
    const id = bundle.receipt.receipt_id
    const json = JSON.stringify(bundle, null, 2) + '\n'
    if (bundle.receipt.decision !== 'approved') {
      const f = path.join(state, 'denials', `${id}.json`)
      fs.writeFileSync(f, json, { mode: 0o600 })
      return console.log(`\nRefused. Nothing merged. Your signed no: ${home(f)}`)
    }
    git(bare, ['worktree', 'add', '-q', '--detach', work, tip])
    const rel = sdk.receiptPathFor(id)
    fs.mkdirSync(path.join(work, path.dirname(rel)), { recursive: true })
    fs.writeFileSync(path.join(work, rel), json)
    git(work, ['add', '-f', '--', rel])
    git(work, ['commit', '-q', '-m', `at1c: receipt ${id}`])
    const source = git(work, ['rev-parse', 'HEAD'])
    const gate = new sdk.Gate({ audience, pinned: { [authority]: record }, allowedAlgs: ['ML-DSA-65'], nonces, revoked })
    const out = await sdk.mergeWithReceipt({ repoDir: bare, repo, gate }, { branch, source, agent_id: 'agent' })
    if (out.status !== 'merged') stop(`the gate refused (${out.code}). Nothing merged.`)
    git(top, ['fetch', '-q', '--no-tags', bare, `refs/heads/${branch}`])
    if (git(top, ['rev-parse', 'FETCH_HEAD']) !== out.to || !ok(top, ['merge', '-q', '--ff-only', out.to])) stop(`your ${branch} could not be moved forward. Nothing merged; run it again.`)
    console.log(`\nMerged. Your receipt is in the project: ${rel}`)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

if (cmd === 'merge') await mergeBranch(branchArg)
else if (cmd === 'setup') {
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
