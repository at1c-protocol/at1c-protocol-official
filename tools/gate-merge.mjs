// AT1C approve-and-merge for a local enforcing set-up (spec/repo-receipts.md, spec/gate.md section 7).
// The AI agent runs as its own OS user, with no keys and no GitHub token, and can only push branches to an inbox.
// The owner runs this command: it takes the agent's branch from the inbox, shows the exact files, signs with the
// owner's approver key only if the owner types "yes", lets the merge gate check the receipt, and pushes to GitHub.
//
// Build the SDK first: cd packages/sdk && npm run build
//
//   node tools/gate-merge.mjs setup    one time: makes the gate folder (default ~/at1c-gate)
//   node tools/gate-merge.mjs merge <agent-branch>
//   node tools/gate-merge.mjs use-helper   one time: sign through the AT1C helper from now on (tools/helper)
//
// The gate folder holds: config.json, repo.git (the gate's own bare copy), pinned.json (PUBLIC keys only),
// revoked.json, nonces/ and denials/. It never holds the approver's secret: the key file is read when signing.
// AT1C_GATE_HOME overrides the folder (used by tests).
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import readline from 'node:readline'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const HOME = process.env.AT1C_GATE_HOME || path.join(os.homedir(), 'at1c-gate')
const CONFIG = path.join(HOME, 'config.json')
const REPO = path.join(HOME, 'repo.git')

const die = (msg, code = 1) => { console.error('STOP: ' + msg); process.exit(code) }
const git = (args, opts = {}) => execFileSync('git', args, { stdio: ['ignore', 'pipe', 'pipe'], ...opts }).toString().trim()
const gitOk = (args) => { try { git(args); return true } catch { return false } }

let sdk
try {
  sdk = require(path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
} catch {
  die('SDK not built. Run: cd packages/sdk && npm run build', 2)
}
for (const f of ['mergeWithReceipt', 'repoApprovalRequest', 'repoPayloadFor', 'auditRepoReceipts', 'LocalKeyApprover']) {
  if (typeof sdk[f] !== 'function') die(`this SDK build has no ${f}. Rebuild: cd packages/sdk && npm run build`, 2)
}

function readKeyFile(file) {
  const st = fs.statSync(file)
  if ((st.mode & 0o077) !== 0) die(`${file} can be read by others (mode ${(st.mode & 0o777).toString(8)}); run: chmod 600 ${file}`)
  const k = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (k.alg !== 'ML-DSA-65' || typeof k.authority !== 'string' || !/^[0-9a-f]{64}$/.test(k.seed_hex ?? '')) die(`${file} is not an ML-DSA-65 key file`)
  return { authority: k.authority, seed: new Uint8Array(Buffer.from(k.seed_hex, 'hex')) }
}

function ask(text) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
    rl.question(text, (a) => { rl.close(); resolve(a.trim()) })
  })
}

// ── setup ──────────────────────────────────────────────────────────────────────────────────────────────────────
function setup(argv) {
  const opt = Object.fromEntries(argv.map((a, i) => (a.startsWith('--') ? [a.slice(2), argv[i + 1]] : null)).filter(Boolean))
  if (fs.existsSync(CONFIG)) die(`${CONFIG} already exists; setup runs once`)
  const cfg = {
    audience: opt.audience ?? 'at1c-protocol-official', // the gate's name (owner decision, 1 Dec 2026)
    repo: opt.repo ?? 'at1c-protocol-official',
    branch: opt.branch ?? 'main',
    agent_id: opt['agent-id'] ?? 'agent', // the OS user the AI agent runs as
    inbox: opt.inbox ?? '/srv/at1c/inbox.git',
    github: opt.github ?? 'https://github.com/at1c-protocol/at1c-protocol-official.git',
    key_file: opt['key-file'] ?? path.join(os.homedir(), 'at1c-secrets', 'did_web_at1c.com_mora-1.mldsa65.json'),
  }
  const trusted = opt.pinned ?? 'trusted-keys.json'
  // The public record to pin must be exactly the public half of the approver key.
  const { authority, seed } = readKeyFile(cfg.key_file)
  const all = JSON.parse(fs.readFileSync(trusted, 'utf8'))
  const rec = (all.keys ?? all)[authority]
  if (!rec) die(`${trusted} has no entry for ${authority}`)
  const derived = new sdk.LocalKeyApprover({ authority, seed, prompt: async () => false }).publicRecord(rec.valid_from, rec.valid_until)
  if (derived.public_key !== rec.public_key) die(`the public key in ${trusted} does not match ${cfg.key_file}`)

  fs.mkdirSync(HOME, { recursive: true, mode: 0o700 })
  fs.chmodSync(HOME, 0o700)
  fs.writeFileSync(path.join(HOME, 'pinned.json'), JSON.stringify({ [authority]: rec }, null, 2) + '\n', { mode: 0o600 })
  sdk.fileRevocationList(path.join(HOME, 'revoked.json')) // creates [] if missing
  new sdk.FileNonceStore(path.join(HOME, 'nonces'))
  fs.mkdirSync(path.join(HOME, 'denials'), { recursive: true, mode: 0o700 })
  git(['init', '-q', '--bare', '-b', cfg.branch, REPO])
  git(['-C', REPO, 'remote', 'add', 'origin', cfg.github])
  git(['-C', REPO, 'fetch', '-q', 'origin', `+refs/heads/${cfg.branch}:refs/heads/${cfg.branch}`])
  fs.writeFileSync(CONFIG, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 })
  console.log(`Gate ready in ${HOME}`)
  console.log(`  name (audience): ${cfg.audience}`)
  console.log(`  protects:        ${cfg.repo}:${cfg.branch} at ${git(['-C', REPO, 'rev-parse', '--short=12', cfg.branch])}`)
  console.log(`  pinned key:      ${authority} (public only)`)
  console.log(`  inbox:           ${cfg.inbox}`)
}

// ── merge ──────────────────────────────────────────────────────────────────────────────────────────────────────
async function merge(argv) {
  const agentBranch = argv[0]
  if (!fs.existsSync(CONFIG)) die('no gate yet; run: node tools/gate-merge.mjs setup')
  const cfg = JSON.parse(fs.readFileSync(CONFIG, 'utf8'))
  if (typeof agentBranch !== 'string' || agentBranch.startsWith('-') || !gitOk(['check-ref-format', '--branch', agentBranch])) {
    die('usage: node tools/gate-merge.mjs merge <agent-branch>', 2)
  }
  const main = `refs/heads/${cfg.branch}`

  // 1. Follow GitHub: the gate's main may only move forward to GitHub's main.
  git(['-C', REPO, 'fetch', '-q', 'origin', `+refs/heads/${cfg.branch}:refs/remotes/origin/${cfg.branch}`])
  const gh = git(['-C', REPO, 'rev-parse', `refs/remotes/origin/${cfg.branch}`])
  const ours = git(['-C', REPO, 'rev-parse', main])
  if (gh !== ours) {
    if (!gitOk(['-C', REPO, 'merge-base', '--is-ancestor', ours, gh])) die(`GitHub's ${cfg.branch} and the gate's have gone separate ways; sort that out by hand first`)
    git(['-C', REPO, 'update-ref', main, gh, ours])
  }

  // 2. Take the agent's branch from the inbox. The inbox belongs to the agent's user, so git's safe.directory is
  //    granted for this one fetch only, never as a lasting setting.
  const agentRef = `refs/agent/${agentBranch}`
  git(['-C', REPO, '-c', `safe.directory=${cfg.inbox}`, 'fetch', '-q', '--no-tags', cfg.inbox, `+refs/heads/${agentBranch}:${agentRef}`])
  const work = git(['-C', REPO, 'rev-parse', `${agentRef}^{commit}`])
  const base = git(['-C', REPO, 'rev-parse', main])
  if (!gitOk(['-C', REPO, 'merge-base', '--is-ancestor', base, work])) {
    die(`the agent's branch does not start from the latest ${cfg.branch}; the agent must update it first (fast-forward only)`)
  }

  // 2b. Secret scan of the agent's commits, with the same tool as the owner's pre-commit hook, before anyone is
  //     asked to approve. Fails closed: no scan, no approval request.
  try {
    execFileSync('gitleaks', ['git', '--no-banner', '--redact', '-v', `--log-opts=${base}..${work}`, REPO], { stdio: 'inherit' })
  } catch (e) {
    if (e.code === 'ENOENT') die('gitleaks is not installed; the gate will not ask for approval without a secret scan')
    if (e.status === 1) die("gitleaks found possible secrets in the agent's commits (above). Nothing signed, nothing merged.")
    die(`gitleaks could not run (exit ${e.status}). Nothing signed, nothing merged.`)
  }

  // 3. The exact finished files, shown to the owner by the Approver from the copy that gets signed.
  const payload = sdk.repoPayloadFor(REPO, main, agentRef)
  console.log(`To read the full change first:  git -C ${REPO} diff ${cfg.branch} ${agentRef}\n`)
  const request = sdk.repoApprovalRequest({
    audience: cfg.audience, repo: cfg.repo, branch: cfg.branch, agent_id: cfg.agent_id, agent_public_key: '', payload,
  })
  let bundle
  if (cfg.approver === 'helper') {
    bundle = await signWithHelper(request)
  } else {
    const { authority, seed } = readKeyFile(cfg.key_file)
    const approver = new sdk.LocalKeyApprover({
      authority, seed,
      prompt: async (text) => {
        console.log(text + '\n')
        return (await ask('Approve this merge? Type yes to approve, anything else to deny: ')) === 'yes'
      },
    })
    seed.fill(0)
    bundle = await approver.approve(request)
  }
  const id = bundle.receipt.receipt_id
  if (bundle.receipt.decision !== 'approved') {
    const f = path.join(HOME, 'denials', `${id}.json`)
    fs.writeFileSync(f, JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600 })
    console.log(`DENIED. Signed denial kept at ${f}. Nothing merged.`)
    return
  }

  // 4. The receipt goes on top of the agent's work, as one new file (a temporary worktree, removed afterwards).
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-gate-'))
  let source
  try {
    git(['-C', REPO, 'worktree', 'add', '-q', '--detach', tmp, work])
    const rel = sdk.receiptPathFor(id)
    fs.mkdirSync(path.join(tmp, path.dirname(rel)), { recursive: true })
    fs.writeFileSync(path.join(tmp, rel), JSON.stringify(bundle, null, 2) + '\n')
    git(['-C', tmp, 'add', '-f', '--', rel]) // -f: many repos ignore .at1c/ (the SDK's private nonce files); the receipt itself must be committed
    git(['-C', tmp, 'commit', '-q', '-m', `at1c: receipt ${id}`])
    source = git(['-C', tmp, 'rev-parse', 'HEAD'])
  } finally {
    try { git(['-C', REPO, 'worktree', 'remove', '--force', tmp]) } catch { fs.rmSync(tmp, { recursive: true, force: true }) }
  }

  // 5. The merge gate: rebuilds the files from git, checks the receipt, spends it, moves main (fast-forward only).
  const gate = new sdk.Gate({
    audience: cfg.audience,
    pinned: JSON.parse(fs.readFileSync(path.join(HOME, 'pinned.json'), 'utf8')),
    allowedAlgs: ['ML-DSA-65'],
    nonces: new sdk.FileNonceStore(path.join(HOME, 'nonces')),
    revoked: sdk.fileRevocationList(path.join(HOME, 'revoked.json')),
  })
  const out = await sdk.mergeWithReceipt({ repoDir: REPO, repo: cfg.repo, gate }, { branch: cfg.branch, source, agent_id: cfg.agent_id })
  if (out.status !== 'merged') die(`gate refused: ${out.code}${out.detail ? ' - ' + out.detail : ''}. Nothing merged.`)
  console.log(`MERGED by the gate: ${out.from.slice(0, 12)} -> ${out.to.slice(0, 12)}, receipt ${id}`)

  // 6. Publish: only the owner's own GitHub login can do this; the agent has none.
  execFileSync('git', ['-C', REPO, 'push', 'origin', `${main}:${main}`], { stdio: 'inherit' })
  git(['-C', REPO, 'update-ref', '-d', agentRef])

  // 7. Re-check every receipt now in the repository.
  const pinned = JSON.parse(fs.readFileSync(path.join(HOME, 'pinned.json'), 'utf8'))
  const rep = sdk.auditRepoReceipts({
    repoDir: REPO, at: main, repo: cfg.repo, branch: cfg.branch, audience: cfg.audience,
    pinned, allowedAlgs: ['ML-DSA-65'], revoked: sdk.fileRevocationList(path.join(HOME, 'revoked.json')),
  })
  const n = (s) => rep.entries.filter((e) => e.status === s).length
  console.log(`Audit of all receipts: ${n('ok')} ok, ${n('flagged')} flagged, ${n('failed')} failed`)
  for (const e of rep.entries.filter((x) => x.status !== 'ok')) console.log(`  ${e.status.toUpperCase()} ${e.receipt_id ?? e.path} ${e.code}${e.detail ? ' - ' + e.detail : ''}`)
}

// ── the AT1C helper ─────────────────────────────────────────────────────────────────────────────────────────────
// The key lives in the helper's own account. The gate sends it the request; the helper writes the text, the owner
// reads it here and types the 6-digit code; the helper signs only then, and hands back the bundle.
const helper = () => {
  try { return require('/usr/lib/at1c/client.cjs') } catch { die('the AT1C helper is not installed (tools/helper/install.sh)') }
}

const pause = (ms) => new Promise((r) => setTimeout(r, ms))

/** If the AT1C window is open, the owner answers there. Returns nothing if it is not, and the terminal is used. */
async function signInWindow(h, request) {
  let r
  let told = false
  for (;;) {
    const s = await h.ask({ do: 'status' })
    if (!s.window) return undefined
    if (s.state === 'none') die('the helper holds no key')
    if (s.state === 'open') {
      r = await h.ask({ do: 'sign', request, window: true })
      if (r.ok) break
      if (r.why !== 'resting' && r.why !== 'locked') die(`the helper would not show the request (${r.why}). Nothing signed, nothing merged.`)
    }
    if (!told) console.log('Your key is not open yet. Type your code in the AT1C window to open it.')
    told = true
    await pause(1000)
  }
  if (r.room) return waitForRoom(h, r)
  if (!r.window) return undefined // closed in that very moment: the terminal asks afresh
  console.log(r.text + '\n\nThe same request is in the AT1C window. Answer it there. Take as long as you like.')
  let open = true
  for (;;) {
    const a = await h.ask({ do: 'collect', id: r.id })
    if (a.ok) return a.bundle
    if (a.why !== 'WAITING') die(`the request is no longer with the helper (${a.why}). Nothing approved, nothing merged.`)
    if (open && !a.window) console.log('The AT1C window is closed. Click the icon to open it again, or press Ctrl+C to stop.')
    open = a.window
    await pause(1000)
  }
}

/** A big decision: the helper takes a yes only in the quiet room. */
async function waitForRoom(h, r) {
  console.log(r.text + '\n\nThis is a BIG decision, so it waits for you in the quiet room.\nPress Ctrl + Alt + F9 (on some laptops, hold Fn as well). Look for your room sign before you type your code.\nTake as long as you like. To stop, press Ctrl+C here.')
  let live = true
  for (;;) {
    const a = await h.ask({ do: 'collect', id: r.id })
    if (a.ok) return a.bundle
    if (a.why !== 'WAITING') die(`the request is no longer with the helper (${a.why}). Nothing approved, nothing merged.`)
    if (live && !a.room_live) console.log('The quiet room is not running, so this has to wait.')
    live = a.room_live
    await pause(1000)
  }
}

async function signWithHelper(request) {
  const h = helper()
  const inWindow = await signInWindow(h, request)
  if (inWindow) return inWindow
  await h.openKey('your approver key')
  let r = await h.ask({ do: 'sign', request })
  if (!r.ok && r.why === 'resting') { await h.openKey('your approver key'); r = await h.ask({ do: 'sign', request }) }
  if (!r.ok) die(`the helper would not show the request (${r.why}). Nothing signed, nothing merged.`)
  if (r.room) return waitForRoom(h, r)
  console.log(r.text + '\n')
  const yes = (await ask('Approve this merge? Type yes to approve, anything else to deny: ')) === 'yes'
  for (;;) {
    const a = await h.ask(yes ? { do: 'answer', id: r.id, digest: r.digest, yes: true, code: await h.askCode('Your 6-digit code, to say yes: ') }
      : { do: 'answer', id: r.id, digest: r.digest, yes: false })
    if (a.ok) return a.bundle
    if (a.why === 'wrong') { console.log(`That code is not right. Tries left: ${a.tries_left}`); continue }
    if (a.why === 'resting') { await h.openKey('your approver key'); continue }
    if (a.why === 'locked') die('LOCKED after three wrong codes. Nothing approved, nothing merged.')
    die(`the helper said ${a.why}. Nothing approved, nothing merged.`)
  }
}

/** One time: check the helper holds the very key this gate trusts, then sign through it from now on. */
async function useHelper() {
  if (!fs.existsSync(CONFIG)) die('no gate yet; run: node tools/gate-merge.mjs setup')
  const cfg = JSON.parse(fs.readFileSync(CONFIG, 'utf8'))
  const h = helper()
  await h.openKey('your approver key')
  const p = await h.ask({ do: 'public' })
  if (!p.ok) die(`the helper said ${p.why}`)
  const pinned = JSON.parse(fs.readFileSync(path.join(HOME, 'pinned.json'), 'utf8'))
  if (pinned[p.authority]?.public_key !== p.record.public_key) die(`the helper's key (${p.authority}) is not the key this gate trusts. Nothing changed.`)
  await h.ask({ do: 'rest' })
  cfg.approver = 'helper'
  fs.writeFileSync(CONFIG, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 })
  console.log(`From now on this gate signs through the AT1C helper, with ${p.authority}.`)
}

const [cmd, ...rest] = process.argv.slice(2)
if (cmd === 'setup') setup(rest)
else if (cmd === 'merge') await merge(rest)
else if (cmd === 'use-helper') await useHelper()
else die('usage: node tools/gate-merge.mjs setup | merge <agent-branch> | use-helper', 2)
