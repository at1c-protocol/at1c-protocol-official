// AT1C audit command: re-check every receipt kept in .at1c/receipts/ (spec/repo-receipts.md section 7).
// Read-only: it changes nothing in the repository. Build the SDK first (cd packages/sdk && npm run build).
//
// Usage (from the repo root):
//   node tools/audit-receipts.mjs --repo-dir . --at main --repo <name> --branch main --audience <gate name> \
//     --keys trusted-keys.json (--revoked <revoked-receipts.json> | --no-revocations)
//
// --keys     the gate's pinned public keys: { "keys": { "<authority>": { alg, public_key, valid_from, valid_until, revoked } } }
// --revoked  a JSON array of revoked receipt ids (the gate's list). Say --no-revocations only if there truly is none.
// Exit code: 0 all receipts ok (or none yet); 1 something flagged or failed; 2 bad arguments.
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)
const usage = 'usage: node tools/audit-receipts.mjs --repo-dir . --at main --repo <name> --branch main --audience <gate name> --keys trusted-keys.json (--revoked <file> | --no-revocations)'

function args(argv) {
  const o = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--no-revocations') { o.noRevocations = true; continue }
    if (!a.startsWith('--') || i + 1 >= argv.length) return null
    o[a.slice(2)] = argv[++i]
  }
  return o
}
const a = args(process.argv.slice(2))
if (!a || !a['repo-dir'] || !a.at || !a.repo || !a.branch || !a.audience || !a.keys || (!a.revoked === !a.noRevocations)) {
  console.error(usage)
  process.exit(2)
}

let sdk
try {
  sdk = require(path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js'))
} catch {
  console.error('SDK not built. Run: cd packages/sdk && npm run build')
  process.exit(2)
}
if (typeof sdk.auditRepoReceipts !== 'function') {
  console.error('This SDK build has no audit command. Rebuild: cd packages/sdk && npm run build')
  process.exit(2)
}

const keysFile = JSON.parse(fs.readFileSync(a.keys, 'utf8'))
const pinned = keysFile.keys ?? keysFile
let revoked = () => new Set()
if (a.revoked) {
  // Read only: unlike the gate, the audit never creates the file. Missing or malformed = stop, never "none revoked".
  const list = JSON.parse(fs.readFileSync(a.revoked, 'utf8'))
  if (!Array.isArray(list) || !list.every((x) => typeof x === 'string')) {
    console.error(`${a.revoked}: must be a JSON array of receipt ids`)
    process.exit(2)
  }
  revoked = () => new Set(list)
}

const rep = sdk.auditRepoReceipts({
  repoDir: a['repo-dir'], at: a.at, repo: a.repo, branch: a.branch, audience: a.audience,
  pinned, allowedAlgs: ['ML-DSA-65'], revoked,
})

const short = (c) => (c ? c.slice(0, 12) : '-')
console.log(`AT1C receipt audit of ${a.repo}:${a.branch} at ${short(rep.at)}${a.noRevocations ? ' (no revocation list, by choice)' : ''}`)
if (rep.entries.length === 0) console.log('No receipts in .at1c/receipts/ yet.')
for (const e of rep.entries) {
  const word = e.status === 'ok' ? 'OK     ' : e.status === 'flagged' ? 'FLAGGED' : 'FAILED '
  console.log(`${word} ${e.receipt_id ?? e.path}  ${e.code}${e.detail ? ' - ' + e.detail : ''}`)
  if (e.status === 'ok') console.log(`        signed ${e.issued_at} by ${e.authority}; base ${short(e.base)} -> landed ${short(e.landed)}`)
}
const n = (s) => rep.entries.filter((e) => e.status === s).length
console.log(`${n('ok')} ok, ${n('flagged')} flagged, ${n('failed')} failed`)
process.exit(rep.ok ? 0 : 1)
