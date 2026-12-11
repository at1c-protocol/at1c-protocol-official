// Make an SLH-DSA-SHA2-192s PARTNER key for an existing ML-DSA-65 approver key (spec/approval-modes.md section 6).
// Together they form a dual key that can sign approval-mode records, cancels and gate policies.
//
// Usage: node tools/new-partner-key.mjs <authority-id> [secrets-dir]
//   e.g. node tools/new-partner-key.mjs "did:web:at1c.com#mora-1"
//
// The secret seed goes to a 0600 file (default ~/at1c-secrets) and is NEVER printed. Back it up the same way as the
// ML-DSA key (paper passphrase, off-laptop copy, proven to open). The public half is printed: add it to the
// authority's pinned record as "slh_dsa_sha2_192s". Making the key takes a second or two.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa.js'

const authority = process.argv[2]
if (!authority) { console.error('usage: node tools/new-partner-key.mjs <authority-id> [secrets-dir]'); process.exit(1) }
const dir = process.argv[3] || path.join(os.homedir(), 'at1c-secrets')
fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
const file = path.join(dir, authority.replace(/[^A-Za-z0-9._-]/g, '_') + '.slhdsa192s.json')
if (fs.existsSync(file)) { console.error('Refusing to overwrite ' + file); process.exit(1) }

const seed = crypto.randomBytes(72) // SLH-DSA-SHA2-192s: 3 x 24 bytes
const { publicKey } = slh_dsa_sha2_192s.keygen(seed)
const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')
fs.writeFileSync(file, JSON.stringify({
  alg: 'SLH-DSA-SHA2-192s', partner_of: authority, created: iso(new Date()), seed_hex: seed.toString('hex'),
}, null, 2) + '\n', { mode: 0o600 })

const pub = Buffer.from(publicKey).toString('base64url')
console.log('Secret saved to: ' + file + '  (back this up; never commit it)')
console.log('Public key fingerprint (sha256): ' + crypto.createHash('sha256').update(publicKey).digest('hex').slice(0, 16) + '…')
console.log('\nAdd this field to the pinned record for ' + JSON.stringify(authority) + ':\n')
console.log(JSON.stringify({ slh_dsa_sha2_192s: pub }, null, 2))
