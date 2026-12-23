#!/usr/bin/env node
// AT1C agent registration, certificate format 1 (spec/agent-certificate.md).
// Build the SDK first:  cd packages/sdk && npx tsc -p tsconfig.sdk.json
//   node register-agent.js register --pubkey <hex|b64url> --name <n> --owner <authority> --permissions a,b [--tier standard]
//   node register-agent.js list
//   node register-agent.js verify <agent_id>
//   node register-agent.js revoke <agent_id>
//   node register-agent.js check-request <request.json>   (web request: check the agent's proof; issues nothing)
//   node register-agent.js issue-request <request.json>   (web request: check, show, ask yes/no, then issue)
// Registry records (agents.json, revoked-agents.json, certs/, refused/) live OUTSIDE the repo in
// ~/at1c-registry (override with AT1C_REGISTRY_DIR). The repo's own agents.json is not used.
// The registry secret lives OUTSIDE the repo (default ~/at1c-secrets). Create it with:
//   node tools/new-authority-key.mjs "did:web:at1c.com#registry-1"
// Or, better, inside the AT1C helper (tools/helper, import-key.cjs): when the key file is not there and the helper is
// installed, the helper shows the certificate and signs it only after the owner types their 6-digit code.
'use strict'
const fs = require('fs')
const os = require('os')
const path = require('path')
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js')
const { jcs } = require('./packages/sdk/dist/src/verify')
const { agentIdFor, verifyAgentCertificateV1 } = require('./packages/sdk/dist/src/agentCert')

const REGISTRY_DIR = process.env.AT1C_REGISTRY_DIR || path.join(os.homedir(), 'at1c-registry')
const AGENTS_FILE = process.env.AT1C_AGENTS_FILE || path.join(REGISTRY_DIR, 'agents.json')
const REVOKED_FILE = process.env.AT1C_REVOKED_FILE || path.join(REGISTRY_DIR, 'revoked-agents.json')
const TRUST_FILE = process.env.AT1C_TRUSTED_REGISTRY_KEYS || path.join(__dirname, 'trusted-registry-keys.json')
const KEY_FILE = process.env.AT1C_REGISTRY_KEY_FILE ||
  path.join(os.homedir(), 'at1c-secrets', 'did_web_at1c.com_registry-1.mldsa65.json')
const TIERS = ['free', 'standard', 'enterprise']
const CERT_DAYS = 365

const die = (msg) => { console.error('ERROR: ' + msg); process.exit(1) }
const b64u = (buf) => Buffer.from(buf).toString('base64url')
const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback
  try {
    return JSON.parse(fs.readFileSync(file, 'utf-8'))
  } catch (e) {
    return die(`${file} exists but is not valid JSON (${e.message}). Fix or restore it. Nothing was changed.`)
  }
}

function writeJsonAtomic(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.tmp-${process.pid}`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n')
  fs.renameSync(tmp, file)
}

function loadAgents() {
  const a = readJson(AGENTS_FILE, [])
  if (!Array.isArray(a)) die(`${AGENTS_FILE} must contain a JSON array.`)
  return a
}

function loadTrust() {
  const t = readJson(TRUST_FILE, null)
  if (!t || !Array.isArray(t.allowed_algs) || typeof t.keys !== 'object' || t.keys === null) {
    die(`No valid trusted registry keys at ${TRUST_FILE}.`)
  }
  return t
}

function loadRegistryKey() {
  if (!fs.existsSync(KEY_FILE)) die(`Registry key not found at ${KEY_FILE}. Create it with tools/new-authority-key.mjs.`)
  if (fs.statSync(KEY_FILE).mode & 0o077) die(`${KEY_FILE} is readable by others. Run: chmod 600 "${KEY_FILE}"`)
  const k = readJson(KEY_FILE, null)
  if (!k || k.alg !== 'ML-DSA-65') die('Registry key file is not an ML-DSA-65 key (an old Ed25519 file will not work).')
  if (typeof k.authority !== 'string' || !/^[0-9a-f]{64}$/.test(k.seed_hex || '')) die('Registry key file is malformed.')
  const { publicKey, secretKey } = ml_dsa65.keygen(Buffer.from(k.seed_hex, 'hex'))
  return { authority: k.authority, publicKey, secretKey }
}

function parseAgentPubkey(s) {
  let buf
  if (/^[0-9a-fA-F]+$/.test(s) && s.length === 3904) buf = Buffer.from(s, 'hex')
  else if (/^[A-Za-z0-9_-]+$/.test(s)) buf = Buffer.from(s, 'base64url')
  else die('--pubkey must be hex or base64url.')
  if (buf.length !== 1952) die(`Agent public key must be an ML-DSA-65 key (1952 bytes), got ${buf.length}.`)
  return b64u(buf)
}

function flag(args, name) {
  const i = args.indexOf(name)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined
}

function state(cert, revoked) {
  if (revoked.has(cert.agent_id)) return 'revoked'
  return Date.now() >= Date.parse(cert.expires_at) ? 'expired' : 'active'
}

async function register(args) {
  const pubkey = flag(args, '--pubkey')
  const name = flag(args, '--name')
  const owner = flag(args, '--owner')
  const permsRaw = flag(args, '--permissions')
  const tier = flag(args, '--tier') || 'standard'
  if (!pubkey || !name || !owner || !permsRaw) die('register needs --pubkey --name --owner --permissions')
  if (!TIERS.includes(tier)) die(`--tier must be one of: ${TIERS.join(', ')}`)
  const permissions = [...new Set(permsRaw.split(',').map((p) => p.trim()).filter(Boolean))].sort()
  if (permissions.length === 0) die('--permissions must list at least one action type.')

  const agentKey = parseAgentPubkey(pubkey)
  const cert = await issueCertificate({ agentKey, name, owner, permissions, tier, via: 'command-line' })
  console.log('Registered.\n  agent_id : ' + cert.agent_id + '\n  name     : ' + name + '\n  owner    : ' + owner +
    '\n  tier     : ' + tier + '\n  perms    : ' + permissions.join(', ') + '\n  expires  : ' + cert.expires_at)
  console.log('\nNote: the command-line path does not prove you control the agent\'s private key (spec/agent-certificate.md section 6).')
}

// The registry key held by the AT1C helper: the one the trust file pins.
const HELPER = '/usr/lib/at1c/client.cjs'
async function helperRegistryKey(trust) {
  const h = require(HELPER)
  await h.openKey('your key')
  const p = await h.ask({ do: 'public' })
  if (!p.ok) die(`the helper said ${p.why}`)
  const k = (p.ring || []).find((x) => x.alg === 'ML-DSA-65' && trust.keys[x.label] && trust.keys[x.label].public_key === x.public_key)
  if (!k) die('the helper holds no registry key that the trust file lists. Nothing was issued.')
  return { authority: k.label, helper: h }
}

async function signWithHelper(h, cert) {
  let r = await h.ask({ do: 'sign-cert', cert })
  if (!r.ok && r.why === 'resting') { await h.openKey('your key'); r = await h.ask({ do: 'sign-cert', cert }) }
  if (!r.ok) die(`the helper would not show the certificate (${r.why}). Nothing was issued.`)
  console.log('\n' + r.text + '\n')
  if (r.room) {
    console.log('A new agent is a BIG decision, so it waits for you in the quiet room.\nPress Ctrl + Alt + F9 (on some laptops, hold Fn as well). Look for your room sign before you type your code.\nTo stop, press Ctrl+C here.')
    for (;;) {
      const a = await h.ask({ do: 'collect', id: r.id })
      if (a.ok && a.signature) return a.signature
      if (a.ok) die('you said no. Nothing was issued.')
      if (a.why !== 'WAITING') die(`the request is no longer with the helper (${a.why}). Nothing was issued.`)
      await new Promise((done) => setTimeout(done, 1000))
    }
  }
  for (;;) {
    const a = await h.ask({ do: 'answer', id: r.id, digest: r.digest, yes: true, code: await h.askCode('Your 6-digit code, to sign this certificate (Ctrl+C to stop): ') })
    if (a.ok && a.signature) return a.signature
    if (a.why === 'wrong') { console.log(`That code is not right. Tries left: ${a.tries_left}`); continue }
    if (a.why === 'resting') { await h.openKey('your key'); continue }
    die(`the helper said ${a.why}. Nothing was issued.`)
  }
}

// Sign, self-check and record one certificate. Used by `register` and `issue-request`.
async function issueCertificate({ agentKey, name, owner, permissions, tier, via, extra = {} }) {
  const trust = loadTrust()
  let reg
  if (!fs.existsSync(KEY_FILE) && fs.existsSync(HELPER)) {
    reg = await helperRegistryKey(trust)
  } else {
    reg = loadRegistryKey()
    const pinned = trust.keys[reg.authority]
    if (!pinned || pinned.public_key !== b64u(reg.publicKey)) {
      die(`${TRUST_FILE} does not list this registry key (${reg.authority}). Refusing to issue a certificate nobody could verify.`)
    }
  }

  const agents = loadAgents()
  const agentId = agentIdFor(agentKey)
  if (agents.some((a) => a.certificate && a.certificate.agent_id === agentId)) die(`Agent ${agentId} is already registered.`)

  const now = new Date()
  const cert = {
    version: '1', type: 'agent_certificate', agent_id: agentId, agent_alg: 'ML-DSA-65', agent_public_key: agentKey,
    name, owner, permissions, tier, issued_at: iso(now),
    expires_at: iso(new Date(now.getTime() + CERT_DAYS * 86400 * 1000)),
    issuer: reg.authority, alg: 'ML-DSA-65',
  }
  cert.signature = reg.helper ? await signWithHelper(reg.helper, cert) : b64u(ml_dsa65.sign(Buffer.from(jcs(cert), 'utf8'), reg.secretKey))

  // Never save a certificate that our own verifier would reject.
  const check = verifyAgentCertificateV1(cert, { now: new Date(), pinned: trust.keys, allowedAlgs: trust.allowed_algs, revoked: new Set() })
  if (!check.ok) die(`Self-check failed (${check.code}); nothing was saved.`)

  agents.push({ certificate: cert, registered_at: iso(now), via, ...extra })
  writeJsonAtomic(AGENTS_FILE, agents)
  return cert
}

function list() {
  const revoked = new Set(readJson(REVOKED_FILE, []))
  const agents = loadAgents()
  console.log(`Total registered agents: ${agents.length}`)
  for (const a of agents) {
    const c = a.certificate
    console.log(`  ${c.agent_id}  ${c.name}  owner=${c.owner}  tier=${c.tier}  ${state(c, revoked)}  expires=${c.expires_at}`)
  }
}

function verify(args) {
  const id = args[0]
  if (!id) die('verify needs an agent_id')
  const entry = loadAgents().find((a) => a.certificate && a.certificate.agent_id === id)
  if (!entry) die(`No agent ${id}`)
  const trust = loadTrust()
  const r = verifyAgentCertificateV1(entry.certificate, {
    now: new Date(), pinned: trust.keys, allowedAlgs: trust.allowed_algs, revoked: new Set(readJson(REVOKED_FILE, [])),
  })
  console.log(r.ok ? `VALID  ${id}` : `INVALID (${r.code})  ${id}`)
  process.exit(r.ok ? 0 : 2)
}

function revoke(args) {
  const id = args[0]
  if (!id) die('revoke needs an agent_id')
  if (!loadAgents().some((a) => a.certificate && a.certificate.agent_id === id)) die(`No agent ${id}`)
  const revoked = readJson(REVOKED_FILE, [])
  if (!revoked.includes(id)) revoked.push(id)
  writeJsonAtomic(REVOKED_FILE, revoked)
  console.log(`Revoked ${id}. Publish revoked-agents.json to every verifier that relies on it.`)
}

// Web registration requests (spec/agent-certificate.md section 7). Read-only check: schema,
// key-derived agent_id, and the agent's ML-DSA-65 signature under the request label.
const REQUEST_CONTEXT = new TextEncoder().encode('AT1C/registration-request/v1')
const REQUEST_FIELDS = ['agent_alg', 'agent_id', 'agent_public_key', 'challenge', 'name', 'owner', 'permissions',
  'requested_at', 'signature', 'tier', 'type', 'version']

function checkRequestObject(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return 'not a JSON object'
  const keys = Object.keys(r).sort()
  if (keys.join(',') !== REQUEST_FIELDS.join(',')) return 'missing or extra fields'
  if (r.version !== '1' || r.type !== 'agent_registration_request' || r.agent_alg !== 'ML-DSA-65') return 'unsupported format'
  for (const k of REQUEST_FIELDS) if (k !== 'permissions' && typeof r[k] !== 'string') return `field ${k} is not text`
  if (!/^[A-Za-z0-9_-]+$/.test(r.agent_public_key) || !/^[A-Za-z0-9_-]+$/.test(r.signature)) return 'bad encoding'
  const pub = Buffer.from(r.agent_public_key, 'base64url')
  if (pub.length !== 1952) return 'public key is not ML-DSA-65 (1952 bytes)'
  if (r.agent_id !== agentIdFor(r.agent_public_key)) return 'agent_id does not match the key'
  const p = r.permissions
  if (!Array.isArray(p) || p.length === 0 || !p.every((x, i) => typeof x === 'string' && x && (i === 0 || p[i - 1] < x))) {
    return 'permissions must be a non-empty, sorted, unique list'
  }
  if (!TIERS.includes(r.tier)) return 'bad tier'
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(r.requested_at)) return 'bad requested_at'
  if (!r.name || !r.owner || !r.challenge) return 'empty name, owner or challenge'
  const unsigned = { ...r }
  delete unsigned.signature
  let ok = false
  try {
    ok = ml_dsa65.verify(Buffer.from(r.signature, 'base64url'), Buffer.from(jcs(unsigned), 'utf8'), pub, { context: REQUEST_CONTEXT })
  } catch { ok = false }
  return ok ? null : 'BAD SIGNATURE: the sender did not prove they hold this key'
}

function checkRequest(args) {
  const file = args[0]
  if (!file) die('check-request needs a request file')
  const r = readJson(file, null)
  const problem = checkRequestObject(r)
  if (problem) { console.log(`REFUSE  ${file}: ${problem}`); process.exit(2) }
  console.log('PROOF OK  (the sender holds the private key for this agent)\n  agent_id : ' + r.agent_id + '\n  name     : ' +
    r.name + '\n  owner    : ' + r.owner + '\n  perms    : ' + r.permissions.join(', ') + '\n  tier     : ' + r.tier +
    '\n  sent     : ' + r.requested_at + '\nNothing was issued.')
}

function ask(question) {
  if (!process.stdin.isTTY) die('issue-request must be run by a person at a terminal (it asks for yes/no).')
  const rl = require('readline').createInterface({ input: process.stdin, output: process.stdout })
  return new Promise((resolve) => rl.question(question, (a) => { rl.close(); resolve(a.trim()) }))
}

async function issueRequest(args) {
  const file = args[0]
  if (!file) die('issue-request needs a request file')
  const raw = fs.readFileSync(file)
  const requestHash = require('crypto').createHash('sha256').update(raw).digest('hex')
  const r = readJson(file, null)
  const problem = checkRequestObject(r)
  if (problem) { console.log(`REFUSE  ${file}: ${problem}\nNothing was issued.`); process.exit(2) }
  if (loadAgents().some((a) => a.certificate && a.certificate.agent_id === r.agent_id)) {
    console.log(`Agent ${r.agent_id} already has a certificate. Nothing was issued.`); process.exit(2)
  }

  console.log('\nAT1C agent registration request (proof OK: the sender holds this agent key)')
  console.log('  agent_id : ' + r.agent_id + '\n  name     : ' + JSON.stringify(r.name) + '\n  owner    : ' + r.owner +
    '\n  perms    : ' + r.permissions.join(', ') + '\n  tier     : ' + r.tier + '\n  sent     : ' + r.requested_at)
  console.log(`\nIf issued, the certificate is valid for ${CERT_DAYS} days. Permissions are a ceiling: every action still needs a human-signed receipt.`)
  const answer = await ask('Issue a certificate for this agent? Type yes to issue, anything else to refuse: ')

  const stamp = { request_file_sha256: requestHash, request_sent: r.requested_at }
  if (answer !== 'yes') {
    const out = path.join(REGISTRY_DIR, 'refused', r.agent_id.replace(':', '_') + '.json')
    writeJsonAtomic(out, { agent_id: r.agent_id, refused_at: iso(new Date()), answer, ...stamp })
    console.log(`Refused. Nothing was issued. Record kept: ${out}`)
    return
  }
  const cert = await issueCertificate({
    agentKey: r.agent_public_key, name: r.name, owner: r.owner, permissions: r.permissions, tier: r.tier,
    via: 'web-request', extra: stamp,
  })
  const certFile = path.join(REGISTRY_DIR, 'certs', cert.agent_id.replace(':', '_') + '.cert.json')
  writeJsonAtomic(certFile, cert)
  console.log(`ISSUED  ${cert.agent_id}  expires ${cert.expires_at}\n  certificate: ${certFile}\n  record     : ${AGENTS_FILE}`)
}

const [cmd, ...rest] = process.argv.slice(2)
if (cmd === 'register') register(rest).catch((e) => die(e.message))
else if (cmd === 'list') list()
else if (cmd === 'verify') verify(rest)
else if (cmd === 'revoke') revoke(rest)
else if (cmd === 'check-request') checkRequest(rest)
else if (cmd === 'issue-request') issueRequest(rest).catch((e) => die(e.message))
else {
  console.log('Usage: node register-agent.js <register|list|verify|revoke|check-request|issue-request> ...\n  (see the comment at the top of this file)')
  process.exit(cmd ? 1 : 0)
}
