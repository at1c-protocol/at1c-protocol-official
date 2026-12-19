// The computer's security chip (TPM 2.0), used by the AT1C helper so that after a restart only the 6-digit code is
// needed. See drafts/six-digit-code-design.md (option A, decided 16 Dec 2026).
//
// How it works. A random 32-byte "working key" opens a locked copy of the key (chip-wrap.json, AES-256-GCM). The
// working key itself is sealed in the chip TWICE: one lock opens with the normal code, the other with the duress code
// (or, with no duress code, with a random code nobody knows). Opening always tries both locks, in the same order, so
// the chip's count of wrong tries moves the same way whichever code was typed. The chip counts wrong tries itself and
// slows guessing down; a thief with the laptop cannot skip that.
//
// The chip's tools (tpm2-tools) do the talking. A code is passed on standard input, never on the command line.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const crypto = require('node:crypto')
const { execFileSync, spawnSync } = require('node:child_process')

const WRAP_LABEL = 'AT1C/chip-wrap/v1'
const env = { ...process.env, TPM2TOOLS_TCTI: process.env.AT1C_TCTI || 'device:/dev/tpmrm0', LC_ALL: 'C' }

function tool(name, args, input) {
  const r = spawnSync(name, args, { env, input: input ?? '', stdio: ['pipe', 'pipe', 'pipe'], timeout: 60000 })
  if (r.error) throw Object.assign(new Error('NO_TOOLS'), { code: 'NO_TOOLS' })
  return r.status
}

/** The chip's own settings, read only. */
function settings() {
  const out = execFileSync('tpm2_getcap', ['properties-variable'], { env, encoding: 'utf8', timeout: 60000 })
  const get = (k) => { const m = out.match(new RegExp('^\\s*' + k + ':\\s*(\\S+)', 'm')); return m ? m[1] : undefined }
  return { lockoutAuthSet: get('lockoutAuthSet'), inLockout: get('inLockout'), count: Number(get('TPM2_PT_LOCKOUT_COUNTER')), max: Number(get('TPM2_PT_MAX_AUTH_FAIL')) }
}

/** Whether the chip can be used safely here: it exists, and its reset password is set (or a thief could reset the
 *  count of wrong tries again and again). */
function usable() {
  try {
    const s = settings()
    if (s.lockoutAuthSet !== '1') return { ok: false, why: 'CHIP_RESET_PASSWORD_NOT_SET' }
    if (s.inLockout !== '0') return { ok: false, why: 'CHIP_RESTING' }
    if (!(s.max - s.count >= 4)) return { ok: false, why: 'CHIP_FEW_TRIES_LEFT' }
    return { ok: true }
  } catch { return { ok: false, why: 'NO_CHIP' } }
}

/** A working folder that is always removed afterwards. */
function inWork(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-chip-'))
  try { return fn(dir) } finally { fs.rmSync(dir, { recursive: true, force: true }) }
}
const parent = (dir) => {
  if (tool('tpm2_createprimary', ['-Q', '-C', 'o', '-g', 'sha256', '-G', 'ecc', '-c', path.join(dir, 'parent')]) !== 0) throw new Error('CHIP_ERROR')
  return path.join(dir, 'parent')
}

const files = (folder) => ({ folder, wrap: path.join(folder, 'chip-wrap.json'), pub: (n) => path.join(folder, `lock${n}.pub`), priv: (n) => path.join(folder, `lock${n}.priv`) })
const enrolled = (folder) => fs.existsSync(files(folder).wrap)
const forget = (folder) => fs.rmSync(folder, { recursive: true, force: true })

/** Makes the two locks and the locked copy. `contents`: { authority, seed (32 bytes), normalCode, duressCode? };
 *  `ring`: the extra keys, as stored in ring.json. */
function enrol(folder, contents, ring = []) {
  const f = files(folder)
  forget(folder)
  fs.mkdirSync(folder, { mode: 0o700 })
  const working = crypto.randomBytes(32)
  try {
    inWork((dir) => {
      const p = parent(dir)
      const codes = [contents.normalCode, contents.duressCode ?? crypto.randomBytes(24).toString('base64url')]
      codes.forEach((code, i) => {
        const n = i + 1
        const inside = path.join(dir, `inside${n}`)
        fs.writeFileSync(inside, Buffer.concat([working, Buffer.from(n === 1 ? 'N' : 'D')]), { mode: 0o600 })
        // Leaving out "noda" is what makes the chip count wrong tries for this lock.
        const st = tool('tpm2_create', ['-Q', '-C', p, '-i', inside, '-p', 'file:-', '-a', 'fixedtpm|fixedparent|userwithauth', '-u', f.pub(n), '-r', f.priv(n)], code)
        if (st !== 0) throw new Error('CHIP_ERROR')
      })
    })
    const plain = Buffer.from(JSON.stringify({
      authority: contents.authority, seed: Buffer.from(contents.seed).toString('base64url'),
      normal_code: contents.normalCode, duress_code: contents.duressCode ?? null, ring,
    }))
    const nonce = crypto.randomBytes(12)
    const c = crypto.createCipheriv('aes-256-gcm', working, nonce)
    c.setAAD(Buffer.from(WRAP_LABEL))
    const box = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])
    plain.fill(0)
    fs.writeFileSync(f.wrap, JSON.stringify({ file: WRAP_LABEL, nonce: nonce.toString('base64url'), box: box.toString('base64url') }) + '\n', { mode: 0o600, flag: 'wx' })
  } catch (e) {
    forget(folder)
    throw e
  } finally { working.fill(0) }
}

/** Tries a code on both locks, always both, always in the same order. Returns the contents, or why not. */
function open(folder, code) {
  const f = files(folder)
  if (!enrolled(folder)) return { why: 'NOT_ENROLLED' }
  const u = usable()
  if (!u.ok) return { why: u.why }
  const got = inWork((dir) => {
    const p = parent(dir)
    const out = []
    for (const n of [1, 2]) {
      const ctx = path.join(dir, `lock${n}`)
      if (tool('tpm2_load', ['-Q', '-C', p, '-u', f.pub(n), '-r', f.priv(n), '-c', ctx]) !== 0) return { why: 'CHIP_ERROR' }
      const o = path.join(dir, `out${n}`)
      const st = tool('tpm2_unseal', ['-Q', '-c', ctx, '-p', 'file:-', '-o', o], code)
      out.push(st === 0 ? fs.readFileSync(o) : st === 3 ? null : 'error')
    }
    return { out }
  })
  if (got.why) return got
  if (got.out.includes('error')) return { why: 'CHIP_ERROR' }
  const opened = got.out.find((x) => x !== null)
  if (!opened) return { why: 'wrong' }
  const working = opened.subarray(0, 32)
  try {
    const w = JSON.parse(fs.readFileSync(f.wrap, 'utf8'))
    const box = Buffer.from(w.box, 'base64url')
    const d = crypto.createDecipheriv('aes-256-gcm', working, Buffer.from(w.nonce, 'base64url'))
    d.setAAD(Buffer.from(WRAP_LABEL))
    d.setAuthTag(box.subarray(box.length - 16))
    const plain = Buffer.concat([d.update(box.subarray(0, box.length - 16)), d.final()])
    const j = JSON.parse(plain.toString('utf8'))
    plain.fill(0)
    const contents = { authority: j.authority, seed: new Uint8Array(Buffer.from(j.seed, 'base64url')), normalCode: j.normal_code }
    if (j.duress_code !== null) contents.duressCode = j.duress_code
    return { contents, ring: j.ring ?? [] }
  } catch { return { why: 'CHIP_ERROR' } } finally { for (const x of got.out) if (Buffer.isBuffer(x)) x.fill(0) }
}

module.exports = { usable, enrol, open, enrolled, forget, settings }
