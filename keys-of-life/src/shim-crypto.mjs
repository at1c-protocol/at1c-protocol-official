// The three things AT1C's receipt code asks of Node, given by the browser instead. Lets keys-of-life/src/app.js use the
// SDK's own approver and verifier unchanged. build.mjs puts these in place.
import { sha256 } from '@noble/hashes/sha2.js'
const te = new TextEncoder()
const hex = (u) => Array.from(u, (x) => x.toString(16).padStart(2, '0')).join('')
const b64u = (u) => btoa(Array.from(u, (x) => String.fromCharCode(x)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n))
export function createHash(alg) {
  if (alg !== 'sha256') throw new Error('only sha256')
  const h = sha256.create()
  return {
    update(d) { h.update(typeof d === 'string' ? te.encode(d) : d); return this },
    digest(as) { if (as !== 'hex') throw new Error('only hex'); return hex(h.digest()) },
  }
}
export const Buffer = {
  from(d, as) {
    if (typeof d === 'string') {
      if (as !== 'base64url') throw new Error('only base64url')
      return Uint8Array.from(atob(d.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
    }
    const u = Uint8Array.from(d)
    return { toString(to) { if (to === 'base64url') return b64u(u); if (to === 'hex') return hex(u); throw new Error('only base64url or hex') } }
  },
}
// The SDK's repository code is never used by Keys of Life. If it were ever reached, it stops here.
export const execFileSync = () => { throw new Error('not available in a browser') }
// Nor are its files on disk.
export const existsSync = execFileSync, readFileSync = execFileSync, writeFileSync = execFileSync, mkdirSync = execFileSync, renameSync = execFileSync, rmdirSync = execFileSync, dirname = execFileSync, join = execFileSync, resolve = execFileSync
