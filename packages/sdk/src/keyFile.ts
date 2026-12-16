// The locked key file (spec/key-file.md, format 1): a person's approval key, locked with a long phrase.
//
// A long phrase opens the file once, when the program starts. After that a short code is needed for each approval, and to
// carry on after five minutes unused. Both short codes (normal and
// duress) live INSIDE the locked part, so someone who copies the file cannot start guessing a six-digit code without
// first breaking the long phrase.
//
// What this does not stop: a program running as the same user can read the phrase as it is typed, or read the key from
// memory while the file is open. Run agents as a separate user.
import { createCipheriv, createDecipheriv, randomBytes, randomInt, scryptSync, timingSafeEqual } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { jcs } from './verify'
import { WORDS } from './wordlist'

export const KEY_FILE_LABEL = 'AT1C/key-file/v1'
export const PHRASE_WORDS = 6
export const CODE_DIGITS = 6
export const MAX_WRONG_CODES = 3
/** Left unused this long, an open key rests until a short code is typed. */
export const IDLE_REST_MS = 5 * 60 * 1000

// Fixed for format 1 and checked on opening. A file asking for anything else is refused, so a swapped file can neither
// weaken the lock nor make the program use huge amounts of memory.
const KDF = { name: 'scrypt', n: 131072, r: 8, p: 1 } as const
const SCRYPT_MAXMEM = 256 * 1024 * 1024
const PLAIN_SIZE = 1024 // the locked part is always padded to this, so its size says nothing about what is inside
const MAX_FILE_BYTES = 8192

export interface KeyFile {
  file: typeof KEY_FILE_LABEL
  kdf: { name: 'scrypt'; n: number; r: number; p: number; salt: string }
  cipher: 'AES-256-GCM'
  nonce: string
  box: string
}

export interface KeyFileContents {
  /** Name of the key, as verifiers know it. Kept inside the locked part: the file does not say whose it is. */
  authority: string
  /** The 32-byte ML-DSA-65 seed. */
  seed: Uint8Array
  normalCode: string
  /** Optional. Do not offer it to people until sealed notes can be delivered: a duress code that alerts nobody is worse
   *  than none (spec/key-file.md section 5). */
  duressCode?: string
}

export type KeyFileCode = 'MISSING' | 'UNSAFE_PERMISSIONS' | 'SCHEMA' | 'CANNOT_OPEN'
export type OpenKeyFileResult = { ok: true; key: UnlockedKey } | { ok: false; code: KeyFileCode }

const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64url')
const unb64 = (s: unknown, n: number): Buffer | undefined => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return undefined
  const b = Buffer.from(s, 'base64url')
  return b.length === n && b.toString('base64url') === s ? b : undefined
}
const isObj = (x: unknown): x is Record<string, any> => typeof x === 'object' && x !== null && !Array.isArray(x)
const keysAre = (o: Record<string, unknown>, keys: string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k))

/** A fresh long phrase: six words picked at random by the computer (about 77 bits). Never let people invent their own. */
export function newLongPhrase(): string {
  return Array.from({ length: PHRASE_WORDS }, () => WORDS[randomInt(WORDS.length)]).join(' ')
}

/** Capitals and extra spaces do not matter when typing the phrase. */
const tidyPhrase = (p: string): string => p.normalize('NFKC').toLowerCase().trim().split(/\s+/).join(' ')

/** Returns why a code is unsuitable, or undefined if it is fine. */
export function codeProblem(code: string): string | undefined {
  if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return `a code is ${CODE_DIGITS} digits`
  const step = (a: number): number => Number(code[a + 1]) - Number(code[a])
  const first = step(0)
  if ([-1, 0, 1].includes(first) && [1, 2, 3, 4].every((i) => step(i) === first)) return 'that code is too easy to guess'
  return undefined
}

/** The two codes must differ in at least three places, so a slip of the finger cannot turn one into the other. */
export function codesTooClose(a: string, b: string): boolean {
  return [...a].filter((c, i) => c !== b[i]).length < 3
}

function checkContents(c: KeyFileContents): void {
  if (typeof c.authority !== 'string' || c.authority.length === 0 || c.authority.length > 200) throw new Error('authority must be 1 to 200 characters')
  if (!(c.seed instanceof Uint8Array) || c.seed.length !== 32) throw new Error('seed must be 32 bytes')
  const p = codeProblem(c.normalCode)
  if (p) throw new Error(p)
  if (c.duressCode !== undefined) {
    const q = codeProblem(c.duressCode)
    if (q) throw new Error(q)
    if (codesTooClose(c.normalCode, c.duressCode)) throw new Error('the two codes are too alike')
  }
}

const derive = (phrase: string, salt: Uint8Array): Buffer =>
  scryptSync(Buffer.from(tidyPhrase(phrase), 'utf8'), salt, 32, { N: KDF.n, r: KDF.r, p: KDF.p, maxmem: SCRYPT_MAXMEM })

/** Everything in the file except the box is readable but cannot be changed without the file refusing to open. */
const headerOf = (f: KeyFile): Buffer => {
  const { box: _box, ...header } = f
  return Buffer.from(jcs(header), 'utf8')
}

/** Locks the contents with the phrase. Pure: writes nothing. */
export function lockKey(contents: KeyFileContents, phrase: string): KeyFile {
  checkContents(contents)
  if (tidyPhrase(phrase).split(' ').length < PHRASE_WORDS) throw new Error(`the long phrase needs at least ${PHRASE_WORDS} words`)
  const body = {
    authority: contents.authority,
    ml_dsa_65_seed: b64(contents.seed),
    normal_code: contents.normalCode,
    duress_code: contents.duressCode ?? null,
    pad: '',
  }
  const padLen = PLAIN_SIZE - Buffer.byteLength(jcs(body), 'utf8')
  if (padLen < 0) throw new Error('contents too large')
  const plain = Buffer.from(jcs({ ...body, pad: 'A'.repeat(padLen) }), 'utf8')

  const salt = randomBytes(32)
  const nonce = randomBytes(12)
  const file: KeyFile = { file: KEY_FILE_LABEL, kdf: { ...KDF, salt: b64(salt) }, cipher: 'AES-256-GCM', nonce: b64(nonce), box: '' }
  const key = derive(phrase, salt)
  const c = createCipheriv('aes-256-gcm', key, nonce)
  c.setAAD(headerOf(file))
  file.box = b64(Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]))
  key.fill(0)
  plain.fill(0)
  return file
}

function shapeOk(f: unknown): f is KeyFile {
  if (!isObj(f) || !keysAre(f, ['file', 'kdf', 'cipher', 'nonce', 'box'])) return false
  if (f.file !== KEY_FILE_LABEL || f.cipher !== 'AES-256-GCM') return false
  const k = f.kdf
  if (!isObj(k) || !keysAre(k, ['name', 'n', 'r', 'p', 'salt'])) return false
  if (k.name !== KDF.name || k.n !== KDF.n || k.r !== KDF.r || k.p !== KDF.p) return false
  return !!unb64(k.salt, 32) && !!unb64(f.nonce, 12) && !!unb64(f.box, PLAIN_SIZE + 16)
}

/** Opens a locked key. A wrong phrase and a damaged file give the same answer, because they cannot be told apart. */
export function unlockKey(file: unknown, phrase: string, clock?: Clock): OpenKeyFileResult {
  if (!shapeOk(file)) return { ok: false, code: 'SCHEMA' }
  const key = derive(phrase, unb64(file.kdf.salt, 32)!)
  const box = unb64(file.box, PLAIN_SIZE + 16)!
  let plain: Buffer
  try {
    const d = createDecipheriv('aes-256-gcm', key, unb64(file.nonce, 12)!, { authTagLength: 16 })
    d.setAAD(headerOf(file))
    d.setAuthTag(box.subarray(PLAIN_SIZE))
    plain = Buffer.concat([d.update(box.subarray(0, PLAIN_SIZE)), d.final()])
  } catch {
    return { ok: false, code: 'CANNOT_OPEN' }
  } finally {
    key.fill(0)
  }
  try {
    const j = JSON.parse(plain.toString('utf8'))
    const seed = unb64(j.ml_dsa_65_seed, 32)
    if (!isObj(j) || !keysAre(j, ['authority', 'ml_dsa_65_seed', 'normal_code', 'duress_code', 'pad']) || !seed) return { ok: false, code: 'SCHEMA' }
    const contents: KeyFileContents = { authority: j.authority, seed: new Uint8Array(seed), normalCode: j.normal_code }
    if (j.duress_code !== null) contents.duressCode = j.duress_code
    checkContents(contents)
    seed.fill(0)
    return { ok: true, key: new UnlockedKey(contents, clock) }
  } catch {
    return { ok: false, code: 'SCHEMA' }
  } finally {
    plain.fill(0)
  }
}

/** Writes a new locked key file that only its owner can read. Never overwrites: losing a key file loses the key. */
export function writeKeyFile(file: string, locked: KeyFile): void {
  if (!shapeOk(locked)) throw new Error('not a locked key')
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  const fd = fs.openSync(file, 'wx', 0o600)
  try {
    fs.writeFileSync(fd, JSON.stringify(locked, null, 2) + '\n')
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
}

/** Reads and opens a locked key file. Refuses one that other users on the computer can read or change. */
export function openKeyFile(file: string, phrase: string, clock?: Clock): OpenKeyFileResult {
  let text: string
  let fd: number
  try {
    fd = fs.openSync(file, 'r')
  } catch (e: any) {
    if (e && e.code === 'ENOENT') return { ok: false, code: 'MISSING' }
    throw e
  }
  try {
    const st = fs.fstatSync(fd)
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) return { ok: false, code: 'UNSAFE_PERMISSIONS' }
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return { ok: false, code: 'SCHEMA' }
    text = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  let j: unknown
  try {
    j = JSON.parse(text)
  } catch {
    return { ok: false, code: 'SCHEMA' }
  }
  return unlockKey(j, phrase, clock)
}

/** Two clocks. The wall clock keeps running while a laptop sleeps; the steady one cannot be turned back. */
export interface Clock {
  wall: () => number
  steady: () => number
}
const realClock: Clock = { wall: () => Date.now(), steady: () => Number(process.hrtime.bigint() / 1000000n) }

/** open: ready. resting: left unused, a short code carries on. locked: the key is gone from here, the long phrase is
 *  needed again. */
export type KeyState = 'open' | 'resting' | 'locked'

export type CodeAnswer =
  | { result: 'ok' | 'duress' }
  | { result: 'wrong'; tries_left: number }
  | { result: 'resting' }
  | { result: 'locked' }

/** An opened key. It rests after five minutes unused, and a short code wakes it. It locks after three wrong codes in a
 *  row, counted across resting and waking. Once locked it stays locked: open the file again with the long phrase. */
export class UnlockedKey {
  readonly authority: string
  private seed: Uint8Array | undefined
  private normal: Buffer
  private duress: Buffer | undefined
  private wrong = 0
  private isResting = false
  private wallAt: number
  private steadyAt: number
  private readonly clock: Clock

  constructor(c: KeyFileContents, clock: Clock = realClock) {
    checkContents(c)
    this.authority = c.authority
    this.seed = Uint8Array.from(c.seed)
    this.normal = Buffer.from(c.normalCode, 'utf8')
    this.duress = c.duressCode === undefined ? undefined : Buffer.from(c.duressCode, 'utf8')
    this.clock = clock
    this.wallAt = clock.wall()
    this.steadyAt = clock.steady()
  }

  /** Where the key stands now. Also sends it to rest if it has been left unused, or if the computer's clock was turned
   *  back. Resting is remembered, so moving the clock again does not undo it. */
  state(): KeyState {
    if (this.seed === undefined) return 'locked'
    const wall = this.clock.wall() - this.wallAt
    if (wall < 0 || wall >= IDLE_REST_MS || this.clock.steady() - this.steadyAt >= IDLE_REST_MS) this.isResting = true
    return this.isResting ? 'resting' : 'open'
  }

  /** Call when the human does something, to restart the five minutes. Never call it because an agent did something.
   *  Does nothing while resting: only a code wakes the key. */
  touch(): void {
    if (this.state() === 'open') this.restartTimer()
  }

  /** Rest at once, for example when the human presses "lock the screen". */
  rest(): void {
    this.isResting = true
  }

  /** Checks a short code for ONE approval. While resting it checks nothing and answers `resting`, so a code typed to
   *  wake the key is never taken as a yes. */
  checkCode(code: string): CodeAnswer {
    const s = this.state()
    return s === 'open' ? this.compare(code) : { result: s }
  }

  /** Wakes a resting key with a short code. This approves nothing: the next approval needs its own code. If the key is
   *  already open the code is still checked. */
  wake(code: string): CodeAnswer {
    if (this.state() === 'locked') return { result: 'locked' }
    const answer = this.compare(code)
    if (answer.result === 'ok' || answer.result === 'duress') {
      this.isResting = false
      this.restartTimer()
    }
    return answer
  }

  /** Both codes are always compared, so the time taken does not show which one was typed. */
  private compare(code: string): CodeAnswer {
    const typed = Buffer.alloc(CODE_DIGITS)
    const shapeGood = typeof code === 'string' && /^[0-9]{6}$/.test(code)
    if (shapeGood) typed.write(code, 'utf8')
    const isNormal = timingSafeEqual(typed, this.normal)
    const isDuress = timingSafeEqual(typed, this.duress ?? Buffer.alloc(CODE_DIGITS, 0xff))
    typed.fill(0)
    this.touch()
    if (shapeGood && (isNormal || isDuress)) {
      this.wrong = 0
      return { result: isDuress ? 'duress' : 'ok' }
    }
    this.wrong++
    if (this.wrong >= MAX_WRONG_CODES) {
      this.lock()
      return { result: 'locked' }
    }
    return { result: 'wrong', tries_left: MAX_WRONG_CODES - this.wrong }
  }

  private restartTimer(): void {
    this.wallAt = this.clock.wall()
    this.steadyAt = this.clock.steady()
  }

  /** Lends the seed to `fn` and wipes the copy afterwards. Throws if resting or locked. */
  useSeed<T>(fn: (seed: Uint8Array) => T): T {
    const s = this.state()
    if (s !== 'open' || this.seed === undefined) throw new Error(s)
    const copy = Uint8Array.from(this.seed)
    try {
      return fn(copy)
    } finally {
      copy.fill(0)
    }
  }

  /** Locks at once and overwrites what this object holds. The system may still hold other copies in memory, so closing
   *  the program is safer than locking it. */
  lock(): void {
    this.seed?.fill(0)
    this.seed = undefined
    this.normal.fill(0)
    this.duress?.fill(0)
  }
}
