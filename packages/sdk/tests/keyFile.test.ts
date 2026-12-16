// The locked key file (spec/key-file.md). Seeds, phrases and codes here are THROWAWAY test values.
import { describe, it, expect } from 'vitest'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import {
  lockKey, unlockKey, writeKeyFile, openKeyFile, newLongPhrase, codeProblem, codesTooClose, UnlockedKey,
  IDLE_REST_MS, KEY_FILE_LABEL, type KeyFileContents, type OpenKeyFileResult,
} from '../src/keyFile'
import { WORDS } from '../src/wordlist'

// The phrase lock is slow on purpose, so tests that use it get plenty of time on an older laptop.
const SLOW = 60000
const PHRASE = 'river candle maple seven button cloud'
const contents = (over: Partial<KeyFileContents> = {}): KeyFileContents => ({
  authority: 'practice#1', seed: new Uint8Array(32).fill(7), normalCode: '246810', duressCode: '135790', ...over,
})
const locked = lockKey(contents(), PHRASE)
const opened = (r: OpenKeyFileResult): UnlockedKey => {
  if (!r.ok) throw new Error(r.code)
  return r.key
}
const tmp = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'at1c-key-'))
const fakeClock = () => {
  const t = { wall: 1000000, steady: 50 }
  return { t, clock: { wall: () => t.wall, steady: () => t.steady } }
}

describe('locking and opening', () => {
  it('opens with the right phrase and gives back the same key', () => {
    const k = opened(unlockKey(locked, PHRASE))
    expect(k.authority).toBe('practice#1')
    expect(k.useSeed((s) => Buffer.from(s).toString('hex'))).toBe('07'.repeat(32))
  }, SLOW)
  it('ignores capitals and extra spaces in the phrase', () => {
    expect(unlockKey(locked, '  River CANDLE  maple seven\tbutton cloud ').ok).toBe(true)
  }, SLOW)
  it('refuses a wrong phrase', () => {
    expect(unlockKey(locked, PHRASE.replace('cloud', 'clouds'))).toEqual({ ok: false, code: 'CANNOT_OPEN' })
    expect(unlockKey(locked, '')).toEqual({ ok: false, code: 'CANNOT_OPEN' })
  }, SLOW)
  it('refuses a changed box, nonce or salt', () => {
    const flip = (s: string): string => (s[5] === 'A' ? s.slice(0, 5) + 'B' + s.slice(6) : s.slice(0, 5) + 'A' + s.slice(6))
    expect(unlockKey({ ...locked, box: flip(locked.box) }, PHRASE)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
    expect(unlockKey({ ...locked, nonce: flip(locked.nonce) }, PHRASE)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
    expect(unlockKey({ ...locked, kdf: { ...locked.kdf, salt: flip(locked.kdf.salt) } }, PHRASE)).toEqual({ ok: false, code: 'CANNOT_OPEN' })
  }, SLOW)
  it('refuses weaker or heavier settings, unknown formats and extra fields', () => {
    for (const bad of [
      { ...locked, kdf: { ...locked.kdf, n: 2 } },
      { ...locked, kdf: { ...locked.kdf, n: 2 ** 30 } },
      { ...locked, kdf: { ...locked.kdf, name: 'none' } },
      { ...locked, file: 'AT1C/key-file/v2' },
      { ...locked, cipher: 'none' },
      { ...locked, note: 'hello' },
      { ...locked, box: locked.box.slice(0, 40) },
      null, [], 'text', {},
    ]) expect(unlockKey(bad, PHRASE)).toEqual({ ok: false, code: 'SCHEMA' })
  }, SLOW)
  it('shows nothing about whose key it is, or whether a duress code is set', () => {
    const without = lockKey(contents({ duressCode: undefined }), PHRASE)
    expect(Object.keys(without)).toEqual(Object.keys(locked))
    expect(without.box.length).toBe(locked.box.length)
    expect(JSON.stringify(locked)).not.toContain('practice')
    expect(locked.file).toBe(KEY_FILE_LABEL)
  }, SLOW)
  it('never makes the same file twice', () => {
    const again = lockKey(contents(), PHRASE)
    expect(again.kdf.salt === locked.kdf.salt).toBe(false)
    expect(again.nonce === locked.nonce).toBe(false)
    expect(again.box === locked.box).toBe(false)
  }, SLOW)
  it('refuses a short phrase, a bad seed and bad codes', () => {
    expect(() => lockKey(contents(), 'river candle maple seven')).toThrow()
    expect(() => lockKey(contents({ seed: new Uint8Array(31) }), PHRASE)).toThrow()
    expect(() => lockKey(contents({ normalCode: '123456' }), PHRASE)).toThrow()
    expect(() => lockKey(contents({ duressCode: '246811' }), PHRASE)).toThrow()
  }, SLOW)
})

describe('phrases and codes', () => {
  it('picks six plain words from the list', () => {
    expect(WORDS.length).toBe(7772)
    expect(new Set(WORDS).size).toBe(7772)
    expect(WORDS.every((w) => /^[a-z]+$/.test(w))).toBe(true)
    const a = newLongPhrase()
    expect(a.split(' ').length).toBe(6)
    expect(a.split(' ').every((w) => WORDS.includes(w))).toBe(true)
    expect(a === newLongPhrase()).toBe(false)
  })
  it('turns down easy codes and codes that are too alike', () => {
    for (const c of ['000000', '777777', '123456', '987654', '12345', '1234567', 'abcdef', '12 456', '']) expect(typeof codeProblem(c)).toBe('string')
    for (const c of ['246810', '135790', '112233', '900100']) expect(codeProblem(c)).toBe(undefined)
    expect(codesTooClose('246810', '246801')).toBe(true)
    expect(codesTooClose('246810', '135790')).toBe(false)
  })
})

describe('short codes', () => {
  it('tells normal, duress and wrong codes apart', () => {
    const k = new UnlockedKey(contents())
    expect(k.checkCode('246810')).toEqual({ result: 'ok' })
    expect(k.checkCode('135790')).toEqual({ result: 'duress' })
    expect(k.checkCode('999999')).toEqual({ result: 'wrong', tries_left: 2 })
  })
  it('locks after three wrong codes in a row, and then refuses the right one', () => {
    const k = new UnlockedKey(contents())
    k.checkCode('999999')
    k.checkCode('')
    expect(k.checkCode('24681')).toEqual({ result: 'locked' })
    expect(k.checkCode('246810')).toEqual({ result: 'locked' })
    expect(() => k.useSeed(() => 1)).toThrow('locked')
  })
  it('starts counting again after a right code, whichever one it is', () => {
    for (const good of ['246810', '135790']) {
      const k = new UnlockedKey(contents())
      k.checkCode('999999')
      k.checkCode('999999')
      k.checkCode(good)
      expect(k.checkCode('999999')).toEqual({ result: 'wrong', tries_left: 2 })
    }
  })
  it('accepts no duress code when none was set', () => {
    const k = new UnlockedKey(contents({ duressCode: undefined }))
    expect(k.checkCode('135790').result).toBe('wrong')
    expect(k.checkCode('ÿÿÿÿÿÿ').result).toBe('wrong')
  })
})

describe('locking itself', () => {
  it('rests after five minutes unused, and touching it restarts the five minutes', () => {
    const { t, clock } = fakeClock()
    const k = new UnlockedKey(contents(), clock)
    const pass = (ms: number): void => { t.wall += ms; t.steady += ms }
    pass(IDLE_REST_MS - 1)
    expect(k.state()).toBe('open')
    k.touch()
    pass(IDLE_REST_MS - 1)
    expect(k.state()).toBe('open')
    pass(1)
    expect(k.state()).toBe('resting')
    k.touch()
    expect(k.state()).toBe('resting')
  })
  it('rests if the laptop slept or its clock was turned back, and putting the clock right does not wake it', () => {
    const a = fakeClock()
    const slept = new UnlockedKey(contents(), a.clock)
    a.t.wall += IDLE_REST_MS
    expect(slept.state()).toBe('resting')
    a.t.wall -= IDLE_REST_MS
    expect(slept.state()).toBe('resting')
    const b = fakeClock()
    const back = new UnlockedKey(contents(), b.clock)
    b.t.wall -= 1
    expect(back.state()).toBe('resting')
  })
  it('lends nothing while resting, and a code typed then is not a yes', () => {
    const k = new UnlockedKey(contents())
    k.rest()
    expect(() => k.useSeed(() => 1)).toThrow('resting')
    expect(k.checkCode('246810')).toEqual({ result: 'resting' })
    expect(k.checkCode('999999')).toEqual({ result: 'resting' })
    expect(k.state()).toBe('resting')
  })
  it('wakes with either code, without the long phrase, and starts a fresh five minutes', () => {
    for (const [code, result] of [['246810', 'ok'], ['135790', 'duress']]) {
      const { t, clock } = fakeClock()
      const k = new UnlockedKey(contents(), clock)
      t.wall += 10 * IDLE_REST_MS
      t.steady += 10 * IDLE_REST_MS
      expect(k.wake(code)).toEqual({ result })
      expect(k.state()).toBe('open')
      expect(k.useSeed((s) => s.length)).toBe(32)
      t.wall += IDLE_REST_MS
      expect(k.state()).toBe('resting')
    }
  })
  it('counts wrong codes across resting and waking, then locks for good', () => {
    const k = new UnlockedKey(contents())
    expect(k.checkCode('999999')).toEqual({ result: 'wrong', tries_left: 2 })
    k.rest()
    expect(k.wake('999999')).toEqual({ result: 'wrong', tries_left: 1 })
    expect(k.state()).toBe('resting')
    expect(k.wake('999999')).toEqual({ result: 'locked' })
    expect(k.wake('246810')).toEqual({ result: 'locked' })
    k.rest()
    expect(k.state()).toBe('locked')
    expect(() => k.useSeed(() => 1)).toThrow('locked')
  })
  it('wipes the borrowed seed afterwards', () => {
    let kept: Uint8Array = new Uint8Array(1)
    new UnlockedKey(contents()).useSeed((s) => { kept = s })
    expect(kept.every((x) => x === 0)).toBe(true)
  })
})

describe('the file on disk', () => {
  it('is private to its owner, opens again, and is never overwritten', () => {
    const f = path.join(tmp(), 'keys', 'practice.json')
    writeKeyFile(f, locked)
    if (process.platform !== 'win32') expect(fs.statSync(f).mode & 0o777).toBe(0o600)
    expect(openKeyFile(f, PHRASE).ok).toBe(true)
    expect(() => writeKeyFile(f, locked)).toThrow()
  }, SLOW)
  it('is refused if other users could read it', () => {
    if (process.platform === 'win32') return
    const f = path.join(tmp(), 'practice.json')
    writeKeyFile(f, locked)
    fs.chmodSync(f, 0o644)
    expect(openKeyFile(f, PHRASE)).toEqual({ ok: false, code: 'UNSAFE_PERMISSIONS' })
  }, SLOW)
  it('gives a reason when missing, broken or far too big', () => {
    const d = tmp()
    expect(openKeyFile(path.join(d, 'none.json'), PHRASE)).toEqual({ ok: false, code: 'MISSING' })
    fs.writeFileSync(path.join(d, 'bad.json'), '{ not json', { mode: 0o600 })
    expect(openKeyFile(path.join(d, 'bad.json'), PHRASE)).toEqual({ ok: false, code: 'SCHEMA' })
    fs.writeFileSync(path.join(d, 'big.json'), ' '.repeat(9000), { mode: 0o600 })
    expect(openKeyFile(path.join(d, 'big.json'), PHRASE)).toEqual({ ok: false, code: 'SCHEMA' })
  }, SLOW)
})

describe('the published test vector', () => {
  it('opens and gives the expected contents', () => {
    const v = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors/key-file-v1.json'), 'utf-8'))
    const k = opened(unlockKey(v.key_file, v.phrase))
    expect(k.authority).toBe(v.expect.authority)
    expect(k.useSeed((s) => Buffer.from(s).toString('hex'))).toBe(v.expect.seed_hex)
    expect(k.checkCode(v.expect.normal_code)).toEqual({ result: 'ok' })
    expect(k.checkCode(v.expect.duress_code)).toEqual({ result: 'duress' })
  }, SLOW)
})
