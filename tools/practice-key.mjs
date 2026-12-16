// Try the locked key file (spec/key-file.md) with a PRACTICE key. It never touches a real key.
// Usage:
//   node tools/practice-key.mjs make    make a practice key, locked with a new long phrase
//   node tools/practice-key.mjs open    open it with the long phrase, then practise with your code only
// The file is ~/at1c-practice/practice-key.json. Build the SDK first (npm run build in packages/sdk).
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
const here = path.dirname(fileURLToPath(import.meta.url))
const FILE = path.join(os.homedir(), 'at1c-practice', 'practice-key.json')
const stop = (m) => { console.error('\n' + m); process.exit(1) }

let sdk
try { sdk = require(path.join(here, '..', 'packages', 'sdk', 'dist', 'index.js')) } catch (e) { stop('Could not load the SDK. Build it first: cd packages/sdk && npm run build\n' + e.message) }
if (!sdk.UnlockedKey?.prototype.wake) stop('This SDK build is too old for this tool. Build it again: cd packages/sdk && npm run build')
if (!process.stdin.isTTY) stop('Run this in a terminal, not through a pipe.')

// The terminal stops showing what is typed from here until the program ends, so even fast typing never appears.
process.stdin.setEncoding('utf8')
process.stdin.setRawMode(true)
process.on('exit', () => process.stdin.setRawMode(false))

/** Asks a question and shows a dot for each key typed, never the key itself. */
function askHidden(question) {
  return new Promise((resolve) => {
    let typed = ''
    const input = process.stdin
    const done = () => { input.pause(); input.off('data', onData); process.stdout.write('\n') }
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') { done(); resolve(typed); return }
        if (ch === '\u0003' || ch === '\u0004') { done(); stop('Stopped.') }
        if (ch === '\u007f' || ch === '\b') { if (typed) { typed = typed.slice(0, -1); process.stdout.write('\b \b') } continue }
        if (ch < ' ') continue
        typed += ch
        process.stdout.write('•')
      }
    }
    input.on('data', onData)
    input.resume()
    process.stdout.write(question)
  })
}

async function make() {
  if (fs.existsSync(FILE)) stop(`You already have a practice key: ${FILE}\nTo start again, delete that file first.`)
  const phrase = sdk.newLongPhrase()
  console.log('\nYour practice long phrase is:\n\n    ' + phrase + '\n\nWrite it down now. It is not shown again.\n')
  let code
  for (;;) {
    code = await askHidden('Choose a 6-digit code: ')
    const problem = sdk.codeProblem(code)
    if (problem) { console.log('Please choose another: ' + problem + '.'); continue }
    if ((await askHidden('Type the same code again: ')) === code) break
    console.log('Those two did not match. Start again.')
  }
  const seed = new Uint8Array(crypto.randomBytes(32))
  sdk.writeKeyFile(FILE, sdk.lockKey({ authority: 'practice#1', seed, normalCode: code }, phrase))
  seed.fill(0)
  console.log('\nPRACTICE KEY MADE AND LOCKED.\nIt is in: ' + FILE + '\n\nNext, open it: node tools/practice-key.mjs open')
}

async function open() {
  const answers = {
    MISSING: 'There is no practice key yet. Make one: node tools/practice-key.mjs make',
    UNSAFE_PERMISSIONS: 'Other users on this computer could read that file, so it was not opened. Fix: chmod 600 "' + FILE + '"',
    SCHEMA: 'That file is not a locked key, or it is damaged.',
    CANNOT_OPEN: 'NOT OPENED. The phrase is wrong, or the file was changed.',
  }
  const r = sdk.openKeyFile(FILE, await askHidden('Long phrase: '))
  if (!r.ok) stop(answers[r.code])
  console.log('OPENED. You will not need the long phrase again in this practice, unless you type three wrong codes.')

  /** Keeps asking until a code is accepted. Three wrong codes in a row end the practice. */
  async function askCode(question, check) {
    for (;;) {
      const a = check(await askHidden(question))
      if (a.result === 'ok' || a.result === 'duress') return true
      if (a.result === 'locked') stop('LOCKED after three wrong codes. You would need your long phrase again.')
      if (a.result === 'resting') { console.log('You were away for five minutes, so it is resting.'); return false }
      console.log(`That code is not right. Tries left: ${a.tries_left}`)
    }
  }
  async function sayYes() {
    while (!(await askCode('Your 6-digit code, to say yes: ', (c) => r.key.checkCode(c)))) await wakeUp()
    console.log('CODE ACCEPTED. In the real program, this is where your approval would be signed.')
  }
  async function wakeUp() {
    await askCode('Your 6-digit code, to carry on: ', (c) => r.key.wake(c))
    console.log('AWAKE. Nothing was approved by that.')
  }

  console.log('\n1 of 3. Say yes to a pretend request.')
  await sayYes()
  console.log('\n2 of 3. Now we pretend five minutes have passed. The key is resting.')
  r.key.rest()
  await wakeUp()
  console.log('\n3 of 3. Say yes to another pretend request.')
  await sayYes()
  r.key.lock()
  console.log('\nPRACTICE FINISHED. You typed the long phrase once, and only your code after that.')
}

if (process.argv[2] === 'make') await make()
else if (process.argv[2] === 'open') await open()
else stop('usage: node tools/practice-key.mjs make|open')
