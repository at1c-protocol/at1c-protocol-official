// Try the locked key file (spec/key-file.md) with a PRACTICE key. It never touches a real key.
// Usage:
//   node tools/practice-key.mjs make    make a practice key, locked with a new long phrase
//   node tools/practice-key.mjs open    open it with the long phrase, then try your code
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
if (!sdk.openKeyFile) stop('This SDK build has no locked key file. Build it again: cd packages/sdk && npm run build')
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
  console.log('OPENED. It locks again after three wrong codes, or five minutes unused.\n')
  for (;;) {
    const a = r.key.checkCode(await askHidden('Your 6-digit code: '))
    if (a.result === 'locked') stop('LOCKED. You would need your long phrase again.')
    if (a.result === 'wrong') { console.log(`That code is not right. Tries left: ${a.tries_left}`); continue }
    console.log('\nCODE ACCEPTED. In the real program, this is where your approval would be signed.')
    r.key.lock()
    return
  }
}

if (process.argv[2] === 'make') await make()
else if (process.argv[2] === 'open') await open()
else stop('usage: node tools/practice-key.mjs make|open')
