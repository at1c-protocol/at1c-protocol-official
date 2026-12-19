// Talking to the AT1C helper from the owner's own terminal. Used by import-key.cjs and by the repository gate.
const net = require('node:net')
const SOCKET = process.env.AT1C_SOCKET || '/run/at1c/human.sock'
let WORDS
try { WORDS = require('./sdk/dist/src/wordlist.js').WORDS } catch { WORDS = undefined }

const stop = (m) => { console.error('\n' + m); process.exit(1) }

/** One question to the helper, on a fresh knock, so nobody is cut off while they think. */
const ask = (m) => new Promise((resolve) => {
  const c = net.connect(SOCKET)
  let reply = ''
  c.setEncoding('utf8')
  c.on('error', (e) => stop(e.code === 'EACCES' ? 'REFUSED. This user may not reach the helper.' : e.code === 'ENOENT' ? 'The AT1C helper is not installed.' : `The helper did not answer (${e.code}).`))
  c.on('data', (d) => {
    reply += d
    if (!reply.endsWith('\n')) return
    c.removeAllListeners('close')
    c.end()
    resolve(JSON.parse(reply))
  })
  c.on('close', () => stop('The helper hung up without an answer.'))
  c.write(JSON.stringify(m) + '\n')
})

/** Asks with a dot for each key. With `digits`, waits for exactly that many, so an unfinished code is never sent. */
function askHidden(question, digits) {
  if (!process.stdin.isTTY) stop('Run this in a terminal, not through a pipe.')
  return new Promise((resolve) => {
    let typed = ''
    const input = process.stdin
    input.setEncoding('utf8')
    input.setRawMode(true)
    const finish = () => { input.setRawMode(false); input.pause(); input.off('data', onData); process.stdout.write('\n') }
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\u0003' || ch === '\u0004') { finish(); stop('Stopped. Nothing was signed.') }
        if (ch === '\r' || ch === '\n') {
          if (digits && typed.length < digits) continue
          finish(); resolve(typed); return
        }
        if (ch === '\u007f' || ch === '\b') { if (typed) { typed = typed.slice(0, -1); process.stdout.write('\b \b') } continue }
        if (ch < ' ' || (digits && (!/[0-9]/.test(ch) || typed.length >= digits))) continue
        typed += ch
        process.stdout.write('•')
      }
    }
    input.on('data', onData)
    input.resume()
    process.stdout.write(question)
  })
}
const askCode = (q) => askHidden(q, 6)

/** Says which words cannot be right. The list is public, so this gives nothing away about the real ones. */
function spelling(phrase) {
  const words = phrase.toLowerCase().trim().split(/\s+/).filter(Boolean)
  if (words.length !== 6) return `That was ${words.length} word${words.length === 1 ? '' : 's'}. There should be six, with a space between each.`
  if (!WORDS) return undefined
  const odd = words.map((w, i) => (WORDS.includes(w) ? 0 : i + 1)).filter(Boolean)
  return odd.length ? `Check the spelling of word ${odd.join(' and ')}.` : undefined
}

/** Shows the six words on a screen of their own, which leaves nothing behind when Enter is pressed. */
async function showWords(phrase, what) {
  process.stdout.write('\x1b[?1049h\x1b[H\x1b[2J')
  console.log(`Your six words for ${what} are:\n\n    ${phrase}\n\nWrite them down now, on paper. Take as long as you like.\nWhen you press Enter, they disappear from the screen.\n`)
  await askHidden('Press Enter when you have written them down. ')
  process.stdout.write('\x1b[?1049l')
}

/** Makes sure the key is open: the six words if it is locked, the code if it is resting. */
async function openKey(what) {
  let { state, chip } = await ask({ do: 'status' })
  if (state === 'none') stop('The helper holds no key.')
  // After a restart: the code and the security chip, if they are set up. The six words only if that fails.
  while (state === 'locked' && chip) {
    const r = await ask({ do: 'chip-open', code: await askCode('Your 6-digit code, to open: ') })
    if (r.ok) { console.log('OPENED with the security chip. The key never left the helper.'); state = 'open'; break }
    if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
    console.log(r.why === 'USE_WORDS' ? 'Three wrong codes. Now your six words are needed.' : `The security chip could not open it (${r.why}). Your six words will do instead.`)
    break
  }
  while (state === 'locked') {
    const phrase = await askHidden(`Your six words for ${what}: `)
    const slip = spelling(phrase)
    if (slip) { console.log(slip); continue }
    const r = await ask({ do: 'open', phrase })
    if (r.ok) { console.log('OPENED, inside the helper. The key never left it.'); state = 'open'; break }
    if (r.why !== 'CANNOT_OPEN') stop(`The helper said: ${r.why}`)
    console.log('Not opened. Those are all words from the list, but not the right ones, or not in the right order.')
  }
  while (state === 'resting') {
    const r = await ask({ do: 'wake', code: await askCode('Your 6-digit code, to carry on: ') })
    if (r.ok) { state = 'open'; break }
    if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
    if (r.why === 'locked') stop('LOCKED after three wrong codes. Run this again, with your six words.')
    stop(`The helper said: ${r.why}`)
  }
}

module.exports = { ask, askHidden, askCode, spelling, showWords, openKey, stop }
