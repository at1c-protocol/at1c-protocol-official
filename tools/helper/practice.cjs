// Try the AT1C helper with a PRACTICE key. Run it as yourself: node /usr/lib/at1c/practice.cjs
const net = require('node:net')
const { WORDS } = require('./sdk/dist/src/wordlist.js')
const SOCKET = process.env.AT1C_SOCKET || '/run/at1c/human.sock'
const stop = (m) => { console.error('\n' + m); process.exit(1) }
if (!process.stdin.isTTY) stop('Run this in a terminal, not through a pipe.')

// A new knock for each question, so nobody is cut off while they write down six words or think.
const ask = (m) => new Promise((resolve) => {
  const c = net.connect(SOCKET)
  let reply = ''
  c.setEncoding('utf8')
  c.on('error', (e) => stop(e.code === 'EACCES' ? 'REFUSED. This user may not reach the helper.' : `The helper did not answer (${e.code}).`))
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

/** Says which words cannot be right. The list is public, so this gives nothing away about the real ones. */
function spelling(phrase) {
  const words = phrase.toLowerCase().trim().split(/\s+/).filter(Boolean)
  if (words.length !== 6) return `That was ${words.length} word${words.length === 1 ? '' : 's'}. There should be six, with a space between each.`
  const odd = words.map((w, i) => (WORDS.includes(w) ? 0 : i + 1)).filter(Boolean)
  return odd.length ? `Check the spelling of word ${odd.join(' and ')}.` : undefined
}

// From here the terminal stops showing what is typed, until the program ends.
process.stdin.setEncoding('utf8')
process.stdin.setRawMode(true)
process.on('exit', () => process.stdin.setRawMode(false))

/** Shows a dot for each key typed. With `digits`, waits for exactly that many, so an unfinished code is never sent. */
function askHidden(question, digits) {
  return new Promise((resolve) => {
    let typed = ''
    const input = process.stdin
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\u0003' || ch === '\u0004') { process.stdout.write('\n'); stop('Stopped.') }
        if (ch === '\r' || ch === '\n') {
          if (digits && typed.length < digits) continue
          input.pause(); input.off('data', onData); process.stdout.write('\n'); resolve(typed); return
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

async function code(question, what) {
  for (;;) {
    const r = await ask({ do: what, code: await askCode(question) })
    if (r.ok) return
    if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
    if (r.why === 'resting') { await code('It is resting. Your 6-digit code, to carry on: ', 'wake'); continue }
    if (r.why === 'locked') stop('LOCKED. Start this again, with your six words.')
    stop(`The helper said: ${r.why}`)
  }
}

async function main() {
  let { state } = await ask({ do: 'status' })
  console.log('You reached the helper. It is holding: ' + { none: 'no key yet', locked: 'a locked practice key', resting: 'a resting practice key', open: 'an open practice key' }[state] + '.')
  if (state === 'none') {
    let r
    for (;;) {
      const a = await askCode('\nChoose a 6-digit practice code: ')
      if (a !== await askCode('Type the same code again: ')) { console.log('Those two did not match.'); continue }
      r = await ask({ do: 'make', code: a })
      if (r.ok) break
      if (r.why !== 'CODE') stop(`The helper said: ${r.why}`)
      console.log('Please choose another: ' + r.problem + '.')
    }
    // A screen of their own: when Enter is pressed it goes away, leaving nothing behind to copy by accident.
    process.stdout.write('\x1b[?1049h\x1b[H\x1b[2J')
    console.log('Your six practice words are:\n\n    ' + r.phrase + '\n\nWrite them down now, on paper. Take as long as you like.\nWhen you press Enter, they disappear from the screen.\n')
    await askHidden('Press Enter when you have written them down. ')
    process.stdout.write('\x1b[?1049l')
    console.log('\nThe helper made a practice key and locked it. The words have been cleared from the screen.')
    state = 'locked'
  }
  if (state === 'locked') {
    for (;;) {
      const phrase = await askHidden('\nYour six practice words: ')
      const slip = spelling(phrase)
      if (slip) { console.log(slip); continue }
      const r = await ask({ do: 'open', phrase })
      if (r.ok) break
      if (r.why !== 'CANNOT_OPEN') stop(`The helper said: ${r.why}`)
      console.log('Not opened. Those are all words from the list, but not the right ones, or not in the right order.')
    }
    console.log('OPENED, inside the helper. The key never left it.')
  }
  console.log('\nChecking the deposit box...')
  let n
  for (;;) {
    n = await ask({ do: 'next' })
    if (n.ok) break
    if (n.why === 'resting') { await code('It is resting. Your 6-digit code, to carry on: ', 'wake'); continue }
    if (n.why === 'EMPTY') {
      console.log('The box is empty. Nothing to answer. To drop in a pretend request, run as the agent:\n    (cd / && sudo -u agent node /usr/lib/at1c/agent-practice.cjs)')
      await ask({ do: 'rest' })
      process.exit(0)
    }
    stop(`The helper said: ${n.why}`)
  }
  console.log('\n─────────────────────────────────────────────\n' + n.friendly + '\n─────────────────────────────────────────────')
  console.log('\nExactly what will be signed:\n' + n.text.split('\n').map((l) => '    ' + l).join('\n'))
  let yes
  for (;;) {
    const a = (await askHidden('\nSay yes? Type y or n, then Enter: ')).toLowerCase()
    if (a === 'y' || a === 'n') { yes = a === 'y'; break }
  }
  let r
  if (!yes) {
    r = await ask({ do: 'answer', id: n.id, digest: n.digest, yes: false })
  } else {
    for (;;) {
      r = await ask({ do: 'answer', id: n.id, digest: n.digest, yes: true, code: await askCode('Your 6-digit code, to say yes: ') })
      if (r.ok) break
      if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
      if (r.why === 'resting') { await code('It is resting. Your 6-digit code, to carry on: ', 'wake'); continue }
      if (r.why === 'locked') stop('LOCKED after three wrong codes. The agent was told no. Start this again, with your six words.')
      stop(`The helper said: ${r.why}`)
    }
  }
  if (!r.ok) stop(`The helper said: ${r.why}`)
  console.log(r.decision === 'approved' ? '\nSIGNED: yes. The receipt is in the agent\'s answer slot.' : '\nSIGNED: no. The agent has a signed "no".')
  await ask({ do: 'rest' })
  console.log('The helper is resting. Run this again and you will need only your code.')
  process.exit(0)
}
main()
