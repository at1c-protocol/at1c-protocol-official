// Moves a REAL approver key into the AT1C helper. Run it as yourself:
//   node /usr/lib/at1c/import-key.cjs ~/at1c-secrets/<key file>.json
// The helper locks the key with six new words and a 6-digit code you choose. This tool then checks, three ways, that
// the helper holds exactly the same key: against the file, and against the gate's pinned public key if there is one.
// It does NOT delete your unlocked file: that is a separate step, once everything matches.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { ask, askHidden, askCode, showWords, spelling, stop } = require('./client.cjs')
const { LocalKeyApprover } = require('./sdk/dist/src/approver.js')

async function main() {
  const file = process.argv[2]
  if (!file) stop('Usage: node /usr/lib/at1c/import-key.cjs <key file>')
  let st
  try { st = fs.statSync(file) } catch { stop(`There is no file ${file}`) }
  if ((st.mode & 0o077) !== 0) stop(`${file} can be read by others. Nothing was done.`)
  let k
  try { k = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { stop(`${file} is not a key file.`) }
  if (k.alg !== 'ML-DSA-65' || typeof k.authority !== 'string' || !/^[0-9a-f]{64}$/.test(k.seed_hex ?? '')) stop(`${file} is not an ML-DSA-65 key file.`)
  const mine = new LocalKeyApprover({ authority: k.authority, seed: new Uint8Array(Buffer.from(k.seed_hex, 'hex')), prompt: async () => false })
    .publicRecord('2026-01-01T00:00:00Z', '2027-12-31T23:59:59Z').public_key

  let { state } = await ask({ do: 'status' })
  if (state !== 'none') {
    const f = await ask({ do: 'forget' })
    if (!f.ok) stop(f.why === 'REAL_KEY' ? 'The helper already holds a real key. Nothing was done.' : `The helper said: ${f.why}`)
    console.log('The practice key has been thrown away, to make room.')
  }
  console.log(`Moving ${k.authority} into the helper.`)
  let r
  for (;;) {
    const a = await askCode('\nChoose your 6-digit code: ')
    if (a !== await askCode('Type the same code again: ')) { console.log('Those two did not match.'); continue }
    r = await ask({ do: 'import', authority: k.authority, seed_hex: k.seed_hex, code: a })
    if (r.ok) break
    if (r.why !== 'CODE') stop(`The helper said: ${r.why}. Nothing was changed.`)
    console.log('Please choose another: ' + r.problem + '.')
  }
  k.seed_hex = ''
  await showWords(r.phrase, k.authority)
  console.log('\nThe helper has locked the key. Now type the six words back, to prove they are written down correctly.')
  // This tool still has the words until the check passes, so a slip in copying them down can be put right here.
  for (;;) {
    const typed = await askHidden(`Your six words for ${k.authority}: `)
    const slip = spelling(typed)
    const o = slip ? undefined : await ask({ do: 'open', phrase: typed })
    if (o?.ok) { console.log('OPENED, inside the helper. The key never left it.'); break }
    if (o && o.why !== 'CANNOT_OPEN') stop(`The helper said: ${o.why}`)
    console.log(slip ?? 'Not opened. Those are all words from the list, but not the right ones, or not in the right order.')
    const again = await askHidden('To see the six words again, type s and press Enter. To try typing them again, just press Enter: ')
    if (again.trim().toLowerCase() === 's') await showWords(r.phrase, k.authority)
  }
  r.phrase = ''

  const p = await ask({ do: 'public' })
  if (!p.ok) stop(`The helper said: ${p.why}`)
  const check = (name, good) => { console.log((good ? 'ok    ' : 'FAIL  ') + name); return good }
  let all = check('the helper holds the same key as the file', p.authority === k.authority && p.record.public_key === mine)
  const pinnedFile = path.join(os.homedir(), 'at1c-gate', 'pinned.json')
  if (fs.existsSync(pinnedFile)) {
    const pinned = JSON.parse(fs.readFileSync(pinnedFile, 'utf8'))[k.authority]
    all = check("it matches the key your gate trusts", pinned?.public_key === p.record.public_key) && all
  }
  await ask({ do: 'rest' })
  if (!all) stop('NOT THE SAME. Keep your unlocked file. Show this to Claude.')
  console.log('\nKEY MOVED. The helper holds it, locked with your six words and your code.')
  console.log('Keep your unlocked file until the gate has used the helper once.')
  process.exit(0)
}
main()
