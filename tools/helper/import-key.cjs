// Moves a REAL key into the AT1C helper. Run it as yourself:
//   node /usr/lib/at1c/import-key.cjs ~/at1c-secrets/<key file>.json
// The first key becomes the helper's main key, locked with six new words and a 6-digit code you choose. Any later key
// (another ML-DSA-65 key such as a registry key, or an SLH-DSA partner key) is added to it, locked with the SAME six
// words and code, which you type to add it. Either way the tool then checks the helper holds exactly the same key.
// It does NOT delete your unlocked file: that is a separate step, once everything matches.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { ask, askHidden, askCode, showWords, spelling, openKey, stop } = require('./client.cjs')
const { LocalKeyApprover } = require('./sdk/dist/src/approver.js')
const fromSdk = (m) => require(require.resolve(m, { paths: [path.join(__dirname, 'sdk')] }))
const { slh_dsa_sha2_192s } = fromSdk('@noble/post-quantum/slh-dsa.js')

const check = (name, good) => { console.log((good ? 'ok    ' : 'FAIL  ') + name); return good }

function readKey(file) {
  let st
  try { st = fs.statSync(file) } catch { stop(`There is no file ${file}`) }
  if ((st.mode & 0o077) !== 0) stop(`${file} can be read by others. Nothing was done.`)
  let k
  try { k = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { stop(`${file} is not a key file.`) }
  if (k.alg === 'ML-DSA-65' && typeof k.authority === 'string' && /^[0-9a-f]{64}$/.test(k.seed_hex ?? '')) {
    const pub = new LocalKeyApprover({ authority: k.authority, seed: new Uint8Array(Buffer.from(k.seed_hex, 'hex')), prompt: async () => false })
      .publicRecord('2026-01-01T00:00:00Z', '2027-12-31T23:59:59Z').public_key
    return { alg: k.alg, label: k.authority, seed_hex: k.seed_hex, pub }
  }
  if (k.alg === 'SLH-DSA-SHA2-192s' && typeof k.partner_of === 'string' && /^[0-9a-f]{144}$/.test(k.seed_hex ?? '')) {
    const pub = Buffer.from(slh_dsa_sha2_192s.keygen(Buffer.from(k.seed_hex, 'hex')).publicKey).toString('base64url')
    return { alg: k.alg, label: k.partner_of, seed_hex: k.seed_hex, pub }
  }
  stop(`${file} is not a key file this helper knows (ML-DSA-65, or an SLH-DSA-SHA2-192s partner key).`)
}

async function firstKey(k) {
  if (k.alg !== 'ML-DSA-65') stop('The first key must be an ML-DSA-65 approver key.')
  console.log(`Moving ${k.label} into the helper.`)
  let r
  for (;;) {
    const a = await askCode('\nChoose your 6-digit code: ')
    if (a !== await askCode('Type the same code again: ')) { console.log('Those two did not match.'); continue }
    r = await ask({ do: 'import', authority: k.label, seed_hex: k.seed_hex, code: a })
    if (r.ok) break
    if (r.why !== 'CODE') stop(`The helper said: ${r.why}. Nothing was changed.`)
    console.log('Please choose another: ' + r.problem + '.')
  }
  await showWords(r.phrase, k.label)
  console.log('\nThe helper has locked the key. Now type the six words back, to prove they are written down correctly.')
  // This tool still has the words until the check passes, so a slip in copying them down can be put right here.
  for (;;) {
    const typed = await askHidden(`Your six words for ${k.label}: `)
    const slip = spelling(typed)
    const o = slip ? undefined : await ask({ do: 'open', phrase: typed })
    if (o?.ok) { console.log('OPENED, inside the helper. The key never left it.'); break }
    if (o && o.why !== 'CANNOT_OPEN') stop(`The helper said: ${o.why}`)
    console.log(slip ?? 'Not opened. Those are all words from the list, but not the right ones, or not in the right order.')
    const again = await askHidden('To see the six words again, type s and press Enter. To try typing them again, just press Enter: ')
    if (again.trim().toLowerCase() === 's') await showWords(r.phrase, k.label)
  }
  r.phrase = ''
  const p = await ask({ do: 'public' })
  if (!p.ok) stop(`The helper said: ${p.why}`)
  let all = check('the helper holds the same key as the file', p.authority === k.label && p.record.public_key === k.pub)
  const pinnedFile = path.join(os.homedir(), 'at1c-gate', 'pinned.json')
  if (fs.existsSync(pinnedFile)) {
    const pinned = JSON.parse(fs.readFileSync(pinnedFile, 'utf8'))[k.label]
    all = check('it matches the key your gate trusts', pinned?.public_key === p.record.public_key) && all
  }
  return all
}

async function extraKey(k) {
  await openKey('your key')
  console.log(`\nAdding ${k.label}${k.alg === 'ML-DSA-65' ? '' : ' (its SLH-DSA partner key)'} to the helper, locked with the same six words and code.`)
  let r
  for (;;) {
    const phrase = await askHidden('Your six words: ')
    const slip = spelling(phrase)
    if (slip) { console.log(slip); continue }
    r = await ask({ do: 'add-key', phrase, code: await askCode('Your 6-digit code: '), alg: k.alg, label: k.label, seed_hex: k.seed_hex })
    if (r.ok) break
    if (r.why === 'CANNOT_OPEN') { console.log('Those six words do not open your key. Try again.'); continue }
    if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
    if (r.why === 'resting') { await openKey('your key'); continue }
    stop(`The helper said: ${r.why === 'EXISTS' ? 'it already holds this key' : r.why}. Nothing was changed.`)
  }
  const p = await ask({ do: 'public' })
  if (!p.ok) stop(`The helper said: ${p.why}`)
  const held = p.ring.find((x) => x.name === r.name)
  let all = check('the helper holds the same key as the file', held?.public_key === k.pub)
  if (r.chip === false) console.log('Note: the security chip could not be updated. After a restart, use your six words.')
  else if (r.chip) all = check('the security chip holds it too', true) && all
  return all
}

async function main() {
  const file = process.argv[2]
  if (!file) stop('Usage: node /usr/lib/at1c/import-key.cjs <key file>')
  const k = readKey(file)
  const { state } = await ask({ do: 'status' })
  let all
  if (state === 'none') all = await firstKey(k)
  else {
    await openKey('your key')
    const who = await ask({ do: 'public' })
    if (!who.ok) stop(`The helper said: ${who.why}`)
    if (who.authority === 'practice#1') {
      const f = await ask({ do: 'forget' })
      if (!f.ok) stop(`The helper said: ${f.why}`)
      console.log('The practice key has been thrown away, to make room.')
      all = await firstKey(k)
    } else all = await extraKey(k)
  }
  k.seed_hex = ''
  await ask({ do: 'rest' })
  if (!all) stop('NOT THE SAME. Keep your unlocked file. Show this to Claude.')
  console.log('\nKEY MOVED. The helper holds it, locked with your six words and your code.')
  console.log('Keep your unlocked file until the key has been used through the helper once.')
  process.exit(0)
}

main()
