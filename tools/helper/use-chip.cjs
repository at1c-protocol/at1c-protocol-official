// Sets up the security chip, so that after a restart only your 6-digit code is needed, not the six words.
// Run it as yourself:  node /usr/lib/at1c/use-chip.cjs
const { ask, askCode, openKey, stop } = require('./client.cjs')

async function main() {
  await openKey('your key')
  console.log('\nThe chip will keep a locked copy of your key, which opens only with your code, on this computer only.')
  for (;;) {
    const r = await ask({ do: 'chip-enrol', code: await askCode('Your 6-digit code, to set up the chip: ') })
    if (r.ok) break
    if (r.why === 'wrong') { console.log(`That code is not right. Tries left: ${r.tries_left}`); continue }
    if (r.why === 'resting') { await openKey('your key'); continue }
    const why = {
      CHIP_RESET_PASSWORD_NOT_SET: "the chip's reset password is not set, so a thief could undo its count of wrong tries",
      NO_CHIP: 'no security chip could be used', NO_CHIP_TOOLS: 'the chip tools (tpm2-tools) are not installed',
      CHIP_RESTING: 'the chip is resting after too many wrong tries; try again tomorrow',
      CHIP_FEW_TRIES_LEFT: 'the chip has few tries left today; try again tomorrow', locked: 'three wrong codes',
    }[r.why] ?? r.why
    stop(`NOT SET UP: ${why}. Nothing changed: the six words still work as before.`)
  }
  await ask({ do: 'rest' })
  console.log('CHIP SET UP. After a restart, your 6-digit code opens the key. Keep your six words on paper for emergencies.')
  process.exit(0)
}
main()
