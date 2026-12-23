// A PRETEND agent, for practice. Run it as the agent user:  sudo -u agent node /usr/lib/at1c/agent-practice.cjs
// It drops one request into the deposit box, waits for the human's answer, then a practice gate checks the receipt.
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const crypto = require('node:crypto')
const { Gate, MemoryNonceStore, NO_REVOCATIONS } = require('./sdk/dist/src/gate.js')

const BOX = process.env.AT1C_BOX || '/srv/at1c/box'
const ANSWERS = process.env.AT1C_ANSWERS || '/srv/at1c/answers'
const WAIT_MS = 15 * 60 * 1000
const me = os.userInfo().username
const stop = (m) => { console.error('\n' + m); process.exit(1) }

const id = crypto.randomBytes(16).toString('hex')
const request = { request: 'AT1C/practice-request/v1', kind: 'heating-oil', litres: 500, price_pence: 31000 }
try {
  const fd = fs.openSync(path.join(BOX, id + '.json'), 'wx', 0o644)
  fs.writeFileSync(fd, JSON.stringify(request) + '\n')
  fs.fchmodSync(fd, 0o644) // so the helper can read it; nobody can list the box to find it
  fs.closeSync(fd)
} catch (e) { stop(`Could not use the deposit box (${e.code}).`) }
console.log(`I am "${me}". I dropped a request in the deposit box: order 500 litres of heating oil, £310.00.`)
console.log('Waiting for the human to answer. In another terminal, run:  node /usr/lib/at1c/practice.cjs')

const answer = path.join(ANSWERS, id + '.json')
const started = Date.now()
const tick = setInterval(() => {
  let bundle
  try { bundle = JSON.parse(fs.readFileSync(answer, 'utf8')) } catch {
    if (Date.now() - started > WAIT_MS) { clearInterval(tick); stop('No answer after 15 minutes. The request stays in the box.') }
    return
  }
  clearInterval(tick)
  check(bundle)
}, 1000)

async function check(bundle) {
  console.log(`\nAnswer received: ${bundle.receipt.decision.toUpperCase()}, signed by ${bundle.receipt.approval.authority}.`)
  // PRACTICE ONLY: the gate takes the key from the helper's own answers folder. A real gate pins its key itself.
  const pub = JSON.parse(fs.readFileSync(path.join(ANSWERS, 'practice-key.pub.json'), 'utf8'))
  const gate = new Gate({
    audience: 'at1c-practice-gate', pinned: { [pub.authority]: pub.record }, allowedAlgs: ['ML-DSA-65'],
    nonces: new MemoryNonceStore(), revoked: NO_REVOCATIONS,
  })
  const action = { agent_id: me, type: 'house.heating-oil.order', resource: 'house:heating-oil' }
  const order = (p) => `pretend order placed: ${p.litres} litres, £${(p.price_pence / 100).toFixed(2)}`
  const first = await gate.run(action, bundle, order)
  console.log('Practice gate, first try:  ' + (first.status === 'executed' ? 'LET THROUGH, ' + first.result : 'REFUSED (' + first.code + ')'))
  const again = await gate.run(action, bundle, order)
  console.log('Practice gate, same receipt again:  ' + (again.status === 'executed' ? 'LET THROUGH (this should not happen)' : 'REFUSED (' + again.code + '), as it should be'))
  const cheat = await gate.run(action, { ...bundle, attachment: { ...bundle.attachment, payload: { litres: 5000, price_pence: 31000 } } }, order)
  console.log('Practice gate, agent changes 500 litres to 5000:  ' + (cheat.status === 'executed' ? 'LET THROUGH (this should not happen)' : 'REFUSED (' + cheat.code + '), as it should be'))
}
