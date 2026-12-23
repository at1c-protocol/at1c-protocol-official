// What counts as a BIG decision: one the helper signs only in the quiet room (quiet.cjs). Decided here from the request
// itself, never from what an agent, the gate or the window says about it. Changing this list is itself a big decision.
const FOLDERS = ['tools/', 'packages/sdk/', '.github/', '.at1c/'] // the helper, the gate, and the code that signs and checks
const FILES = ['package.json', 'package-lock.json', 'register-agent.js', 'generate-agent-keys.js', 'cleanup-legacy-agents.js']
const NAMES = [/^trusted-[^/]*$/, /^revoked[^/]*$/, /(^|\/)\.git(modules|attributes|ignore|leaksignore)$/, /(^|\/)\.gitleaks\.toml$/]

const bigPath = (p) => {
  const s = p.normalize('NFKC').toLowerCase()
  return FOLDERS.some((f) => s.startsWith(f)) || FILES.includes(s) || NAMES.some((r) => r.test(s))
}
/** A merge is big if it touches any of these. A list that cannot be read is big too. */
function bigMerge(payload) {
  const all = [payload?.files, payload?.deleted]
  if (!all.every(Array.isArray)) return true
  const paths = all.flat().map((f) => (typeof f === 'string' ? f : f?.path))
  return paths.length === 0 || paths.some((p) => typeof p !== 'string' || bigPath(p))
}
module.exports = { bigMerge }
