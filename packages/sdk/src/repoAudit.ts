// AT1C repository receipts: the audit command (spec/repo-receipts.md section 7).
// Re-checks every receipt already kept in .at1c/receipts/. The merge gate checks only the NEW receipt at merge
// time; this looks back over all the old ones, at any time, by anyone, and changes nothing (read-only).
//
// For each receipt it checks: the file itself; the signature; that the key was pinned and valid AT issued_at
// (not now, so an old receipt stays checkable after its key's valid_until); that it approved a repo.merge for this
// repository and branch at this gate; that it was added once and never edited; and that the files which landed are
// exactly the files that were approved. It skips expiry and replay: old receipts are expired and spent by design.
// If the key, or the receipt itself, has since been revoked it says so (FLAGGED), never silently passes.
//
// HONEST LIMITS
// - issued_at is the signer's own clock: nothing independent proves when a receipt was signed (trusted time is
//   not shipped yet). A key that leaked and was revoked could sign a backdated receipt. That is why a revoked
//   key is always flagged.
// - The agent named in a receipt is taken from the receipt itself: the merge request that named the agent is
//   not kept anywhere, so the audit cannot re-check it.
// - Where the merge landed is worked out from git: the next point the branch is known to have been at (the base
//   of a later receipt, or the commit being audited). Something pushed without a receipt in between shows up as a
//   mismatch on the receipt before it.
import { execFileSync } from 'child_process'
import { jcs, attachmentHashOf, verifyReceiptV2, verifyReceiptV3, type KeyRecord, type ReceiptFormat, type VerifyCode } from './verify'
import { makeRepoPayload, readRepoChanges, RepoPayloadError, RECEIPTS_DIR, type RepoErrorCode } from './repo'
import { REPO_MERGE_TYPE } from './repoDisplay'

const MAX_BUNDLE_BYTES = 4 * 1024 * 1024
const RE_RECEIPT_FILE = /^at1c_[0-9A-HJKMNP-TV-Z]{26}\.json$/

export type AuditCode =
  | VerifyCode
  | RepoErrorCode
  | 'KEY_REVOKED_SINCE'
  | 'RECEIPT_REVOKED'
  | 'BAD_RECEIPT_FILE'
  | 'NO_ATTACHMENT'
  | 'NOT_ADDED_ONCE'
  | 'RECEIPT_CHANGED'
  | 'NOT_FAST_FORWARD'
  | 'MORE_THAN_ONE_RECEIPT'
  | 'NOT_LANDED'
  | 'PAYLOAD_MISMATCH'
  | 'AUDIT_ERROR'

export interface AuditEntry {
  /** Path of the receipt file in the repository. */
  path: string
  /** ok = every check passed; flagged = valid when made, but revoked since; failed = a check failed. */
  status: 'ok' | 'flagged' | 'failed'
  code: AuditCode
  detail?: string
  receipt_id?: string
  issued_at?: string
  authority?: string
  /** Commit that added the receipt file. */
  added_in?: string
  /** Branch tip before the merge (from the approved payload). */
  base?: string
  /** Where the merge is taken to have landed (see HONEST LIMITS). */
  landed?: string
}

export interface AuditReport {
  /** The commit audited (the `at` ref, resolved). */
  at: string
  /** True only if there is no flagged or failed entry. An empty folder is ok. */
  ok: boolean
  entries: AuditEntry[]
}

export interface AuditOptions {
  /** Any copy of the repository, bare or not. Nothing is written to it. */
  repoDir: string
  /** What to audit, e.g. "refs/heads/main". Receipts are read from this commit's .at1c/receipts/. */
  at: string
  /** Plain repository name, as the gate was set up, e.g. "at1c-protocol-official". */
  repo: string
  /** The protected branch the receipts approved merges into, e.g. "main". */
  branch: string
  /** The gate's own name: each receipt must have been made for this gate. */
  audience: string
  /** Public keys, as the gate pins them. A key's `revoked: true` is reported, not hidden. */
  pinned: Record<string, KeyRecord>
  allowedAlgs: string[]
  /** Revoked receipt ids (same list the gate uses). Use NO_REVOCATIONS only as a deliberate choice. */
  revoked: () => Set<string>
}

function git(repoDir: string, args: string[]): Buffer {
  // Argument list, no shell: nothing in a ref or path is ever run as a command.
  return execFileSync('git', ['-C', repoDir, ...args], { maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'pipe'] })
}
const gitText = (repoDir: string, args: string[]): string => git(repoDir, args).toString('utf8').trim()
const gitOk = (repoDir: string, args: string[]): boolean => {
  try {
    git(repoDir, args)
    return true
  } catch {
    return false
  }
}
const lines = (s: string): string[] => s.split('\n').map((x) => x.trim()).filter((x) => x.length > 0)
const utf8 = new TextDecoder('utf-8', { fatal: true })
const RE_COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

function resolveCommit(repoDir: string, ref: string): string {
  if (typeof ref !== 'string' || ref.length === 0 || ref.startsWith('-')) throw new Error(`not a usable ref: ${JSON.stringify(ref)}`)
  return gitText(repoDir, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
}

interface Loaded {
  path: string
  name: string
  bundle?: any
  problem?: { code: AuditCode; detail: string }
}

/** Read every file under .at1c/receipts/ at `at`. A file that is not a well-formed bundle is kept as a problem. */
function loadReceipts(repoDir: string, at: string): Loaded[] {
  // -z: raw paths, never quoted. Lines: "<mode> <type> <id>\t<path>"
  const raw = git(repoDir, ['ls-tree', '-r', '-z', '--full-tree', at, '--', RECEIPTS_DIR]).toString('latin1')
  const out: Loaded[] = []
  for (const rec of raw.split('\0')) {
    if (rec === '') continue
    const tab = rec.indexOf('\t')
    const [mode, type, id] = rec.slice(0, tab).split(' ')
    let p: string
    try {
      p = utf8.decode(Buffer.from(rec.slice(tab + 1), 'latin1'))
    } catch {
      out.push({ path: '(path not valid UTF-8)', name: '', problem: { code: 'BAD_RECEIPT_FILE', detail: 'path is not valid UTF-8' } })
      continue
    }
    const name = p.slice(RECEIPTS_DIR.length)
    const bad = (detail: string) => out.push({ path: p, name, problem: { code: 'BAD_RECEIPT_FILE', detail } })
    if (type !== 'blob' || mode !== '100644') { bad('expected a normal file (mode 100644)'); continue }
    if (!RE_RECEIPT_FILE.test(name)) { bad('expected .at1c/receipts/<receipt_id>.json'); continue }
    const size = Number(gitText(repoDir, ['cat-file', '-s', id]))
    if (!(size <= MAX_BUNDLE_BYTES)) { bad('receipt file too large'); continue }
    let bundle: any
    try {
      bundle = JSON.parse(utf8.decode(git(repoDir, ['cat-file', 'blob', id])))
    } catch {
      bad('receipt file is not valid JSON')
      continue
    }
    if (bundle?.receipt?.receipt_id + '.json' !== name) { bad('file name must be the receipt id'); continue }
    out.push({ path: p, name, bundle })
  }
  return out
}

/** Re-check every receipt kept in .at1c/receipts/ at `at`. Read-only; never throws (errors become AUDIT_ERROR). */
export function auditRepoReceipts(o: AuditOptions): AuditReport {
  let at: string
  let loaded: Loaded[]
  try {
    if (typeof o.repo !== 'string' || o.repo.length === 0) throw new Error('audit: `repo` is required')
    if (typeof o.branch !== 'string' || o.branch.length === 0) throw new Error('audit: `branch` is required')
    if (typeof o.audience !== 'string' || o.audience.length === 0) throw new Error('audit: `audience` is required')
    at = resolveCommit(o.repoDir, o.at)
    loaded = loadReceipts(o.repoDir, at)
  } catch (e: any) {
    return { at: '', ok: false, entries: [{ path: '', status: 'failed', code: 'AUDIT_ERROR', detail: String(e?.message ?? e) }] }
  }

  // Points the branch is known to have been at: the commit being audited, plus the base of every receipt whose
  // signature checks out (a human approved a change made on that tip). An unsigned or forged file adds nothing.
  const knownTips = new Set<string>([at])
  for (const l of loaded) {
    if (l.problem) continue
    try {
      if (!signedCheck(o, l.bundle).ok) continue
    } catch {
      continue
    }
    const b = l.bundle.attachment.payload?.base
    if (typeof b === 'string' && RE_COMMIT.test(b) && gitOk(o.repoDir, ['cat-file', '-e', `${b}^{commit}`])) knownTips.add(b)
  }

  const entries = loaded.map((l) => {
    try {
      return auditOne(o, at, l, knownTips)
    } catch (e: any) {
      return { path: l.path, status: 'failed', code: 'AUDIT_ERROR', detail: String(e?.message ?? e) } as AuditEntry
    }
  })
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  return { at, ok: entries.every((e) => e.status === 'ok'), entries }
}

/** Steps 1-2: the attachment, then the standard verifier run "as of" issued_at. Expiry and replay are skipped on
 *  purpose (spec section 7). A key's revoked flag is set aside here and reported last, so revocation is flagged,
 *  never hidden. */
function signedCheck(o: AuditOptions, bundle: any): { ok: boolean; code: AuditCode; detail?: string } {
  const r = bundle.receipt
  if (bundle.attachment == null) return { ok: false, code: 'NO_ATTACHMENT' }
  // Old receipts stay checkable: format 2 (SDK 3.x) and format 3 (SDK 4.x), each by its own rules.
  const format: ReceiptFormat | undefined = r?.version === '3' ? '3' : r?.version === '2' ? '2' : undefined
  if (!format) return { ok: false, code: 'SCHEMA', detail: 'unknown receipt format' }
  let payloadHash: string
  try {
    payloadHash = attachmentHashOf(bundle.attachment, format)
  } catch {
    return { ok: false, code: 'SCHEMA', detail: format === '3'
      ? 'attachment must be exactly { payload, salt } or { payload, salt, description }'
      : 'attachment must be exactly { payload, salt }' }
  }
  const issued = typeof r?.issued_at === 'string' ? Date.parse(r.issued_at) : NaN
  // Null prototype: an authority named "__proto__" or "constructor" can only ever be an ordinary entry.
  const pinnedAsOf: Record<string, KeyRecord> = Object.create(null)
  for (const [k, rec] of Object.entries(o.pinned)) pinnedAsOf[k] = { ...rec, revoked: false }
  const v = (format === '3' ? verifyReceiptV3 : verifyReceiptV2)(r, {
    now: new Date(Number.isFinite(issued) ? issued : 0),
    pinned: pinnedAsOf,
    allowedAlgs: o.allowedAlgs,
    expected: {
      audience: o.audience,
      agent_id: r?.actor?.agent_id, // not independently known later (HONEST LIMITS)
      type: REPO_MERGE_TYPE,
      resource: `${o.repo}:${o.branch}`,
      payload_hash: payloadHash,
    },
    nonces: { checkAndRecord: () => true }, // replay skipped: old receipts are spent by design
    revoked: new Set<string>(), // receipt revocation reported last
  })
  return { ok: v.ok, code: v.code }
}

function auditOne(o: AuditOptions, at: string, l: Loaded, knownTips: Set<string>): AuditEntry {
  if (l.problem) return { path: l.path, status: 'failed', code: l.problem.code, detail: l.problem.detail }
  const bundle = l.bundle
  const r = bundle.receipt
  const e: AuditEntry = { path: l.path, status: 'failed', code: 'AUDIT_ERROR', receipt_id: r?.receipt_id }
  if (typeof r?.issued_at === 'string') e.issued_at = r.issued_at
  if (typeof r?.approval?.authority === 'string') e.authority = r.approval.authority
  const fail = (code: AuditCode, detail?: string): AuditEntry => ({ ...e, status: 'failed', code, detail })

  // 1-2. Attachment, signature, key valid AT issued_at, gate name, repo.merge, repository:branch, fingerprint.
  const v = signedCheck(o, bundle)
  if (!v.ok) return fail(v.code, v.detail)

  // 3. History of the receipt file: added exactly once, never edited or removed since.
  const added = lines(gitText(o.repoDir, ['log', '--no-renames', '--diff-filter=A', '--format=%H', at, '--', l.path]))
  if (added.length !== 1) return fail('NOT_ADDED_ONCE', `added ${added.length} times in this history`)
  const addedIn = added[0]
  e.added_in = addedIn
  const touched = lines(gitText(o.repoDir, ['log', '--no-renames', '--format=%H', at, '--', l.path]))
  if (touched.length !== 1 || touched[0] !== addedIn) return fail('RECEIPT_CHANGED', 'the receipt file was changed after it was added')

  // 4. The files that landed are exactly the files that were approved.
  const base = bundle.attachment.payload?.base
  if (typeof base !== 'string' || !RE_COMMIT.test(base) || !gitOk(o.repoDir, ['cat-file', '-e', `${base}^{commit}`])) {
    return fail('BAD_BASE', 'the approved base commit is not in this repository')
  }
  e.base = base
  if (!gitOk(o.repoDir, ['merge-base', '--is-ancestor', base, addedIn])) return fail('NOT_FAST_FORWARD', 'the receipt was not added on top of its base')
  // Where it landed: the nearest known branch position at or after the receipt commit.
  let landed = ''
  let best = Infinity
  for (const t of knownTips) {
    if (t === base || !gitOk(o.repoDir, ['merge-base', '--is-ancestor', addedIn, t])) continue
    const d = Number(gitText(o.repoDir, ['rev-list', '--count', `${addedIn}..${t}`]))
    if (d < best) { best = d; landed = t }
  }
  if (!landed) return fail('NOT_LANDED', 'no known branch position contains this receipt')
  e.landed = landed
  let changes
  try {
    changes = readRepoChanges(o.repoDir, base, landed).changes
  } catch (err) {
    if (err instanceof RepoPayloadError) return fail(err.code, err.message)
    throw err
  }
  const inFolder = changes.filter((c) => c.path.startsWith(RECEIPTS_DIR))
  if (inFolder.length !== 1 || inFolder[0].path !== l.path) {
    return fail('MORE_THAN_ONE_RECEIPT', `${inFolder.length} receipt files changed in this merge; expected only this one`)
  }
  let ours: string
  try {
    ours = jcs(makeRepoPayload(base, changes))
  } catch (err) {
    if (err instanceof RepoPayloadError) return fail(err.code, err.message)
    throw err
  }
  let theirs: string
  try {
    theirs = jcs(bundle.attachment.payload)
  } catch {
    return fail('SCHEMA')
  }
  if (ours !== theirs) {
    return fail('PAYLOAD_MISMATCH', 'the files between base and where it landed are not the approved files: ' +
      'either the merge changed more, or something landed afterwards without a receipt')
  }

  // 5. Valid when made. Revoked since? Say so.
  if (Object.prototype.hasOwnProperty.call(o.pinned, r.approval.authority) && o.pinned[r.approval.authority].revoked) return { ...e, status: 'flagged', code: 'KEY_REVOKED_SINCE', detail: 'valid when made, but this key has since been revoked' }
  if (o.revoked().has(r.receipt_id)) return { ...e, status: 'flagged', code: 'RECEIPT_REVOKED', detail: 'valid when made, but this receipt has since been revoked' }
  return { ...e, status: 'ok', code: 'OK' }
}
