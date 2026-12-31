# @at1c/sdk: AI asks first. You stay in charge.

**The Human Authorisation Layer**

> No action without consent. No consent without proof.

AI agents can send, pay, file and delete on your behalf. AT1C makes them ask first. Nothing runs until you say yes to that exact action, and you get a signed receipt that proves you did.

No more wild west. Just a simple rule: **ask, approve, prove, verify.**

- **Nothing runs without your yes.** The Gate only runs an action when it holds a receipt you signed for exactly that action. Change one detail and it refuses.
- **Built for the quantum future, from day one.** Receipts use ML-DSA-65 (NIST FIPS 204), a post-quantum signature, so your proof is built to hold up in the years ahead. As far as we've found, no other open agent-approval protocol starts there.
- **You own it.** Your key stays with you. No platform, no account, no gatekeeper. MIT licensed, free for everyone.
- **Evidence, not promises.** Every approval and every refusal becomes a signed record anyone can verify. That gives people, businesses and regulators something solid to point to, and helps keep AI inside the rule of law.
- **One use only.** A receipt can't be replayed.
- **Starts in minutes, grows with you.** Begin on one machine today. Move to stronger setups later without changing your code.

AT1C is a human-signed, single-use, scope-bound approval receipt that a gate verifies before an action runs. Any chain or anchor is optional.

The wire format is defined in `spec/receipt.md` (receipt format "3"). Where this README and the spec disagree, the spec wins.

> **New in 4.6:** `npx @at1c/sdk merge <branch>`, to sign for what your agent changed and merge it.

> **New in 4.5:** `npx @at1c/sdk setup`, from nothing to your first signed yes. The locked key file (`spec/key-file.md`) is included for early use. Node 20.19 or newer is needed; earlier versions said 18, but the signing library needs 20.19.

> **4.0.0 is a breaking release (receipt format 3).** Your receipts no longer carry the agent's free-text description. It now travels in the private attachment, so a receipt you share or time-stamp cannot carry a hidden message in the agent's wording. Receipts are signed under a new label, `AT1C/receipt/v3`. Gates accept format 3 only; older format 2 receipts (for example in `.at1c/receipts/`) are still checked by the audit. See "Upgrading from 3.x" below.

> **New in 3.1: receipts for code changes.** An AI agent's change only lands on your branch when you have signed for exactly those files. See "Repository receipts" below.

> **3.0.0 is a breaking release (receipt format 2).** Receipts are now signed under their own label, every receipt has a salted fingerprint and travels with its attachment as one bundle, and every receipt names the one gate it is for. Format 1 receipts are refused. See "Upgrading from 2.x" below.

License: MIT

## Your first yes, in one command

```bash
npx @at1c/sdk setup
```

It makes your key, sets up the folder you are in, and lets a pretend agent ask you something. Answer `y` or `n`, and you have your first signed receipt. Nothing is sent anywhere. Needs Node 20.19 or newer.

What it leaves behind:

| | |
|---|---|
| `~/at1c-secrets/local_me.mldsa65.json` | Your secret key, in your home folder, readable only by you. Back it up. If it is lost, you can no longer sign with it; if it leaks, set `"revoked": true` for it in `trusted-keys.json`. |
| `trusted-keys.json` | The public half. The Gate trusts only the keys listed here. |
| `at1c.json` | Which key and gate name this folder uses. No secrets. |
| `receipts.json`, `.at1c/` | What you approved, and the used receipts. Git is told to ignore them. |

Run it again any time: it never replaces a key or changes what is already there. To choose the names yourself: `npx @at1c/sdk setup --name "did:web:example.com#user-1" --gate gate.example.com`.

Then add it to your project:

```bash
npm install @at1c/sdk
```

## Sign what your AI agent changed

```bash
npx @at1c/sdk@latest setup --no-try
git add at1c.json trusted-keys.json .gitignore && git commit -m "at1c set-up"
npx @at1c/sdk@latest merge <branch>
```

Your agent works on its own branch. You go to the branch you want it merged into, run `merge`, see every file it changed, and type `yes`. Your branch moves forward to exactly those files, with your signed receipt kept inside the project.

**Know the limit:** the key and your agent share one computer account. This records your yes; it does not stop a hijacked agent, or anyone running `git merge` by hand. Nothing here has had an outside security review.

## Quick start

```ts
import { AT1C } from '@at1c/sdk'

const at1c = new AT1C({
  authority: 'local#me',    // the two names in your at1c.json
  audience:  'my-project',  // the name of this gate; every receipt is made for exactly this name
})

const result = await at1c.enforce(
  {
    agentId:  'agent_payments',
    action:   'send_payment',
    resource: 'acct:123',
    payload:  { amount: 500, currency: 'GBP', to: 'john_smith' },
  },
  async (payload) => sendPayment(payload) // runs only if a valid receipt exists
)

if (result.status === 'approved') {
  console.log('Done. Receipt ID:', result.receipt.receipt_id)
} else {
  console.log('Blocked:', result.reason)
}
```

You are shown the gate name, the real action, resource and payload and asked y/n. The function receives the payload back in canonical form, so what runs is exactly what was approved.

`result.reason` is `blocked_policy`, `user_rejected`, or a verification code such as `EXPIRED`, `CONTEXT_MISMATCH`, `REPLAY` or `GATE_ERROR`.

## How it works

```
request  ->  deny-list check  ->  Approver shows the real payload, human signs
         ->  bundle saved     ->  Gate verifies  ->  action runs once
```

| Rule | How it is provided |
|---|---|
| 1. No Implicit Authority | Only a pinned human key's approved signature grants anything. A policy of allow does not skip the human. |
| 2. Context Binding | The receipt signs the gate name (audience), agent id, action type, resource and a salted fingerprint of the payload; the Gate recomputes the fingerprint itself from the attachment. |
| 3. Proof Integrity | JCS (RFC 8785) canonical bytes signed with ML-DSA-65 (FIPS 204) under the label `AT1C/receipt/v3`; the algorithm is inside the signed bytes and allow-listed. |
| 4. Verification Before Execution | The Gate runs the full check before the side effect, and fails closed if the nonce store is unavailable. |
| 5. Replay Protection | Single-use nonce (durable, atomic), short expiry (default 5 minutes, maximum 24 hours), revocation by receipt id. |

## Receipt and bundle (format 3)

```json
{
  "version": "3",
  "receipt_id": "at1c_01JA0000000000000000000001",
  "decision": "approved",
  "issued_at": "2026-10-13T10:00:00Z",
  "expires_at": "2026-10-13T10:05:00Z",
  "audience": "gate.example.com",
  "actor": { "agent_id": "agent_payments", "public_key": "unspecified" },
  "action": {
    "type": "send_payment", "class": "irreversible", "resource": "acct:123",
    "payload_hash": "sha256:<64 hex>"
  },
  "display_digest": "sha256:<64 hex>",
  "approval": { "authority": "did:web:example.com#user-1", "alg": "ML-DSA-65", "signature": "<b64url>" },
  "nonce": "<32 random bytes, b64url>"
}
```

`display_digest` is the hash of the exact text you were shown, so an auditor can prove what you saw. Denials are signed receipts too. The agent's free text is not in the receipt: its description lives in the attachment, and the approver makes the nonce, salt, times and receipt id.

A receipt never travels alone. The Approver returns a **bundle**:

```json
{
  "receipt": { "version": "3", "...": "..." },
  "attachment": {
    "payload": { "amount": 500, "currency": "GBP", "to": "john_smith" },
    "salt": "<32 random bytes, b64url>",
    "description": "Pay John for the March invoice"
  }
}
```

`description` is there only if the agent gave one. `payload_hash` is the fingerprint of the whole attachment (payload, salt and description together), so nobody holding only the receipt can guess the payload or read the description, and changing the description after you approved breaks the match. The Gate refuses a receipt without its attachment. Bundles are saved together in `receipts.json` (mode 600): that file holds your payloads in plain view. To show a receipt to someone else, or to time-stamp it, hand over `receiptOnly(bundle)`.

The salt is not a key. If it is lost before the action runs, the Gate refuses and you approve again. If it is lost afterwards, the receipt still proves what kind of action you approved and when, but the exact payload can no longer be matched.

## Verifying elsewhere

Any system can verify a receipt, using its own pinned keys (never a key taken from the receipt):

```ts
import { verifyReceiptV3, attachmentHashOf, FileNonceStore } from '@at1c/sdk'

const { receipt, attachment } = bundle
const verdict = verifyReceiptV3(receipt, {
  now: new Date(),
  pinned: trustedKeys.keys,
  allowedAlgs: ['ML-DSA-65'],
  expected: {
    audience: 'gate.example.com', // YOUR verifier's own name, from your own settings
    agent_id, type, resource,
    payload_hash: attachmentHashOf(attachment), // computed by you from the attachment you were handed
  },
  nonces: new FileNonceStore('.at1c/nonces'),
  revoked: new Set(),
})
// verdict.ok, verdict.code
```

Codes: `OK`, `SCHEMA`, `ALG_NOT_ALLOWED`, `UNKNOWN_AUTHORITY`, `KEY_NOT_VALID`, `BAD_SIGNATURE`, `DENIED`, `BAD_TTL`, `NOT_YET_VALID`, `EXPIRED`, `AUDIENCE_MISMATCH`, `CONTEXT_MISMATCH`, `REVOKED`, `REPLAY`. `Gate.run()` can also return `NO_ATTACHMENT` and `GATE_ERROR`.

Conformance vectors: `spec/test-vectors/receipt-v3.json` (and `receipt-v2.json` for the read-only format 2 check).

To check a receipt made before 4.0.0 (format 2), use `verifyReceiptV2(receipt, ctx)` with `attachmentHashOf(attachment, '2')`. Use it for audits only, never in a gate.

> **Removed in 2.0.0:** the old pre-v1 `signReceipt()`, `verifyReceipt()` and `buildReceipt()`. The old verifier trusted the public key inside the receipt, so anyone could forge one. Use the Approver and Gate.

### Upgrading from 3.x

- Upgrade the approver, every gate and any verify server together. A 4.x gate refuses format 2 receipts (`SCHEMA`), and a 3.x gate refuses format 3 receipts. Format 2 receipts expire within 24 hours, so nothing live is lost.
- `bundle.receipt.action.description` is gone. Read the agent's description from `bundle.attachment.description`.
- `verifyReceiptV2` is now `verifyReceiptV3` for live checks; `verifyReceiptV2` stays for auditing old receipts. `RECEIPT_CONTEXT` is now `AT1C/receipt/v3` (`RECEIPT_CONTEXT_V2` keeps the old label).
- `attachmentHashOf(attachment)` checks format 3 attachments; pass `'2'` as the second argument for an old one.
- Type `ReceiptV3` replaces `ReceiptV2` for new receipts.
- Receipts already kept in `.at1c/receipts/` need no change: the audit command checks each by its own format.
- New since 3.1.1: the audit command, `auditRepoReceipts(options)` (and `tools/audit-receipts.mjs` in the repo), re-checks every receipt kept in a repository. (It was planned as 3.2.0; it ships in 4.0.0 instead.)

### Upgrading from 2.x

- `new AT1C({ authority, audience })`: `audience` is now required. `new Gate({ audience, ... })` too.
- `approver.approve(request)` returns a bundle `{ receipt, attachment }`, and the request needs an `audience`.
- `gate.run(action, bundle, fn)`: pass the bundle; `action` no longer carries the payload (it comes from the attachment).
- `verifyReceiptV1` is now `verifyReceiptV2`; `payloadHashOf(payload)` is now `attachmentHashOf({ payload, salt })`; `expected` needs `audience`.
- `receipts.json` entries are bundles. `enforce()` results also carry `bundle`.
- A `resource`, `scope_ref` or `audience` containing a login or a query string, or a `description` containing such a URL, is refused before you are asked. Put those details in the payload.
- Format 1 receipts are refused everywhere (they expire within 24 hours anyway). Upgrade the approver, every gate and any verify server together.

## Policies

`policies.json` (optional) is a deny list:

```json
[
  { "action": "delete_database", "decision": "deny" }
]
```

- A deny action is refused without asking you.
- Any other decision still requires your signature. There is no way to skip the human.
- A `policies.json` that exists but cannot be parsed is an error, so deny rules are never silently dropped.

## Using the Approver and Gate directly

```ts
import { LocalKeyApprover, Gate, FileNonceStore, approveAndRun } from '@at1c/sdk'
```

`LocalKeyApprover` signs receipts; `Gate` verifies and runs. The Approver interface (`approve(request) -> bundle`) is what level 2 and level 3 implement elsewhere.

## Repository receipts: no human-signed receipt, no merge

AI agents now write code. With repository receipts, an agent's change only lands on your branch when you have signed for exactly those files. Change one byte after you approve, and the merge is refused. It works with any git host, because it is plain git underneath.

**How it works**

1. The agent does its work on its own branch.
2. AT1C reads the finished files straight from git and asks you to approve them. You see every file by name (new, changed, removed, executable or shortcut), the branch, and the commit it starts from.
3. Your signed receipt is saved as one new file, `.at1c/receipts/<receipt_id>.json`, and committed on top of the agent's work. The record travels with the code, kept by you, not by any service.
4. The merge gate rebuilds the file list from git itself, checks your receipt, and only then slides the branch forward. Fast-forward only: what lands is byte for byte what you approved.

**Agent side: ask for approval**

```ts
import { repoPayloadFor, repoApprovalRequest, receiptPathFor } from '@at1c/sdk'

const payload = repoPayloadFor(repoDir, 'origin/main', 'HEAD') // the finished files, as git stores them
const bundle = await approver.approve(repoApprovalRequest({
  audience: 'git.example.com', // the merge gate's name
  repo: 'my-project',
  branch: 'main',
  agent_id: 'agent_coder',
  agent_public_key: agentPublicKey,
  payload,
}))
// Write the bundle to receiptPathFor(bundle.receipt.receipt_id), commit it on top, push the branch.
```

**Gate side: merge only with a receipt**

```ts
import { mergeWithReceipt } from '@at1c/sdk'

const out = await mergeWithReceipt(
  { repoDir: '/srv/git/my-project.git', repo: 'my-project', gate }, // the host's bare copy; `gate` is a format 3 Gate
  { branch: 'main', source: 'agent-branch', agent_id: 'agent_coder' },
)
// { status: 'merged', receipt_id, from, to }  or  { status: 'refused', code, detail }
```

The gate refuses, and never moves the branch, when there is no receipt (`NO_RECEIPT`), more than one (`MORE_THAN_ONE_RECEIPT`), an old receipt was edited or removed (`RECEIPT_CHANGED`), the files differ from what you approved (`PAYLOAD_MISMATCH`), the branch has moved on (`NOT_FAST_FORWARD`, `BRANCH_MOVED`), or the change is over 100 files (`TOO_MANY_FILES`: split it, so you are never asked to approve blind). Every format 2 check also applies: signature, gate name, agent, expiry, revocation and single use.

**Good to know**

- The gate only *enforces* if the agent has no other way to push to the branch. Run it on the host's own bare copy, as a user the agent is not (`spec/gate.md` sections 3 and 7).
- You approve file names and a fingerprint of their contents. Read the diff before you say yes.
- Coming next: an audit command that re-checks every old receipt in a repository.
- Full rules: `spec/repo-receipts.md`. Design notes: `spec/gate.md` and `spec/threat-model.md` (T7).

## API reference

| | |
|---|---|
| `new AT1C(options)` | `authority` and `audience` (required); optional `keyFile`, `trustedKeysFile`, `nonceDir`, `policiesFile`, `receiptsFile`, `revokedFile`, `revoked`, `prompt`, `ttlSeconds`. Revoked receipt ids are read from `revokedFile` (default `.at1c/revoked.json`, created empty) on every check; if that file goes missing or is not a JSON array of ids, the action is refused. Throws if the key file is group/world readable or does not match the pinned key. |
| `at1c.enforce(config, fn)` | `config`: `agentId`, `action`, `resource`, `payload` (required); `class`, `scopeRef`, `description` (optional). Returns `{ status, receipt, bundle, result? }` or `{ status: 'denied', reason, receipt?, bundle? }`. |
| `at1c.getPublicKey()` | Approver public key, base64url. |
| `at1c.getApprovalLog()` | Receipts signed in this process (no payloads). |
| `at1c.getBundles()` | The same, as full bundles (holds payloads). |
| `receiptOnly(bundle)` | The shareable half of a bundle. |
| `verifyReceiptV3(receipt, ctx)` | Format 3 verifier (current; gates use it). |
| `verifyReceiptV2(receipt, ctx)` | Format 2 verifier, read-only: for auditing receipts made before 4.0.0. |
| `attachmentHashOf(attachment, format?)`, `jcs(value)` | Fingerprint (format `'3'` by default, `'2'` for old receipts) and canonicalisation helpers. |
| `RECEIPT_CONTEXT` | The signing label for new receipts, `AT1C/receipt/v3` (`RECEIPT_CONTEXT_V2`: the old label). |
| `verifyAgentCertificateV1(cert, ctx)` | Agent certificate verifier (`spec/agent-certificate.md`). |
| `repoPayloadFor(repoDir, base, result)` | The finished-files payload for merging `result` onto `base`, read from git. |
| `repoApprovalRequest(options)` | The approval request for a merge (`audience`, `repo`, `branch`, `agent_id`, `agent_public_key`, `payload`). |
| `receiptPathFor(receipt_id)` | Where the bundle goes in the change: `.at1c/receipts/<receipt_id>.json`. |
| `mergeWithReceipt(options, request)` | The merge gate. `options`: `repoDir` (bare copy), `repo`, `gate`. `request`: `branch`, `source`, `agent_id`. |
| `renderRepoFiles(payload)` | The readable file list shown to the human. Limits: `MAX_REPO_FILES` (100), `MAX_REPO_LIST_CHARS` (20,000). |

## Examples

```bash
AT1C_AUTHORITY="did:web:example.com#user-1" npx tsx examples/ai-agent-demo/index.ts
node_modules/.bin/tsx examples/receipts-viewer.ts   # lists receipts.json (does not verify signatures)
```

## Protection that grows with you

AT1C is built as a ladder. You get real protection today, and the same interface carries you up every step.

**Today: level 1 (dev mode).** The Approver, which holds your signing key, runs in the same OS account as the agent. It stops mistakes and bugs: nothing runs without a receipt you signed for that exact action and payload. It covers actions routed through the Gate. A hijacked agent that can read your key file could still sign for itself, and an agent with a raw shell or direct network access can bypass the Gate. The next two levels close that.

**Next: level 2.** The Approver moves to a separate OS account.

**Then: level 3.** The Approver moves to a separate device.

The Gate does not change at any level. See `docs/STATUS.md`.

## Approval modes (new in 4.2)

Set limits once instead of approving every action. Spec: `spec/approval-modes.md`.

- **Ask every time** (a receipt per action) stays the default. **Standing:** one agent, one action, named resources, caps per action, per period and by count, an end date. **Everyday:** chores the gate's signed policy lists as everyday (never money or personal data). **Never:** refused without asking, even with a one-off approval.
- **Every record is signed twice** (ML-DSA-65 + SLH-DSA-SHA2-192s) by a dual key: your ML-DSA-65 key plus an SLH-DSA partner key (`tools/new-partner-key.mjs`), pinned together (`withPartnerKey`).
- **The gate keeps the count**, in its own state folder, under a lock. Anything outside the limits returns `ASK` with a reason (`OVER_PERIOD_CAP`, `NEW_RESOURCE`…), so the next prompt can say why.
- **Endings never widen:** an ended or cancelled record sends the action back to asking. Cancels cannot be undone.
- **The gate's policy is signed:** tightening is immediate, loosening waits (`loosen_wait_s`, default 24 hours); a type once marked money or personal data can never become everyday at that gate.

```ts
import { ModeGate, Gate, makeModeRecord } from '@at1c/sdk'

const modes = new ModeGate({ audience: 'gate.example.com', pinned, stateDir: '/var/lib/at1c-gate', records: () => loadRecords() })
modes.offerPolicy(signedPolicy) // once at set-up, then whenever the policy changes

const out = await modes.run({ agent_id: 'agent:bills', type: 'pay_invoice', resource: 'payee:acme-energy' },
  { amount_pence: 1500 }, (p) => pay(p))
// out.decision: RUN_STANDING | RUN_EVERYDAY | NEVER | ASK (with reason) | GATE_ERROR

// A "never" also blocks the receipt path, before the receipt is spent:
const gate = new Gate({ ...gateOptions, blocked: modes.isBlocked.bind(modes) })
```

Limit: the count is kept per gate; several gates sharing one name do not share it yet.

## Identity log (new in 4.1)

Your identity as a log you hold: no registry, no coins, no wallet. Spec: `spec/identity-log.md`.

- **Your ID is the fingerprint of your first entry.** Nobody issues it, so nobody can take it back. Your first devices, paper spare, witnesses, trusted people and waiting times are all part of it.
- **Every entry is signed twice**, with ML-DSA-65 and SLH-DSA-SHA2-192s (both NIST level 3). Both must check out.
- **Changes wait so you can say no:** adding a device 24 hours, removing another device 24 hours, moving to a new phone with your paper spare 72 hours, changing your rules 72 hours, closing 72 hours. Any other device can veto; trusted people can veto the spare takeover, rule changes and closing.
- **Witnesses you choose** (your other devices, people you trust) record what they saw first and when. That stops anyone showing two versions of your log, and gives the waits a clock the key doing the change does not control. Two versions found means the identity freezes rather than being taken.
- **Approval receipts can name a device of your identity:** `approval.authority` = `at1c-id:<hex>#k:<hex>`. `identityPinnedKeys(replayIdentity(...))` gives the gate each device's key, valid only while that device was on your list. Receipt format 3 is unchanged.

```ts
import { replayIdentity, identityPinnedKeys, FileIdentityMemory, Gate } from '@at1c/sdk'

const log = replayIdentity({ entries, statements, now: new Date(), expectedId: myId, memory: new FileIdentityMemory('.at1c/identities') })
const gate = new Gate({ audience: 'my-gate', pinned: { ...pinnedKeys, ...identityPinnedKeys(log) }, /* … */ })
```

Signing a log entry takes a couple of seconds (SLH-DSA); checking takes milliseconds.

### Part 2 (new in 4.3): still here, guardian, heirs, recovery

Spec: `spec/identity-log.md` section 11. Every route needs your trusted people, runs on your witnesses' clock, and waits so you (or anyone you named) can say no.

- **`check-in`**: anything a device signs resets your silence clock; this entry exists just for that.
- **`set-guardian` / `guardian-start`**: a guardian you named can step in after 14 days of silence, with your trusted people, then a 7-day wait. Gates get guardian keys from `identityGuardians(log)`, kept apart from your device keys, and accept from them only *never* blocks, standing approvals inside the scope you wrote (`ModeGate` option `guardians`), and one-off approvals of everyday actions (`Gate` option `allowAuthority` with `guardianReceiptRule`). Sign anything and the guardianship ends.
- **`set-heirs` / `succeed`**: heirs in order (another AT1C identity, whose line may follow, or a single key such as a charity's). The first may claim after 6 months of silence, each later heir 90 days more; then 30 days anyone can stop. An heir identity's own log travels beside yours (`heirLogs`). When it takes effect, your devices end, the heir's keys take over (role `heir`, see `identityRoles`), and your *never* blocks keep blocking.
- **`recover`**: your trusted people give you new devices (7-day wait, any device can stop it), and can settle a frozen identity (`settles`).

```ts
import { replayIdentity, identityDualKeys, identityGuardians, ModeGate } from '@at1c/sdk'

const log = replayIdentity({ entries, statements, heirLogs, now: new Date(), expectedId: myId })
const modes = new ModeGate({ audience: 'my-gate', pinned: identityDualKeys(log), guardians: () => identityGuardians(log), /* … */ })
```

**Also coming** (designed in the specification, not yet in the SDK):

- **Limits on repeated actions.** Set a total, such as "up to £50 this week", and the agent can't go past it, even if every single step was approved.
- **Verification that needs no AT1C service at all,** even offline.
- **Time evidence anchored outside your own machine.**
- **A lifecycle that carries forward.** Agents and their authority can be handed on with clear rules: inheritance, next-of-kin and a dead man's switch. What you set up can outlast you, and no platform owns it.

## Known limits, stated plainly

These are from the spec, and they are what the roadmap above works on:

- The level 1 key lives with the agent (see the ladder above).
- A receipt authorises one action. Limits on repeated actions (spend caps, "N per day") are not implemented yet.
- The nonce store is a hard dependency, and gates that share one audience name need a shared store.
- The agent does not yet prove its own identity, so a stolen valid bundle can be presented by any caller at the gate it names.
### Stage 3 (new in 4.4): the duress code

Spec: `spec/identity-log.md` section 12.

- Your approver's `prompt` may answer `'duress'`: it approves exactly like `true`. The `onNote` hook is told after every decision (`status: 'ok' | 'alarm'`), so you can send a sealed note each time.
- `makeNote` + `sealNote(note, identityAlarmKeys(log))`: a fixed-size note, signed by the device, sealed to each trusted person with ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM. `openNote` opens and checks it. `FileNoteMailbox` is a simple post office.
- Log entries `set-alarm-keys` (each trusted person proves their key with `alarmKeyProof`), `protect` (one trusted person, at once; cancels anything waiting) and `stand-down` (a device and the trusted people, after 24 hours).
- While protected: the log refuses handovers and loosening (`PROTECTED`), and a `ModeGate` given `paused: () => identityPausedAuthorities(log)` stops the identity's standing and everyday records (`ASK`, reason `PROTECTED`). One-off approvals still work.

```ts
import { LocalKeyApprover, makeNote, sealNote, identityAlarmKeys } from '@at1c/sdk'

const approver = new LocalKeyApprover({
  authority, seed, prompt,                       // prompt answers true, false or 'duress'
  onNote: ({ status, receipt_id, at }) =>
    sealNote(makeNote({ id: myId, device: myDualKey, status, receipt_id, at }), identityAlarmKeys(log))
      .forEach((n) => mailbox.post(n)),
})
```

- Silence is not death: an heir's claim rests on months of silence, your trusted people and a wait anyone can stop, not on proof of death. The will and probate decide legally. A duress code is not built yet.
- Terminal display does not yet filter lookalike or bidirectional Unicode characters.

Full list: `spec/receipt.md` section 7 and `spec/keys.md`.

## Where it fits

Anywhere you need evidence that a human approved an action: payments, health and legal work, software releases, personal assistants, family and estate planning, and more. It also fits oversight and record-keeping duties such as those in the EU AI Act and South Korea's AI Basic Act.

AT1C produces signed, tamper-evident records of human approval. It is not legal advice and makes no claim of compliance with any regulation; check your obligations with a qualified adviser.

## Licence

MIT
