# AT1C Receipt Specification — format version 3

**Status:** Draft, canonical. This file supersedes the receipt schemas in `protocol.md` (Ch. 5, flat camelCase) and `receipts.md` (v0.1). Where any other document disagrees, this file wins.

**One-line focus:** AT1C is a human-signed, single-use, scope-bound approval receipt that a gate verifies before an action runs. Any chain or anchor is optional.

Normative words (MUST, SHOULD) follow RFC 2119. Items marked **[standard]** use an established pattern. Items marked **[AT1C choice]** are judgment calls specific to this protocol. They have not been externally reviewed.

**What changed from format 2** (SDK 4.0.0, 7 Dec 2026; a gate accepts format 3 only):

1. **No agent free text in the receipt.** `action.description` (text the agent wrote) moved from the signed receipt into the private attachment, under the salted fingerprint (§2.1). A receipt is meant to be shown to outsiders and time-stamped, so text the agent chose there would be a hidden channel: words picked to carry a message, signed and kept for years. Nothing is lost for checking: `display_digest` already covers the text the human was shown, and the attachment lets its holder re-create that text. [AT1C choice]
2. **Signing label.** `AT1C/receipt/v3`. A format 2 signature cannot pass as format 3. [standard]
3. **Receipt id time to the second.** The time inside `receipt_id` is rounded down to whole seconds, like `issued_at`, so the moment the agent chose to ask is not recorded to the millisecond. [AT1C choice]

Format 2 is now **read-only**: an audit (for example of `.at1c/receipts/`) still checks format 2 receipts by their own rules (§9). A gate never needs one: every format 2 receipt expired within 24 hours of being made.

**What changed from format 1 to format 2** (a clean cut: a format 2 or 3 verifier refuses every format 1 receipt): a signing label (format 1 used the empty context); a salted fingerprint over an *attachment*, not the bare payload; a receipt travels with its attachment as one bundle; every receipt names the one gate it is for (audience).

---

## 1. Versioning (read this first)

There are several version numbers in the repo because they version different things:

| Thing | Where it lives | Current | Meaning |
|---|---|---|---|
| **Receipt format** | `version` field inside every receipt | `"3"` | The wire format in this file. Changes only on a breaking change. |
| **Signing label** | FIPS 204 context string | `AT1C/receipt/v3` | Names the kind of signed thing and its format. Changes with the receipt format. |
| **Spec document** | this file | 3.0-draft | Editorial revisions. Do not change the format. |
| **SDK** | `package.json` | 4.0.x | Code release. Must state which receipt format it implements. |
| Legacy: `protocol.md` "v1.4", whitepaper "v1.6", standards "v0.1" | old docs | frozen | Document revision numbers, not protocol versions. Retire them, or relabel them as "document rev". |

Rule: only the `version` field in a receipt is the protocol version. A verifier MUST reject a receipt whose `version` it does not implement. A gate MUST accept format 3 only: accepting format 2 would let an old approver keep writing agent text into receipts. No verifier may accept format 1 receipts: doing so would keep the unlabelled, unsalted format usable as a downgrade. [standard]

## 2. Receipt structure

A receipt is a JSON object. Only strings, integers, booleans, null, arrays and objects are allowed. **Floats are forbidden** (canonicalisation ambiguity). All timestamps are `YYYY-MM-DDTHH:MM:SSZ` (UTC, seconds, literal `Z`).

```json
{
  "version": "3",
  "receipt_id": "at1c_01JA0000000000000000000001",
  "decision": "approved",
  "issued_at": "2026-10-12T11:59:00Z",
  "expires_at": "2026-10-12T12:04:00Z",
  "audience": "gate.example.com",
  "actor": { "agent_id": "agent:mail-bot", "public_key": "<b64url>" },
  "action": {
    "type": "send_email",
    "class": "irreversible",
    "resource": "mailto:alice@example.com",
    "payload_hash": "sha256:<64 hex>",
    "scope_ref": "scope:mail-v1"
  },
  "display_digest": "sha256:<64 hex>",
  "approval": { "authority": "did:web:example.com#user-1", "alg": "ML-DSA-65", "signature": "<b64url>" },
  "nonce": "<32 random bytes, b64url>"
}
```

| Field | Req | Rule |
|---|---|---|
| `version` | yes | `"3"` |
| `receipt_id` | yes | `at1c_` + 26-char ULID, its time part rounded down to whole seconds. Also the idempotency and revocation key. |
| `decision` | yes | `approved` or `denied`. Denials are first-class signed receipts. |
| `issued_at`, `expires_at` | yes | `expires_at > issued_at`; lifetime ≤ **86400 s** [AT1C choice; tune per deployment]. |
| `audience` | yes | Non-empty text: the name of the one gate this receipt is for (§2.2). Shown to the human and signed. |
| `actor.agent_id` | yes | Identifier of the acting agent. |
| `actor.public_key` | yes | The agent's key (informational in formats 2 and 3; binding the agent's own signature to the request is future work). |
| `action.type`, `action.resource` | yes | What, and on what. Compared by exact string match. |
| `action.class` | yes | `compensable`, `retriable` or `irreversible`. Comes from the request, so a verifier MAY use it to demand more and MUST NOT use it to demand less. [AT1C choice] |
| `action.payload_hash` | yes | `sha256:` + hex of the JCS-canonical **attachment** (§2.1). The payload itself is never in the receipt (fingerprint, not payload). |
| `action.scope_ref` | no | Pointer to a scope document (see `scopes.md`). |
| `action.description` | **forbidden** | Format 3: a verifier MUST refuse a receipt that has it (`SCHEMA`). The agent's text goes in the attachment (§2.1). |
| `display_digest` | yes | SHA-256 of the exact text/UI the human was shown. Lets an auditor prove what the human saw. [AT1C choice] |
| `approval.authority` | yes | Identifier of the signing principal (resolved through verifier-pinned keys, §4). |
| `approval.alg` | yes | Must be `ML-DSA-65` in format 3. Signed, so it cannot be swapped without breaking the signature. |
| `approval.signature` | yes | b64url ML-DSA-65 signature (§3). |
| `nonce` | yes | 32 random bytes, b64url, no padding. |

Unknown extra fields are **ignored** by verifiers but are covered by the signature if present. Only the approver adds them; an approver MUST NOT copy text chosen by the agent into one (that would reopen the channel closed in format 3). Reserved for later: `principalValidUntil`, `dissolutionTrigger`, `inheritorAgentId`, `postDissolutionPolicy`. Use an `x_` prefix for experiments.

### 2.1 Attachment and bundle

The **attachment** is a JSON object with exactly `payload` and `salt`, plus `description` if the agent gave one. No other field is allowed.

```json
{ "payload": { "to": "alice@example.com", "subject": "Q3 report" }, "salt": "<32 random bytes, b64url, 43 chars>", "description": "Send Q3 report" }
```

- `payload` is the structured request body the gate will execute. It MUST be present.
- `salt` is 32 fresh random bytes per receipt, base64url without padding. Every receipt has one; there is no unsalted form. [AT1C choice]
- `description` (optional, a string) is the agent's own account of the action. It is shown to the human, labelled as the agent's unverified claim, and never trusted for authorisation. It is covered by the fingerprint, so changing, adding or removing it after approval fails `CONTEXT_MISMATCH`.
- `action.payload_hash = "sha256:" + hex(SHA-256(JCS(attachment)))`. The fingerprint covers the whole attachment, so it cannot be checked, or the payload guessed, without the salt. [standard: a commitment needs a secret value outside the published fingerprint]

A **bundle** is `{ "receipt": <receipt>, "attachment": <attachment> }`. An approver returns a bundle and a gate takes a bundle. A gate MUST refuse a receipt that arrives without its attachment. The attachment is outside the signed receipt, so the receipt alone can be shown to an outsider or time-stamped without revealing the payload or the agent's description. The bundle holds the payload in plain view and SHOULD be stored as one unit, with access limited accordingly.

Losing a salt never loses funds or identity: the salt is not a key. If it is lost before the action runs, the gate refuses and the human approves again. If it is lost afterwards, the receipt still proves the approval of agent, action type and resource at that time, but the exact payload can no longer be matched.

### 2.2 Audience

`audience` is plain text that each verifier chooses for itself and pins in its own settings (for example its web address). No registry is involved. A gate MUST take its own name from its own configuration, never from the caller, and MUST refuse any receipt whose `audience` is not exactly that text. There is no wildcard. [standard: the audience claim of web tokens]

Limit: nothing stops two verifiers choosing the same name. Using an address the operator controls is a convention, not a proof.

### 2.3 Plain-name rule (no secrets in signed text)

A receipt is signed and may be kept for years, so a secret written into a plain-text field can never be removed. Before asking the human, an approver MUST refuse a request whose `audience`, `resource` or `scope_ref` contains a login (`scheme://user:password@host`) or a query string, and a `description` that contains a URL with either (the description is no longer in the receipt, but it is kept in stored bundles). Such details belong in the payload. This catches obvious shapes only: a guard, not a guarantee. [AT1C choice]

## 3. Canonicalisation and signature

- **Canonical form [standard]:** JSON Canonicalization Scheme, RFC 8785, applied to the whole receipt with `approval.signature` removed. `approval.alg` and `approval.authority` stay inside the signed bytes. Only plain data is accepted: a value that is not a plain object, array, string, safe integer, boolean or null MUST be refused, never serialised as `{}`. A reader of receipt text SHOULD reject duplicate object keys.
- **Algorithm [standard]:** ML-DSA-65, NIST **FIPS 204** (not 203; 203 is ML-KEM). Pure signature. Public key 1952 bytes, signature 3309 bytes.
- **Signing label [standard]:** the FIPS 204 context string is the UTF-8 text `AT1C/receipt/v3` (format 2: `AT1C/receipt/v2`, read-only). A signature made under one context fails under any other, so a receipt can never pass as another kind of AT1C record and no other kind can pass as a receipt. Reserved: `AT1C/identity-log/v1`. An approver key MUST NOT sign anything with the empty context.
- **Encoding:** base64url, no padding.
- **Payload hash:** `sha256(JCS(attachment))`, see §2.1.

Interoperability: the vectors in this repo are produced by Python `cryptography` (OpenSSL) and verified by the SDK's `@noble/post-quantum`, labels included (`tests/vectors.test.ts`).

## 4. Trust model for the signing key

The verifier holds a **pinned map** `authority → key record` (`alg`, `public_key`, `valid_from`, `valid_until`, `revoked`), defined in `keys.md`. A receipt from an authority not in the map, or whose key is revoked or outside its window, is rejected. The lookup MUST use the map's own entries only. No registry, DID resolution or chain is needed. [AT1C choice]

Gap (unresolved): key rotation, revocation of a compromised user key, and how a verifier first learns a key. `did:web` resolution is a candidate, but it is not specified here.

## 5. Verification order (normative)

A gate first checks the bundle: a missing attachment returns `NO_ATTACHMENT`; a malformed one returns `SCHEMA`. It computes the fingerprint itself from the attachment it was handed. Then, in order, the first failing check returns its code and the gate MUST NOT execute.

1. `SCHEMA`: all required fields present and well-formed; `version == "3"`; no `action.description`.
2. `ALG_NOT_ALLOWED`: `approval.alg` is in the verifier's allowlist (never taken from the receipt alone).
3. `UNKNOWN_AUTHORITY`: authority has a pinned key.
4. `KEY_NOT_VALID`: key is not revoked, its `alg` matches, and the verifier's own clock is within `valid_from ≤ now < valid_until` (see `keys.md`; never use `issued_at` for this).
5. `BAD_SIGNATURE`: signature verifies over the canonical bytes under the context `AT1C/receipt/v3`.
6. `DENIED`: `decision != approved` (a valid denial is logged, never executed).
7. `BAD_TTL`, `NOT_YET_VALID`, `EXPIRED`: `issued_at ≤ now < expires_at` and lifetime ≤ 86400 s.
8. `AUDIENCE_MISMATCH`: `audience` equals the verifier's own name.
9. `CONTEXT_MISMATCH`: `actor.agent_id`, `action.type`, `action.resource` and `action.payload_hash` equal what the gate is about to execute. The payload executed is the one in the attachment, re-parsed from its canonical form.
10. `REVOKED`: `receipt_id` is not revoked.
11. `REPLAY`: atomically check-and-record `nonce`. **This runs last**, so a failed attempt never burns a valid receipt.

Fail closed: if the nonce store or revocation list is unreachable, reject.

## 6. The Five Core Safety Rules mapped to checks

| Rule | Enforced by |
|---|---|
| 1. No Implicit Authority | Steps 3–6: only a pinned human key's `approved` signature grants anything. Agent claims grant nothing. |
| 2. Context Binding | Steps 8 and 9 plus the signed `audience` and `payload_hash`. |
| 3. Proof Integrity | Steps 1, 2, 5: JCS plus a labelled signature over everything but the signature; `alg` is signed and allowlisted. |
| 4. Verification Before Execution | The gate runs §5 before the side effect. Nothing in the receipt can bypass it. The time-proof part of Rule 4 (`docs/protocol.md`) is planned and is not in format 3. |
| 5. Replay Protection | Step 11 (single-use nonce), step 7 (short expiry), step 10 (revocation), step 8 (one gate only). |

## 7. Known gaps (stated, not hidden)

- **Cumulative limits / mosaic attack.** A receipt authorises one action. Caps over many actions live in standing approvals (`approval-modes.md`), counted by the gate; a count shared across several gates, and aggregation across different actions, are not solved.
- **Nonce store is a hard dependency.** It must be atomic and durable. Gates that share one audience name need a shared store.
- **Post-execution attestation** (proof the action ran as approved) is not in format 3.
- **Time proof** for higher-risk actions is not in format 3.
- **Hidden channels in the agent's choices.** Format 3 removes the agent's free text from the shareable receipt, and the approver makes the nonce, salt, times and receipt id. The agent still chooses `action.type`, `resource`, `scope_ref`, `audience`, `agent_id` and when to ask, and an agent can hide a message in *which* approved actions it takes and in what order. A receipt proves a human approved each action; it does not prove a set of approved actions carries no hidden message. Some such channel always remains (Lampson 1973); limiting it is the job of the runtime that plans the agent's actions.
- **Agent authentication.** `actor.public_key` is not yet proved by the agent. A stolen valid bundle can be presented by any caller at the named gate.
- **Platform/device attestation** is deliberately not a dependency. Optional WebAuthn/passkey attestation at registration is a possible later addition.
- **Anchoring** (any chain, any timestamp service) is an optional adapter that publishes a receipt hash. It is not part of verification.
- **Agent certificates** (`agent-certificate.md`) are still signed without a context label; they use a separate key list and a `type` field for separation.

## 8. Test vectors

`spec/test-vectors/receipt-v3.json` holds 36 receipt vectors (2 accepts, 1 denial, 33 negatives, including a format 2 receipt, agent text inside a receipt, a description changed after approval and a format 3 body signed under the format 2 label) and 9 attachment vectors (3 accepts, 6 refusals). `spec/test-vectors/receipt-v2.json` (32 receipt and 6 attachment vectors) stays for the read-only format 2 check. Each receipt vector lists the receipt, `now`, the gate's expected action, pre-seen nonces and revoked ids, and the expected result code. The key is a deterministic throwaway; **it must never be used for anything real**. Any implementation is conformant only if it reproduces every `expect`. Reference verifier and generator: `tools/at1c_ref.py` (`gen` and `check`).

## 9. Format 2 (read-only)

Receipts made by SDK 3.x (format 2) differ from format 3 in three places: `version` is `"2"`; they are signed under `AT1C/receipt/v2`; the agent's `action.description`, if any, sits inside the receipt and the attachment is exactly `{ payload, salt }`. Otherwise the checks in §5 are the same. A gate MUST NOT accept them. An audit MAY check them, each by the rules of its own format, so receipts kept for years stay checkable (SDK: `verifyReceiptV2` with `attachmentHashOf(attachment, '2')`).
