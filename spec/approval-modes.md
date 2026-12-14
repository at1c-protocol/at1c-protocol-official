# AT1C Approval Modes Specification — format 1 (DRAFT)

**Status:** Draft, built in `@at1c/sdk` 4.2.0 (`src/approvalModes.ts`), 11 Dec 2026. Owner approved the text and the seven gate rules in §3–§8 the same day. Decisions behind it: owner, 17 Nov (direction, six operating rules) and 10 Dec (Q1–Q6), recorded in the project page `drafts/identity-log-part2-decisions.md`.

Companion to `receipt.md` (one approval, one action), `gate.md` (what a gate controls) and `keys.md` (pinned keys). Normative words (MUST, SHOULD) follow RFC 2119. **[standard]** marks an established pattern; **[AT1C choice]** marks a judgment call specific to this protocol. Neither has been externally reviewed. Conventions follow `receipt.md`: JSON, RFC 8785 JCS, base64url without padding, `YYYY-MM-DDTHH:MM:SSZ` times, **no floats** (amounts are whole numbers in the smallest unit, e.g. pence).

---

## 0. In plain words

- Today every action needs its own approval: a receipt that lives at most 24 hours. That is **ask every time**, and it stays the default for anything new.
- Asking about everything tires people out, and tired people tap yes without reading (threat T8). Approval modes let a human **set limits once** and be asked only when something falls outside them.
- There are four modes:

| Mode | The human is asked | What the gate does |
|---|---|---|
| **Ask every time** | Before each action | Needs a receipt for each action (`receipt.md`). The default. |
| **Standing** | Once, to set limits | Lets the named agent do the named action within caps (per action, per period, count) until the end date. |
| **Everyday** | Once, to switch on | Lets the named agent do chores that the gate's own signed list calls *everyday*. Never money or personal data. |
| **Never** | Once, to set the block | Refuses the named action for the named agent, without asking. |

- Each standing, everyday or never choice is a **mode record**: a small signed paper, double-signed with two unrelated kinds of maths. Receipts do not change.
- **Fewer prompts, not fewer checks:** the gate still checks every action against the signed limits and keeps its own count. The agent never keeps the count.
- **Everything ends.** Money or personal data: at most 90 days. Everyday and never: at most 1 year. **An ending never widens anything:** when a record ends or is cancelled, the action goes back to *ask every time*.
- The gate's own list of which actions are *everyday* is signed too. **Tightening it takes effect at once; loosening it waits** (default 24 hours), so a thief with the key cannot quietly widen it before the owner notices.

## 1. Words

- **Action type**: the `type` a gate is asked to run (as in receipts), e.g. `pay_invoice`, `archive_mail`.
- **Risk category**: how risky an action type is, decided only by the gate's own signed policy (§4), never by the agent and never by the record. One of `everyday`, `money`, `personal_data`, `higher`. An action type the policy does not name is `higher` (strictest). [published Rule 4; 14 Nov decisions]
- **Higher-risk**: `money`, `personal_data` and `higher`. Money and personal data are always higher-risk (the floor).

## 2. Mode record

```json
{
  "record": "AT1C/mandate/v1",
  "record_id": "mdt_01JF0000000000000000000001",
  "mode": "standing",
  "issued_at": "2026-12-11T10:00:00Z",
  "expires_at": "2027-03-11T10:00:00Z",
  "audience": "gate.example.com",
  "agent_id": "agent:bills-bot",
  "action": { "type": "pay_invoice", "resources": ["payee:acme-energy"] },
  "limits": { "per_action_max": 2000, "period": "week", "per_period_max": 10000, "count_per_period": 3 },
  "display_digest": "sha256:<64 hex>",
  "authority": "did:web:at1c.com#mora-1",
  "algs": ["ML-DSA-65", "SLH-DSA-SHA2-192s"],
  "nonce": "<32 random bytes, b64url>",
  "signature": { "ml_dsa_65": "<b64url>", "slh_dsa_sha2_192s": "<b64url>" }
}
```

| Field | Rule |
|---|---|
| `record` | Exactly `AT1C/mandate/v1`. |
| `record_id` | `mdt_` + 26-char ULID, time part rounded down to whole seconds. Also the cancel key. |
| `mode` | `standing`, `everyday` or `never`. (*Ask every time* has no record: it is what happens when no record applies.) |
| `issued_at`, `expires_at` | `expires_at > issued_at`. Lifetime caps in §5. |
| `audience` | The one gate this record is for, exactly as in `receipt.md` §2.2. No wildcard. |
| `agent_id` | The one agent it covers. No wildcard. [AT1C choice: a record names who it trusts] |
| `action.type` | The one action type it covers. No wildcard. |
| `action.resources` | 1 to 64 exact resource names, sorted, unique. Plain-name rule applies (`receipt.md` §2.3). |
| `limits` | **Standing only** (and required there). `per_action_max` and `per_period_max`: whole numbers ≥ 1 in the unit of the gate's amount field for this action type (§4); `count_per_period`: whole number ≥ 1; `period`: `day`, `week` or `month` (rolling 24 h, 7 days, 30 days). For an action type with no amount field, the two amount caps MUST be absent and only the count applies. MUST be absent for `everyday` and `never`. |
| `display_digest` | SHA-256 of the exact text the human was shown when signing (§7). |
| `authority` | Resolved through the gate's pinned **dual** keys (§6). |
| `algs` | Exactly `["ML-DSA-65", "SLH-DSA-SHA2-192s"]`. Inside the signed part, so a copy carrying one signature cannot pass as single-signed. [3 Dec build requirement; standard hybrid concern] |
| `nonce` | 32 random bytes, so two records with the same content differ. |
| `signature` | Both halves over `UTF-8(JCS(record without "signature"))`, pure mode, context `AT1C/mandate/v1`. **Both MUST verify** (AND, never OR). [standard hybrid rule] |

No other fields are allowed. **No free text**: the human-readable wording lives only in what the approver shows (§7), covered by `display_digest`. [as receipt format 3]

## 3. What a gate does with a request

The agent asks the gate to run `{ agent_id, type, resource, payload }`. With no receipt, the gate decides in this order; the first match wins.

1. **Never.** A valid `never` record for this audience, agent, type and resource → refuse (`NEVER`), record the refusal, do not ask.
2. **Category.** Look up the action type in the gate's policy in force (§4). Not listed → `higher`.
3. **Everyday.** Category is `everyday` and a valid `everyday` record matches → check, count, run.
4. **Standing.** A valid `standing` record matches, and running this action keeps every cap (§3.1) → record the use in the tally, then run.
5. **Ask.** Otherwise → refuse with `ASK` and a reason (§3.2). The agent must come back with a receipt (`receipt.md`), and the human is asked as usual.

A request that arrives **with** a receipt bundle is checked exactly as today (`receipt.md` §5), with one addition: a valid `never` record still refuses it (`NEVER`). A one-off approval does not override a standing block; the human cancels the block first. [AT1C choice: a "never" means never]

"Valid record" means: shape correct (§2); both signatures verify under a pinned, valid dual key (§6); `issued_at ≤ now < expires_at` by the **gate's own clock**; lifetime within its cap (§5); not cancelled (§8); `audience` is the gate's own name; `agent_id`, `action.type` exactly equal; the request's resource is in `action.resources`. An invalid record is ignored, never half-used, so a broken record can only lead to *ask*.

The payload the gate runs is the one it checked, re-parsed from its canonical form (as `gate.md` §4.3).

### 3.1 Caps and the tally

- The gate keeps, per record, a **tally**: a list of `{ at, amount }` for each run, `at` by its own clock. The agent never supplies the tally. [17 Nov rule 3]
- **Amount** = the integer in the payload field that the policy names for this action type (§4). Missing, not a whole number, or negative → `ASK` (`AMOUNT_UNREADABLE`). [fail toward asking]
- A run is allowed only if: amount ≤ `per_action_max`; amount + the sum of tally amounts inside the rolling period ≤ `per_period_max`; and the count of tally entries inside the period + 1 ≤ `count_per_period`.
- Check and record happen as one step (a lock around the tally), so two racing requests cannot both slip under a cap. Recorded **before** the action runs: a run that then fails still counts. [same rule as nonces, `gate.md` §4.4]
- The tally is a hard dependency: unreadable → refuse (`GATE_ERROR`). Fail closed.
- **Limit (stated):** single gate only. Several gates sharing one audience name would each keep their own tally; that is the same open gap as the shared nonce store (`receipt.md` §7).

### 3.2 Every refusal says why

`ASK` always carries one reason, shown to the human in the approval prompt that follows: `NO_RECORD`, `NEW_RESOURCE`, `OVER_ACTION_CAP`, `OVER_PERIOD_CAP`, `OVER_COUNT`, `RECORD_ENDED`, `NOT_EVERYDAY`, `AMOUNT_UNREADABLE`, `PROTECTED` (the identity is in protective mode, `identity-log.md` §12.4). [17 Nov rule 6] Reasons are fixed codes, never agent text.

## 4. The gate's policy (which actions are everyday)

```json
{
  "record": "AT1C/gate-policy/v1",
  "audience": "gate.example.com",
  "seq": 4,
  "issued_at": "2026-12-11T10:00:00Z",
  "categories": { "archive_mail": "everyday", "pay_invoice": "money", "export_contacts": "personal_data" },
  "amount_fields": { "pay_invoice": "amount_pence" },
  "loosen_wait_s": 86400,
  "authority": "did:web:at1c.com#mora-1",
  "algs": ["ML-DSA-65", "SLH-DSA-SHA2-192s"],
  "signature": { "ml_dsa_65": "<b64url>", "slh_dsa_sha2_192s": "<b64url>" }
}
```

- Signed like a mode record, context `AT1C/gate-policy/v1`, by a dual key pinned for this gate. The gate refuses to start with an unsigned, altered or wrongly-named policy. [owner, 10 Dec Q6]
- `seq` goes up by one with each change. The gate keeps the newest policy it accepted and refuses an older one (no rollback).
- **Tightening takes effect at once; loosening waits** `loosen_wait_s` of the **gate's own clock**, counted from when the gate first saw the new policy. Loosening means any of: an action type becomes `everyday` that was not; an amount field is removed or renamed; `loosen_wait_s` gets shorter. Anything else is tightening. A change that does both is treated as loosening (it all waits). Default `loosen_wait_s` 86400 (24 h); minimum 3600. [AT1C choice]
- **Floor:** a type the policy has ever marked `money` or `personal_data` can never later be `everyday` at this gate (the gate remembers). [14 Nov floor]
- **Limit (stated):** the floor rests on honest naming. A policy that calls a payment type `everyday` from day one is not caught by any signature; only review or audit shows it. The same is true of every verifier policy (ledger, 14 Nov).

## 5. How long records may last

| Mode | Category of its action type (gate policy) | Longest life |
|---|---|---|
| `standing` | `money`, `personal_data` or `higher` | 90 days |
| `standing` | `everyday` | 1 year |
| `everyday` | `everyday` only | 1 year |
| `never` | any | 1 year |

- A record longer than its cap is not valid (`TOO_LONG`) → it leads to *ask*.
- The category is judged by the policy **in force at check time**, so a policy that tightens a type to `money` also shortens the life of existing records for it.
- **An ending never widens.** When a record ends or is cancelled, the action goes back to *ask every time*. An ended `never` becomes "ask", not "allowed". [owner, 10 Dec Q4]
- Renewing is a new record (one tap in an app). There is no "extend".

## 6. Keys

- Mode records and the gate policy are signed by a **dual key**: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-192s (FIPS 205), both NIST level 3. [3 Dec decision; same setting as the identity log]
- The gate pins dual keys by authority, extending the `keys.md` record with the second public key:

```json
{ "authority": "did:web:at1c.com#mora-1", "alg": "ML-DSA-65", "public_key": "<1952 bytes>",
  "slh_dsa_sha2_192s": "<48 bytes>", "valid_from": "…", "valid_until": "…", "revoked": false }
```

- A key record without `slh_dsa_sha2_192s` can still verify receipts, but never a mode record or policy.
- Identity-log device keys (`at1c-id:…#k:…`, `identity-log.md` §7) are already dual and are accepted the same way once the gate pins them (SDK: `identityDualKeys`).
- **A block outlives the key that made it.** A `never` record made while its key was valid keeps blocking after the key ends (a device removed, an owner succeeded by an heir), until it is cancelled. Standing and everyday records stop when their key ends. [AT1C choice: an ending never widens]
- **Guardians** (`identity-log.md` §11.4) are not pinned like devices. A gate given the guardian list (SDK: `ModeGate` option `guardians`) accepts from a guardian: `never` records made during the guardianship (they outlive it, as above); `standing` records only inside the scope the owner wrote, at most 90 days long, and only while the guardianship is active; cancels while active. A guardian's `everyday` records are never used. Outside the scope: `OUT_OF_SCOPE`.
- **Protective mode** (`identity-log.md` §12.4). A gate given a list of paused authorities (SDK: `ModeGate` option `paused`, with `identityPausedAuthorities(log)`) does not run their `standing` or `everyday` records while the identity is protected; the answer is `ASK` with reason `PROTECTED`. Their `never` records still block.
- First use: the owner's `mora-1` gets an SLH-DSA partner key, backed up like `mora-1` (paper passphrase, off-laptop copy, proven to open). [owner, 10 Dec Q3]

## 7. What the human sees and signs

- The approver shows a fixed-form text built from the record's own fields (mode, agent, action, each resource, caps in plain units, end date, gate), never agent text. `display_digest` is the SHA-256 of that exact text.
- For `everyday`, the text also lists which action types are everyday at that gate right now, from the policy.
- The approver refuses to make a record the caps in §5 would make invalid, rather than signing one the gate will ignore.

## 8. Cancelling

- Cancelling is tightening, so it takes effect **at once**.
- A cancel is a tiny signed record: `{ "record": "AT1C/mandate-cancel/v1", "cancels": "mdt_…", "audience", "issued_at", "authority", "algs", "nonce", "signature" }`, same dual signing, context `AT1C/mandate-cancel/v1`. It may be signed by any pinned dual key of the same authority.
- The gate also accepts a cancel by its operator adding the `record_id` to its revocation list (`fileRevocationList`).
- **Once cancelled, always cancelled:** the gate keeps cancelled ids in an add-only list, so removing a line from the revocation file does not bring a record back. [AT1C choice: undoing a cancel would be loosening without a wait]

## 9. Time proof

Published Rule 4 asks for independent time proof before higher-risk actions. For mode records this is taken **once, when the record is signed**, not per action (owner, 10 Dec Q5): it shows the human's approval existed then and was not backdated. Each action under the record is checked against the caps and dated in the gate's tally. **Planned, not built:** no anchor adapter exists yet. Proofs will travel beside the record (not inside the signed part), so adding them needs no format change.

## 10. Result codes (mode path)

Runs: `RUN_STANDING`, `RUN_EVERYDAY`. Refusals: `NEVER`, `ASK` (+ reason, §3.2), `GATE_ERROR`. Record problems (reported for diagnosis; the record is ignored and the request falls to `ASK`): `SCHEMA`, `UNKNOWN_AUTHORITY`, `KEY_NOT_VALID`, `NOT_DUAL_KEY`, `BAD_SIGNATURE`, `NOT_YET_VALID`, `EXPIRED`, `TOO_LONG`, `CANCELLED`, `AUDIENCE_MISMATCH`, `OUT_OF_SCOPE` (a guardian's record outside their scope).

## 11. Check against the five Core Safety Rules (`docs/protocol.md`, Chapter 6)

| Rule | How approval modes meet it |
|---|---|
| 1. No Implicit Authority | Only a pinned human dual key's signed record grants anything; Rule 1 already allows actions "pre-authorised within a defined scope". Repetition never becomes permission: an app may *suggest* a standing record, the human signs it. [17 Nov rule 2] |
| 2. Context Binding | One gate, one agent, one action type, listed resources, caps; own signing labels. |
| 3. Proof Integrity | JCS + two labelled signatures over everything but the signatures; `algs` signed. |
| 4. Verification Before Execution | The gate checks the record, policy and tally before every run. Time proof: once per record, planned (§9). |
| 5. Replay Protection | Caps and count limit reuse; records end; cancels are permanent; policy `seq` blocks rollback. |

## 12. Honest limits

1. **Approval within limits is still approval.** A standing record lets an agent act without a fresh look. Keep caps small, ends close, and use *ask every time* for anything unusual.
2. **Hidden channels.** An agent may hide a message in *which* allowed actions it takes and when (`receipt.md` §7). Approval modes do not change that.
3. **Single gate tally** (§3.1).
4. **Honest naming** of risk categories (§4).
5. **Amounts are whatever the payload field says.** The gate checks the number it is shown; the target must charge that number. The gate executes, so this holds when the gate is enforcing (`gate.md` §3).
6. **Size and speed.** A dual signature is about 19.5 KB and SLH-DSA signing takes about 2 seconds (measured 8 Dec on a server); records are signed rarely, checked in milliseconds.

## 13. Test vectors

`spec/test-vectors/approval-modes-v1.json` (made by `tools/gen-mode-vectors.mjs`; THROWAWAY keys from fixed seeds): a standing record, a never record, a cancel and a gate policy, each valid; and refusals for a changed ML-DSA half, a changed SLH-DSA half, a cap raised after signing, and a record and a policy each checked under the other's label. `tools/check_mode_vectors.py` checks **both** halves of every signature and each display digest independently, with the OpenSSL command line (OpenSSL 3.5 or later). The gate's decisions (caps, tally, never, cancels, policy waits, floor, rollback, fail-closed) are tested in `packages/sdk/tests/approvalModes.test.ts`.
