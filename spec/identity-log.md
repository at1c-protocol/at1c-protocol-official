# AT1C Identity Log Specification — format 1

**Status:** Draft. Batch 1 built in `@at1c/sdk` 4.1; batch 2 (§11: `check-in`, `set-heirs`, `set-guardian`, `guardian-start`, `succeed`, `recover`, settling a freeze) built in 4.3 (`src/identityLog.ts`); stage 3, the duress code (§12: `set-alarm-keys`, `protect`, `stand-down`, sealed notes), built in 4.4 (`src/identityLog.ts`, `src/duressNote.ts`). The code-entry screen comes with phone approval.

Normative words (MUST, SHOULD) follow RFC 2119. **[standard]** marks an established pattern; **[AT1C choice]** marks a judgment call specific to this protocol. Neither has been externally reviewed. Conventions follow `receipt.md`: JSON, RFC 8785 JCS, base64url without padding, `YYYY-MM-DDTHH:MM:SSZ` times, no floats.

---

## 0. In plain words

- Your identity is a short **log**: signed entries, oldest first. You hold it. Copies can sit anywhere; no copy is "the" copy. No registry, no coins, no wallet.
- Your **ID** is the fingerprint of the first entry. Nobody issues it, so nobody can take it back.
- Every change (new phone, lost phone, heir) is one more signed entry. Risky changes wait, so you, or the people you trust, can say no.
- A few **witnesses** you chose (your other devices, people you trust) note what they saw first, and when. That stops a thief showing two different versions of your log, and gives the waiting periods a clock the thief does not control.
- Every entry is signed **twice**, with two unrelated kinds of maths (ML-DSA-65 and SLH-DSA-SHA2-192s). If one ever breaks, the other still holds.

## 1. Keys and signatures

### 1.1 Dual keys
Every key in the log (device, spare, witness, trusted person, heir) is a **dual key**: an ML-DSA-65 key (FIPS 204) and an SLH-DSA-SHA2-192s key (FIPS 205), used together. Both are NIST security level 3. [AT1C choice: double signing for long-lived records]

```json
{ "ml_dsa_65": "<public key, 1952 bytes>", "slh_dsa_sha2_192s": "<public key, 48 bytes>" }
```

**Key ID** = `"k:" + hex(sha256(JCS(dual public key)))`.

### 1.2 Dual signatures
A dual signature over message `M` is valid only if **both** halves verify (AND, never OR). [standard hybrid rule] Both halves sign the same bytes under the same FIPS context string, pure (not pre-hash) mode.

```json
{ "key": "k:<hex>", "ml_dsa_65": "<3309 bytes>", "slh_dsa_sha2_192s": "<16224 bytes>" }
```

Both halves are required by this specification, not by any field in the entry, so a signature cannot be "stripped" down to one half. [standard concern]

| Object | Signing label (context string) |
|---|---|
| Log entry | `AT1C/identity-log/v1` |
| Witness statement | `AT1C/identity-witness/v1` |
| Alarm-key proof (§12.3) | `AT1C/alarm-key/v1` |
| Duress note, inside its seal (§12.2) | `AT1C/duress-note/v1` |
| (Approval receipt, for comparison) | `AT1C/receipt/v3` |

A signature made under one label never verifies under another. [standard: domain separation]

## 2. Entries

```json
{
  "log": "AT1C/identity-log/v1",
  "id": "at1c-id:<64 hex>",
  "seq": 2,
  "prev": "sha256:<digest of entry seq-1>",
  "type": "add-device",
  "made_at": "2026-12-08T10:00:00Z",
  "body": { },
  "signatures": [ { "key": "k:…", "ml_dsa_65": "…", "slh_dsa_sha2_192s": "…" } ]
}
```

| Field | Rule |
|---|---|
| `log` | Exactly `AT1C/identity-log/v1`. |
| `id` | Absent in `create` (seq 1); required and equal to the ID in every later entry. |
| `seq` | 1, 2, 3… without gaps. |
| `prev` | Absent in `create`; otherwise the digest of entry `seq-1`. |
| `type` | §3. |
| `made_at` | The signer's own clock. Shown to people. **Never used for waiting periods** (§5). For `create`, it is when its devices count from. |
| `body` | Per type. Public keys and key IDs only. Never a secret. **No free text** (hidden-channel rule, as in receipt format 3). |
| `signatures` | `create`: one per listed device, by every listed device and nobody else. `guardian-start`, `succeed`, `recover`, `stand-down`: the main signer, then co-signers in body order (§11.1, §12.4). Every other entry: exactly one. |

No other fields are allowed.

- **Entry digest** = `"sha256:" + hex(sha256(JCS(entry without "signatures")))`. Signatures sign `UTF-8(JCS(entry without "signatures"))`.
- **ID** = `"at1c-id:"` + the hex of the digest of the `create` entry. The first devices, the spare, the witnesses, the trusted people and the rules are all part of the ID: they cannot be swapped later without the ID changing. Later changes go in as signed entries (`set-rules`). [standard: KERI, `did:webvh` self-certifying identifiers; AT1C choice to cover the whole first entry]
- The digest covers the content, not the signatures: the same change signed by two allowed keys is the same entry.

## 3. Entry types

"Device" means a key in the current device list. "Trusted person" means a key ID in the current `trusted` list. Waits are the defaults; `create` and `set-rules` may set others.

| Type | Batch | Signed by | Body | Wait (default) | Veto by |
|---|---|---|---|---|---|
| `create` | 1 | every listed device | §3.1 | none | — |
| `add-device` | 1 | a device | `{ "device": <dual key> }` | 24 h | another device |
| `remove-device`, of itself | 1 | that device | `{ "device": "k:…" }` | none | — |
| `remove-device`, of another | 1 | a device | `{ "device": "k:…" }` | 24 h | another device (the one being removed included) |
| `rotate` (paper spare) | 1 | the spare | §3.2 | 72 h | a device, **or a trusted person** |
| `close` | 1 | a device | `{}` | 72 h | another device, **or a trusted person** |
| `set-rules` | 1 | a device | §3.3 | 72 h | another device, **or a trusted person** |
| `veto` | 1 | an allowed vetoer | §3.4 | none | — |
| `check-in` | 2 | a device | `{}` | none | — |
| `set-heirs`, `set-guardian` | 2 | a device | §11.2 | 72 h | another device, **or a trusted person** |
| `guardian-start` | 2 | a named guardian + trusted people | §11.2.4 | 7 days | a device, **or a trusted person** |
| `succeed` | 2 | a named heir + trusted people (+ professional) | §11.2.5 | 30 days | a device, **a trusted person, or an earlier heir** |
| `recover` | 2 | trusted people (threshold) | §11.2.6 | 7 days | a device |
| `set-alarm-keys` | 3 | a device | §12.3 | 72 h | another device, **or a trusted person** |
| `protect` | 3 | **one** trusted person | `{ "by": <dual key> }` | none | — |
| `stand-down` | 3 | a device + trusted people | `{ "trusted_keys": [<dual key>, …] }` | 24 h | another device, **or any one trusted person** |

Rules for all types:
- A key can be added only once, ever. A removed or used key never comes back; use a new key. [AT1C choice: keeps the history of each key simple]
- The last device cannot be removed.
- **Trusted people can only say no, except where batch 2 asks them to co-sign** (`guardian-start`, `succeed`, `recover`). They can veto `rotate`, `close`, `set-rules`, `set-heirs`, `set-guardian`, `guardian-start` and `succeed` (the changes that hand over control or cannot be undone), and nothing else. Reason: if someone holds the person and their devices, the person cannot veto, but trusted people out of reach still can. [AT1C choice]

### 3.1 `create`

```json
{
  "devices": [ <dual key>, … ],
  "next_spare": "k:<key ID of the paper spare>",
  "witnesses": { "threshold": 2, "members": [ <dual key>, … ] },
  "rules": {
    "add_device_wait_s": 86400, "remove_other_wait_s": 86400, "rotate_wait_s": 259200,
    "close_wait_s": 259200, "set_rules_wait_s": 259200, "recover_wait_s": 604800, "head_fresh_s": 3600
  },
  "trusted": { "threshold": 2, "members": [ "k:…", "k:…", "k:…" ] }
}
```

- 1 to 16 devices. 2 to 16 witnesses; `threshold` is a majority (more than half, at most all). A witness may also be a device or a trusted person.
- `next_spare` records only the spare's **key ID**; its public key appears when it is used. [standard: KERI pre-rotation]
- `rules`: all seven, whole seconds, 0 to 10 years; `head_fresh_s` at least 60.
- `trusted` is optional; key IDs only, for privacy.

### 3.2 `rotate` (lost phone, paper spare)

```json
{ "spare": <dual key of the spare>, "devices": [ <dual key>, … ], "next_spare": "k:…" }
```

`spare` MUST hash to the current `next_spare` and signs the entry. When it takes effect, every current device is removed, `devices` become the device list, and `next_spare` becomes the new spare. All keys in it must be new.

### 3.3 `set-rules`

Any of `witnesses`, `rules`, `trusted`, shaped as in `create`. Fields left out stay as they are. The wait and the vetoes for a `set-rules` entry follow the rules in force **before** it, so nobody can shorten the wait on their own change. When it takes effect, the new values apply to every later entry.

### 3.4 `veto`

```json
{ "vetoes": "sha256:<digest of the waiting entry>", "by": <dual key, only for a trusted person> }
```

A veto MUST directly follow the waiting entry it names. A trusted person's public key is not in the log until they act, so `by` carries it and MUST hash to a key ID in the current `trusted` list.

## 4. Witness statements

Witnesses never judge, approve or block. They only record what they saw first, and when. [AT1C choice: neutral witnesses]

```json
{
  "witness": "AT1C/identity-witness/v1",
  "id": "at1c-id:<hex>",
  "kind": "first-seen",
  "seq": 3,
  "digest": "sha256:<hex>",
  "at": "2026-12-08T10:00:00Z",
  "signature": { "key": "k:…", "ml_dsa_65": "…", "slh_dsa_sha2_192s": "…" }
}
```

- `first-seen`: "the first entry I saw with this number is this one, at `at`." A witness signs at most one first-seen per `(id, seq)`, ever. [standard: KERI "first seen, always seen, never unseen"] A witness found with two first-seen statements for one number (two different digests) **counts for nobody**.
- `head`: "at `at`, the newest entry I have seen for this ID is `seq` / `digest`." Made fresh on request.
- Statements travel beside the log and are not part of any entry's digest. Signature over `UTF-8(JCS(statement without "signature"))`, label `AT1C/identity-witness/v1`.
- **Which witnesses count:** the witness set in force for that entry. The key that signed the entry **never counts as a witness for it**, so the time of a takeover is always vouched for by someone other than the key doing it. [AT1C choice; owner's decision 8 Dec 2026]
- **Outside time proofs** (OpenTimestamps first) may be added later beside statements; a checker may require them by its own settings. Adding them needs no format change.

## 5. Time, waits and vetoes

1. **Seen time** of an entry = the `threshold`-th earliest `at` among valid first-seen statements from counting witnesses. Fewer than `threshold` → the entry is not yet accepted (`NOT_WITNESSED`). A statement more than 5 minutes ahead of the checker's clock does not count.
2. An entry with a wait is **waiting** from its seen time until seen time + wait. While an entry waits, the only entry allowed after it is a `veto` of it; any other next entry must have a seen time at or after the end of the wait.
3. A `veto` seen before the wait ends makes the waiting entry **void**: it stays in the log and changes nothing. A veto seen after the wait ends is too late and changes nothing.
4. **Cut-off rule.** A copy of a log might be cut short just before a veto. So a waiting entry that is the newest in the log takes effect only when the checker holds `head` statements from at least `threshold` counting witnesses that name it as newest, made at or after the end of its wait, and no older than `head_fresh_s` by the checker's clock. Otherwise it stays waiting (`PENDING`). [AT1C choice]

## 6. Replay (what a checker does)

1. Check `create`: shape, every listed device signed it, compute the ID. A checker that trusts one ID refuses a log for any other (`WRONG_ID`).
2. For each later entry: shape; `id`, `seq`, `prev`; an allowed signer as the log stood just before it; both signature halves; enough witnesses; waits and vetoes (§5).
3. **Freeze.** Two different, validly signed entries with the same number and the same previous entry mean someone wrote two versions of the log. The identity is `FROZEN`: it answers frozen for everything until settled by trusted people (`recover` with `settles`, §11.2.6). Until then it stays frozen (fail closed). Frozen is better than stolen.
4. **Memory.** A checker SHOULD keep, per ID, the newest entry it accepted. A later copy that does not reach that entry is refused (`ROLLBACK`); one with a different entry at that number is `FROZEN`.
5. After `close` takes effect, every device stops counting from that moment, and nothing may follow (`CLOSED`).

Result codes: `OK`, `PENDING` (newest entry still waiting), `NOT_WITNESSED` (newest entry not yet witnessed), `CLOSED`, and refusals `SCHEMA`, `BAD_SIGNATURE`, `WRONG_SIGNER`, `BROKEN_CHAIN`, `FROZEN`, `ROLLBACK`, `WRONG_ID`, `NOT_SILENT`, `NOT_LISTED`, `HEIR_LOG_REFUSED` (§11.5). An entry that is not witnessed, or is refused, anywhere but at the newest position refuses the whole log. Every refusal names its reason.

## 7. Approval receipts signed by an identity

- `approval.authority` = `at1c-id:<hex>#k:<hex>` (the identity and the device key).
- The receipt is signed with the ML-DSA-65 half of that device key under `AT1C/receipt/v3`. **Receipt format 3 is unchanged.**
- A checker turns the replayed log into pinned key records (SDK: `identityPinnedKeys`): one per device ever listed, valid from when it took effect until its removal took effect. These sit beside any other pinned keys (`trusted-keys.json` keeps working).
- A gate checks the key against **its own clock**, so a device removed since the receipt was made is refused (stricter than checking at `issued_at`). An audit may check at the receipt's `issued_at` instead.
- A frozen or refused log gives no keys, so its receipts fail (`UNKNOWN_AUTHORITY`).

## 8. Honest limits

1. **A thief who reaches the witnesses first** is "first seen". The defence is the waiting period plus a veto from a device the owner still holds, or a trusted person.
2. **Coercion.** If someone holds the person and their devices, waits do not help on their own. Trusted people's veto on `rotate`, `close` and `set-rules` helps, because they are out of reach. No protocol fully fixes coercion. Stage 3 (§12): a duress code that looks like approval and quietly raises an alarm.
3. **A copy cut short before a device removal** still shows the old device as current. The checker's memory catches it once it has seen the newer log; asking the witnesses for a fresh `head` catches it at once. A stolen device can sign receipts until its removal takes effect, and longer at a checker that has not seen the newer log. Short receipt lifetimes and quick removal shrink the window.
4. **Witnesses can collude.** A threshold of lying witnesses can bend time or be "first seen" for a thief. Choose witnesses from different parts of life; use different people for witnessing and recovery; outside time proofs remove the time part later.
5. **Privacy.** The log shows how many devices, witnesses and trusted people someone has. Trusted people appear as key IDs only; there are no names or labels anywhere.
6. **Lost everything.** If every device, the spare and enough trusted people are lost, the identity is gone. That is the price of nobody being able to take it.
7. **Size and speed.** A dual signature is about 19.5 KB; a signed entry about 20 KB, and each witness statement about 20 KB. A log of 20 entries with 2 witnesses is around 1.2 MB. Signing takes about 2 seconds (SLH-DSA-SHA2-192s, measured 8 Dec 2026 on a server; a phone may be slower); checking takes milliseconds. Approval receipts are unaffected.

## 9. Check against the five Core Safety Rules (`docs/protocol.md`, Chapter 6)

| Rule | How the log meets it |
|---|---|
| 1. No Implicit Authority | Every entry is signed by keys the log already allows; the spare, witnesses and trusted people act only because the owner named them in advance. |
| 2. Context Binding | Own signing labels; each entry fits one ID, one number, one previous entry. |
| 3. Proof Integrity | A chain of digests anyone can replay; two versions are caught by first-seen witnesses and freeze. |
| 4. Verification Before Execution | A checker replays the log before accepting any receipt; takeovers need witness time independent of the key doing them, and a checker may require outside time proof. |
| 5. Replay Protection | Number plus previous digest fix every entry to one place; checker memory refuses rolled-back copies. |

## 10. Test vectors

`spec/test-vectors/identity-log-v1.json` (made by `tools/gen-identity-vectors.mjs`; THROWAWAY keys from fixed seeds): 22 scenarios, from a plain `create` to a spare takeover, vetoes by a device and by a trusted person, set-rules, close, a two-faced log, a two-faced witness and the cut-off rule. `tools/check_identity_vectors.py` checks every key ID, digest, the ID and **both** halves of every signature independently, with the OpenSSL command line (OpenSSL 3.5 or later).

`spec/test-vectors/identity-log-v1-batch2.json` (made by `tools/gen-identity-vectors-b2.mjs`): 23 batch 2 scenarios — heirs and guardian set; a guardian starting after silence, too early, vetoed, and ended by the owner's check-in; the first heir (an identity, with its own log beside) succeeding, too early, without its log, vetoed by the living owner and by a trusted person; the second heir (a single key) too early and succeeding, and vetoed by the first heir; recovery, vetoed recovery, a freeze held and then settled by recovery; and an heir's line: identity B, named with `line: true`, passed to its heir C, and C claims in B's place (refused when B was named with `line: false`, and when C's log is missing). It also carries signed approval-mode records for the guardian gate tests. The same checker checks it, plus the signer order of every multi-signed entry.

`spec/test-vectors/identity-log-v1-duress.json` (made by `tools/gen-identity-vectors-b3.mjs`): 11 stage 3 scenarios — alarm keys set and waiting; protected at once; a new device refused while protected, a device removal and a check-in allowed; stand-down waiting, effective, and vetoed by one trusted person; protect cancelling a forced change that was still waiting; stand-down refused when nothing is protected. Also six sealed notes (one "ok" and one "alarm", each sealed to three trusted people), with the THROWAWAY alarm-key seeds. `tools/check_identity_vectors.py` checks the log and the alarm-key proofs; `tools/check_duress_vectors.py` opens every note with Python's own ML-KEM, HKDF and AES-GCM and checks the note signatures.

---

## 11. Batch 2: still here, guardian, heirs, recovery

Conventions as in batch 1: dual keys and dual signatures (§1), entries (§2), witness time (§4–§5), no free text. Default lengths below are SDK constants (`DEFAULT_HEIR_QUIET_S` and the like).

### 11.0 In plain words

- **Still here.** Any entry you sign resets your silence clock. A tiny `check-in` entry exists just for that.
- **Your guardian** (illness). You name them in advance and write what they may do. After 14 days of silence, they can step in with your trusted people's co-signatures, then a 7-day wait anyone can stop. The moment you sign anything, they are out.
- **Your heirs** (death). You name them in order, optionally "pass down their line", optionally a cause last, optionally your will's salted fingerprint and a solicitor. After 6 months of silence, the first heir can claim with your trusted people's co-signatures, then 30 days anyone can stop. Each later heir waits a further 90 days. If nobody on the list claims, nothing passes.
- **Recovery** (lost everything but your trusted people). They co-sign new devices for you, then 7 days anyone can stop. The same entry settles a frozen identity by saying which version is yours.

### 11.1 Who signs, and silence

- **Roles.** Every device key now has a role: `owner` (all batch 1 devices) or `heir` (added by `succeed`). Guardians are not devices; they hold a separate, temporary role (§11.4). [AT1C choice]
- **Several signers.** `guardian-start`, `succeed` and `recover` carry more than one signature: the main signer first, then co-signers. A co-signer whose public key is not yet in the log (a trusted person, a professional) is given in the body and MUST hash to the key ID the log names, as for `veto` (§3.4). [AT1C choice]
- **Silence** = seen time of the claiming entry minus seen time of the newest entry signed by a current device or the paper spare (any type, a device's veto included; at the start, the `create` entry). Both are witness times (§5), never the claimant's clock. [AT1C choice, owner]

### 11.2 New entry types

| Type | Signed by | Needs silence of | Wait (default) | Veto by |
|---|---|---|---|---|
| `check-in` | a current device | — | none | — |
| `set-heirs` | a current device | — | 72 h | another device, or a trusted person |
| `set-guardian` | a current device | — | 72 h | another device, or a trusted person |
| `guardian-start` | a named guardian + trusted people (threshold) | guardian quiet (14 days) | 7 days | a device, or a trusted person |
| `succeed` | a named heir + trusted people (threshold) [+ professional, if required] | heir quiet (6 months) + 90 days × the heir's place in the list | 30 days | a device, a trusted person, **or an heir earlier in the list** |
| `recover` | trusted people (threshold) | — | 7 days | a device |

- `set-heirs` and `set-guardian` follow `set-rules` (§3.3): the wait and vetoes of the rules in force **before** the entry, so nobody shortens their own wait. [AT1C choice]
- "An heir earlier in the list may veto" a later heir's claim: they were entitled first. [AT1C choice]

#### 11.2.1 `check-in`
Body `{}`. Signed by a current device; no wait. Its only effect: resets silence; ends an active guardianship (§11.4).

#### 11.2.2 `set-heirs`
```json
{
  "heirs": [ { "who": "at1c-id:<hex>", "line": true }, { "who": "k:<hex>", "line": false } ],
  "quiet_s": 15552000, "claim_window_s": 7776000, "wait_s": 2592000,
  "paper": "sha256:<salted fingerprint>",
  "professional": { "key": "k:<hex>", "required": false }
}
```
- `heirs`: 0 to 8, in order; the same `who` at most once. An empty list removes all heirs.
- `who`: an AT1C identity (`at1c-id:`) or a single key ID (`k:`), e.g. a charity's key. **`line: true` needs an identity** (only an identity can show its own handover).
- `quiet_s` ≥ 90 days (default 6 months); `claim_window_s` ≥ 30 days (default 90 days); `wait_s` default 30 days. [AT1C choice, owner]
- `paper`: optional salted fingerprint (fork 2): SHA-256 over JCS `{ "doc": "sha256:<hex>", "salt": "<32 bytes b64url>" }`. Salt kept with the paper, never here. No label says what the paper is.
- `professional`: optional; `required: true` makes their co-signature a condition of `succeed`.
- A new `set-heirs` replaces the whole earlier one.

#### 11.2.3 `set-guardian`
```json
{
  "guardians": [ "k:<hex>" ],
  "quiet_s": 1209600, "wait_s": 604800,
  "scope": [ { "type": "pay_invoice", "resources": ["payee:acme-energy"],
               "limits": { "per_action_max": 30000, "period": "week", "per_period_max": 30000, "count_per_period": 4 } } ]
}
```
- `guardians`: 0 to 4 key IDs. [AT1C choice]
- `quiet_s` ≥ 7 days (default 14); `wait_s` default 7 days. [AT1C choice, owner]
- `scope`: 0 to 32 items, each shaped like a mode record's `action` + `limits` (`approval-modes.md` §2). Empty = everyday actions only. [AT1C choice, owner]

#### 11.2.4 `guardian-start`
```json
{ "guardian": <dual key>, "trusted_keys": [ <dual key>, … ] }
```
`guardian` MUST hash to a key ID in the `set-guardian` in force; its signature comes first, then the trusted people's (threshold of the current `trusted` list). Requires the guardian quiet period. Takes effect after its wait (§11.4).

#### 11.2.5 `succeed`
```json
{
  "heir": 0,
  "claimant": <dual key>,
  "heir_keys": [ <dual key>, … ],
  "next_spare": "k:<hex>",
  "trusted_keys": [ <dual key>, … ],
  "professional_key": <dual key>,
  "death_record": "sha256:<salted fingerprint>"
}
```
- `heir`: the claimant's place in the list (0 = first). Requires silence ≥ `quiet_s` + `heir` × `claim_window_s`. **The ladder means later heirs simply wait longer; nobody has to prove an earlier heir died.** [AT1C choice]
- `claimant` is the key that signs first. For a `k:` heir it MUST hash to that key ID; for an `at1c-id:` heir it MUST be a current device of that identity (§11.3). The trusted people sign next, then the professional if present.
- `heir_keys`: 1 to 16 new dual keys; they become the device list with role `heir`. `next_spare`: the heir's new paper spare.
- `professional_key`: present when the professional signed (required if `set-heirs` said so).
- `death_record`: optional salted fingerprint; evidence only, never a condition. [AT1C choice, owner]
- **When it takes effect:** every `owner` device stops counting; `heir_keys` become the devices; the spare becomes `next_spare`; any guardianship ends; the heirs and guardian lists are cleared (the heir sets their own).
- **The owner's approval-mode records:** blocks (`never`) the owner made keep blocking until someone cancels them; the owner's `standing` and `everyday` records stop, because the owner's keys have ended. The heir signs their own. An ending never widens. [AT1C choice — differs from the 12 Dec draft, which kept the owner's records running to their end dates; open for the owner to confirm] [AT1C choice, owner]

#### 11.2.6 `recover`
```json
{ "devices": [ <dual key>, … ], "next_spare": "k:<hex>", "trusted_keys": [ <dual key>, … ], "settles": "sha256:<digest>" }
```
- Signed by a threshold of trusted people: the first trusted key in `trusted_keys` signs first, then the rest in order. Wait: `recover_wait_s` of the rules (default 7 days). When it takes effect, every device is replaced by `devices` (role `owner`), the spare by `next_spare`, and any guardianship ends.
- **Settling a freeze:** a frozen identity has two versions of entry *n*. A `recover` placed after one of them, with `settles` = that version's digest of entry *n*, that becomes accepted (witnessed, waited, not vetoed, fresh heads per the cut-off rule) **settles the freeze in favour of that version**; the other version is discarded, and a checker whose memory held the freeze lets it go. Until the `recover` takes effect, the identity stays `FROZEN`. Without `settles`, `recover` is plain recovery. [AT1C choice]

### 11.3 Proving an heir by identity ("pass down their line")

- When `who` is an identity, the claimant signs with a **current device of that identity**, and its log travels **beside** this log (like witness statements, not inside any entry). The checker replays it (batch 1 rules, same memory and freeze protections) and checks the signing key is a current device there at the claim's seen time.
- With `line: false`, that device must have role `owner` (the heir themself). With `line: true`, role `heir` is also accepted: the named heir's identity has already passed to *their* heir, so that heir may claim in their place. Down the generations, each step is one checked handover. [AT1C choice, owner]
- The same heir logs are passed down when an heir's own log is replayed, because that log may itself have passed to an heir by identity. A checker follows at most 8 generations (SDK: `MAX_HEIR_DEPTH`), which also stops logs that name each other in a loop. [AT1C choice]
- A frozen, refused or closed heir log, or a missing one, gives no claimant (`HEIR_LOG_REFUSED`). [fail closed]

### 11.4 Guardianship and what reaches a gate

- **Active** from when `guardian-start` takes effect until the first accepted owner-signed entry after it (no wait), a `succeed`, a `recover`, or a `close`. [AT1C choice, owner]
- While active, the replayed log gives gates the guardian's key and the owner's written `scope` in a **separate list** (SDK: `identityGuardians`), never among the ordinary device keys (`identityPinnedKeys`, `identityDualKeys`). A gate that does not know about guardians therefore never accepts one. A gate that does (SDK: `ModeGate` option `guardians`; `Gate` option `allowAuthority` with `guardianReceiptRule`) accepts from that key:
  - **always (tightening):** `never` records; cancels while active (`approval-modes.md`);
  - **standing records only inside the scope:** same action type, resources a subset, same period, every cap no larger, at most 90 days long, made while active (`OUT_OF_SCOPE` otherwise);
  - **one-off receipts only for actions that are `everyday` under the gate's own policy** (`NOT_PERMITTED` otherwise, checked before the receipt, so it is not spent);
  - Nothing else. [AT1C choice, owner]
- Blocks a guardian adds stay in force after the owner returns, until the owner cancels them. Standing records a guardian made end when the guardianship ends. [AT1C choice]
- Every receipt and record names its signing key (`at1c-id:…#k:…`); the replayed log says whether that key is an owner device, an heir device or a guardian (SDK: `identityRoles`, `identityGuardians`), so a guardian's or heir's act can never be read as the owner's own. [AT1C choice, owner]

### 11.5 New result codes and honest limits

- Codes: `NOT_SILENT` (claim too early), `NOT_LISTED` (claimant not a named heir/guardian, or no trusted people), `HEIR_LOG_REFUSED` (§11.3). Existing codes otherwise. Approval modes add `OUT_OF_SCOPE`; the receipt gate adds `NOT_PERMITTED`.
- **Limits, stated:**
  1. **Silence is not death.** Six months of silence plus trusted people plus 30 days is strong, not proof. The will and probate decide legally.
  2. **Trusted people can collude** (and are needed for every route). Choose them from different parts of life; any device can veto.
  3. **Who can veto `recover` with a stolen device.** Owner, 12 Dec: "a thief won't have your fingerprint; a stolen device does not give them your root." Agreed for the usual case: a device key is meant to be locked behind the phone's face or fingerprint (onboarding design: passkey unlocks the key, never signs), so a thief with a **locked** stolen phone cannot sign anything, a veto included. The rule "devices veto recovery" stays, because it is what stops trusted people colluding against a living owner. **Remaining case:** a thief who has the device **unlocked**, or malware inside it, can sign a veto (as they can sign anything, batch 1 limit 3). Then recovery waits until that device is removed. Note: the biometric lock is **planned, not built** — today's identity-log keys are software keys; until onboarding ships, keys must be kept in locked files.
  4. **The guardian's scope is checked only by gates that read the guardian list.** The SDK keeps guardian keys out of the ordinary key lists, so a gate that ignores roles refuses guardians rather than treating them as devices. Other software must do the same.
  5. Size: each co-signature adds about 20 KB to an entry.
  6. **An ex-guardian can add blocks with an earlier date.** Signing times are the signer's own claim, so after the guardianship ends a former guardian could sign a `never` record dated inside it. It can only refuse, never allow; the owner cancels it. The same holds for a removed device's key.

### 11.6 Check against the five Core Safety Rules

| Rule | How batch 2 meets it |
|---|---|
| 1. No Implicit Authority | Heirs, guardians, trusted people and professionals act only because the owner named them in a signed entry; silence alone grants nothing. |
| 2. Context Binding | Each claim names its place in the list; scope limits are exact (type, resources, caps). |
| 3. Proof Integrity | Same chain, labels and dual signatures; co-signers' keys hash to the named key IDs. |
| 4. Verification Before Execution | Silence and waits run on witness time; a claim takes effect only after its wait with fresh witness heads. |
| 5. Replay Protection | Entries fixed by number and previous digest; checker memory; heir logs replayed under the same rules. |

---

## 12. Stage 3: the duress code

Owner decisions 12 Dec 2026 (forks 1–5, all A; details D1–D5 approved). Conventions as before.

### 12.0 In plain words

- You have two codes. Your **normal** code approves. Your **duress** code approves **in exactly the same way**: same receipt, same screen, and the action runs. Your physical safety comes first.
- Every approval, and every denial, also sends a small **sealed note** of a fixed size to each of your trusted people. It says "ok" or "alarm", and only that person can open it. Witnesses carry notes; they cannot read them.
- On an alarm, **any one trusted person** can put your identity into **protective mode** at once. This stops lasting damage (no handover of your identity, no standing or everyday approvals running) and leaves the moment alone: one-off approvals still work, so the attacker sees nothing unusual.
- **Getting out** of protective mode needs your trusted people together plus one of your devices, after 24 hours, and any one trusted person can still say no.

### 12.1 The two codes

- Both codes unlock the **same** signing key, so the receipt cannot differ: same key, same format, same timing. The only difference is one bit inside the sealed note.
- The device keeps only salted, slow hashes of both codes, never the codes. The code-entry screen comes with phone approval. [AT1C choice]
- SDK: the approver's `prompt` may answer `'duress'`. It approves exactly as `true` does. Anything other than `true` or `'duress'` denies. After every decision the approver calls its `onNote` hook with `{ status: 'ok' | 'alarm', receipt_id, decision, at }`; the hook's errors are swallowed, so a failed note never changes what is on the screen.

### 12.2 The sealed note

Inside the seal, a note of **exactly 6,144 bytes** of JCS (`NOTE_SIZE`):

```json
{ "note": "AT1C/duress-note/v1", "id": "at1c-id:…", "device": "k:…", "status": "ok" | "alarm",
  "receipt_id": "at1c_…", "at": "<whole seconds>", "pad": "AAAA…",
  "signature": { "key": "k:…", "ml_dsa_65": "<3309 bytes>" } }
```

- Signed by the device's ML-DSA-65 half, under `AT1C/duress-note/v1`, over the note without `signature`. A stranger cannot make an "ok" to hide an alarm.
- `pad` (only `A`) makes "ok" and "alarm" notes the same length.
- **Sealing**, one copy per trusted person, to **all** of them, for every approval and every denial (so *whether* a note goes out says nothing):
  1. ML-KEM-768 (FIPS 203) encapsulation to the person's alarm key gives a ciphertext `kem` (1,088 bytes) and a shared secret;
  2. HKDF-SHA-256 (RFC 5869), salt = `kem`, info = `AT1C/duress-note/v1|<id>|<to>`, gives a 32-byte key;
  3. AES-256-GCM with a fresh 12-byte nonce locks the note; the additional data is JCS of `{ "sealed", "id", "to" }`.

  This is the usual KEM + key derivation + AEAD pattern (as in HPKE, RFC 9180) [standard pattern]; the post-quantum KEM is our choice. Every sealed note is the same size.
- What travels: `{ "sealed": "AT1C/duress-note/v1", "id", "to": "k:…", "kem", "nonce", "box" }`.
- **Opening** checks, in order: addressed to me; unlocks; exactly 6,144 bytes of canonical JCS; the fields above and nothing else; signed by a key that was a device of this identity at the note's time, per the replayed log. Refusals: `NOT_FOR_ME`, `CANNOT_OPEN`, `SCHEMA`, `UNKNOWN_DEVICE`, `BAD_SIGNATURE`, `WRONG_ID`.

### 12.3 Alarm keys: `set-alarm-keys`

```json
{ "keys": [ { "trusted_key": <dual key>, "ml_kem_768": "<1184 bytes>", "proof": <dual signature> } ] }
```

- Each key belongs to someone on the trusted list, once. Each `proof` is that person's dual signature, under `AT1C/alarm-key/v1`, over JCS of `{ "id": <identity>, "ml_kem_768": <key> }`. It shows the person holds the key, for this identity only, so alarms cannot be quietly redirected (SDK: `alarmKeyProof`).
- Signed by a device; waits like `set-rules` (72 h); vetoed by another device or a trusted person. Who hears an alarm is as sensitive as the rules.
- Someone later removed from the trusted list no longer receives notes (SDK: `identityAlarmKeys` keeps only current members).

### 12.4 Protective mode: `protect` and `stand-down`

- **`protect`**: signed by **one** trusted person, named in `by`; takes effect at once. It also **cancels whatever entry is waiting**, as a veto would: an attacker's forced change in its wait is void. [AT1C choice] Protecting again while protected changes nothing.
- **`stand-down`**: only while protected. Signed first by a current device, then by the trusted people in `trusted_keys` (at least the threshold). Waits 24 hours (`STAND_DOWN_WAIT_S`). Any one trusted person may veto it, and so may another device; a new `protect` also cancels it.
- **While protected**, the log refuses (`PROTECTED`): `add-device`, `rotate`, `set-rules`, `set-heirs`, `set-guardian`, `set-alarm-keys`, `close`, `guardian-start`, `succeed`. It allows: `check-in`, `veto`, `remove-device` (it only tightens), `recover` (trusted people moving you to safe devices), `protect`, `stand-down`.
- **At gates**: the identity's standing and everyday records are paused (SDK: `ModeGate` option `paused`, with `identityPausedAuthorities(log)`); the answer is `ASK` with reason `PROTECTED`. *Never* blocks keep blocking. **One-off receipts still work**, so the person under duress is not put at more risk in the moment.

### 12.5 The witness post office

Witnesses accept sealed notes and hand them to the person they are addressed to. **No witness service exists yet**; witnesses today are a role in this spec. The SDK gives the sealing and opening and a simple file mailbox (`FileNoteMailbox`: a private folder per trusted person). An always-on witness is a separate build.

### 12.6 Honest limits

1. **No protocol fully fixes coercion.** An attacker who knows about duress codes may demand "the real one". Two codes that act identically are the best we can do; never tell anyone which is which.
2. **Delay.** Offline, no alarm goes until the device is back online, and an alarm is only as fast as the trusted people who read it.
3. **Nuisance.** A trusted person who turns against you can switch protective mode on. It takes nothing; the others can stand it down.
4. **A watched device.** Malware on the device sees the duress bit before sealing (batch 1 limit 3).
5. **Timing is visible.** Witnesses see that *some* decision happened, and when; not which kind.
6. **A paused standing record shows.** If the attacker is still there and relies on a standing record after protective mode began, they see `ASK`. This is the price of stopping forced standing payments (fork 5).
7. **Cancelling a waiting `recover`.** `protect` cancels any waiting entry, a trusted recovery included; the trusted people make it again (allowed while protected).

### 12.7 Check against the five Core Safety Rules

| Rule | How it is met |
|---|---|
| 1. No Implicit Authority | Only people you named can read an alarm or protect you; protective mode only removes power. |
| 2. Context Binding | Each note names the identity, device and receipt and is sealed to one person; alarm-key proofs name the identity. |
| 3. Proof Integrity | Notes are signed inside the seal; alarm keys carry proof of possession; entries are dual-signed. |
| 4. Verification Before Execution | Gates check protective mode from the replayed log before using any standing record. |
| 5. Replay Protection | Notes carry the receipt ID and time; log entries are fixed by number and previous digest. |
