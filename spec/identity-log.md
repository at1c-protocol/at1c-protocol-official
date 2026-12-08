# AT1C Identity Log Specification — format 1

**Status:** Draft. Batch 1 built in `@at1c/sdk` 4.1 (`src/identityLog.ts`). Batch 2 (`recover`, `set-heir`, `succeed`, settling a freeze, a duress code) is part of the format but not built; this version refuses those entries.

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
| `signatures` | `create`: one per listed device, by every listed device and nobody else. Every other entry: exactly one. |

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
| `recover` | 2 | trusted people (threshold) | new devices, new spare (and which version wins, to settle a freeze) | 7 days | a device |
| `set-heir`, `succeed` | 2 | to design | to design (dead man's switch) | to design | to design |

Rules for all types:
- A key can be added only once, ever. A removed or used key never comes back; use a new key. [AT1C choice: keeps the history of each key simple]
- The last device cannot be removed.
- **Trusted people can only say no.** In batch 1 they can veto `rotate`, `close` and `set-rules` (the changes that hand over control or cannot be undone), and nothing else. Reason: if someone holds the person and their devices, the person cannot veto, but trusted people out of reach still can. [AT1C choice]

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
3. **Freeze.** Two different, validly signed entries with the same number and the same previous entry mean someone wrote two versions of the log. The identity is `FROZEN`: it answers frozen for everything until settled by trusted people (batch 2). Until then it stays frozen (fail closed). Frozen is better than stolen.
4. **Memory.** A checker SHOULD keep, per ID, the newest entry it accepted. A later copy that does not reach that entry is refused (`ROLLBACK`); one with a different entry at that number is `FROZEN`.
5. After `close` takes effect, every device stops counting from that moment, and nothing may follow (`CLOSED`).

Result codes: `OK`, `PENDING` (newest entry still waiting), `NOT_WITNESSED` (newest entry not yet witnessed), `CLOSED`, and refusals `SCHEMA`, `BAD_SIGNATURE`, `WRONG_SIGNER`, `BROKEN_CHAIN`, `FROZEN`, `ROLLBACK`, `WRONG_ID`. An entry that is not witnessed, or is refused, anywhere but at the newest position refuses the whole log. Every refusal names its reason.

## 7. Approval receipts signed by an identity

- `approval.authority` = `at1c-id:<hex>#k:<hex>` (the identity and the device key).
- The receipt is signed with the ML-DSA-65 half of that device key under `AT1C/receipt/v3`. **Receipt format 3 is unchanged.**
- A checker turns the replayed log into pinned key records (SDK: `identityPinnedKeys`): one per device ever listed, valid from when it took effect until its removal took effect. These sit beside any other pinned keys (`trusted-keys.json` keeps working).
- A gate checks the key against **its own clock**, so a device removed since the receipt was made is refused (stricter than checking at `issued_at`). An audit may check at the receipt's `issued_at` instead.
- A frozen or refused log gives no keys, so its receipts fail (`UNKNOWN_AUTHORITY`).

## 8. Honest limits

1. **A thief who reaches the witnesses first** is "first seen". The defence is the waiting period plus a veto from a device the owner still holds, or a trusted person.
2. **Coercion.** If someone holds the person and their devices, waits do not help on their own. Trusted people's veto on `rotate`, `close` and `set-rules` helps, because they are out of reach. No protocol fully fixes coercion. Batch 2: a duress code (looks like approval, quietly raises an alarm).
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
