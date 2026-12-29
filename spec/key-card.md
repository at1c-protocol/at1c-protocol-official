# AT1C Key Cards — format 1

**Status:** Draft. Built in the repository (`packages/sdk/src/keyCard.ts`), not yet on npm. Used by Keys of Life (`keys-of-life/README.md`) since 29 December 2026. Not externally reviewed.

Normative words (MUST, SHOULD) follow RFC 2119. **[standard]** marks an established pattern; **[AT1C choice]** marks a judgment call specific to this protocol. Conventions follow `receipt.md` and `identity-log.md`: JSON, RFC 8785 JCS, base64url without padding, `YYYY-MM-DDTHH:MM:SSZ` times.

## 0. In plain words

- You have one **home key**. Like a passport, it stays at home and is rarely used.
- Each use has its own **everyday key**: one for Royalty, one for Keys of Life, one for approving agents.
- A **card** links them: "this everyday key is also mine, for this purpose". The home key signs it, and the everyday key signs it back.
- Cards are **private**. They stay in your own file. You show one to somebody only when you choose.
- Your Private identity has its own home key. Nothing joins it to the other.

## 1. Keys

- **Home key:** a dual key (`identity-log.md` §1.1), ML-DSA-65 and SLH-DSA-SHA2-192s, both NIST level 3. Its ID is `"k:" + hex(sha256(JCS(dual public key)))`, the same form as a device in the identity log, so it can later become the first device of a full identity. [AT1C choice: long-lived, so signed twice]
- **Everyday key:** ML-DSA-65, as used for receipts. Its ID is `"m:" + hex(sha256(raw 1952-byte public key))`.
- The home key MUST NOT be handed out as an everyday key.

## 2. The card

```json
{
  "card": "AT1C/key-card/v1",
  "home": { "ml_dsa_65": "…", "slh_dsa_sha2_192s": "…" },
  "key": { "alg": "ML-DSA-65", "public_key": "…" },
  "purpose": "royalty",
  "made_at": "2027-01-01T10:00:00Z",
  "ends_at": "2028-12-31T10:00:00Z",
  "replaces": "m:<hex>",
  "signatures": { "home": { "key": "k:…", "ml_dsa_65": "…", "slh_dsa_sha2_192s": "…" }, "key": "…" }
}
```

| Field | Rule |
|---|---|
| `purpose` | One of `keys-of-life`, `royalty`, `agent-approval`. No free text (hidden-channel rule, as in receipt format 3). |
| `ends_at` | After `made_at`, at most 3653 days later. Default 730 days. |
| `replaces` | Optional. The ID of an earlier everyday key this one takes over from. Never its own ID. |
| `signatures.home` | Dual signature by the home key, label `AT1C/key-card/v1`. Both halves MUST verify. |
| `signatures.key` | ML-DSA-65 signature by the everyday key, label `AT1C/key-card-accept/v1`. |

No other fields are allowed. Both sign `UTF-8(JCS(card without "signatures"))`. The home key is inside those bytes, so an acceptance cannot be moved to another home key.

**Why both sign.** Without the home key's signature, anyone could claim to be you. Without the everyday key's, you could claim a key that belongs to somebody else. [standard: OpenPGP requires the same back-signature from signing subkeys]

## 3. Checking a card

The checker brings its own clock, the purpose it is using the key for, and, if it already knows one, the home key ID it expects. None of these are taken from the card. In order:

1. Shape → `SCHEMA`.
2. The expected home key, if given → `WRONG_HOME`.
3. The purpose → `WRONG_PURPOSE`.
4. All three signatures → `BAD_SIGNATURE`.
5. Made more than 5 minutes in the future → `NOT_YET`; past its end → `ENDED`.
6. Another good card the checker has seen, from the **same home key and purpose**, that replaces this key → `REPLACED`. This lasts even after the newer card has ended. A card from any other home key has no effect.

`OK` means only: whoever holds this home key also held this everyday key, and meant it for this purpose. **A card gives no permission to do anything.** Receipts and gates work exactly as before, and a gate MUST NOT accept a key just because it has a card.

## 4. Privacy

- Cards SHOULD be stored only in the holder's own locked file and never published as a list. A dealing with one party needs only the everyday key; a card is shown when the human wants to prove the link.
- A Private identity MUST use a separate home key in a separate file. Software MUST NOT offer to make a card between two identities.

## 5. Honest limits

1. **Two people you showed cards to can compare them** and see the same home key. Someone you showed a card to can pass it on. Showing a card is a disclosure.
2. **A replaced key is refused only by a checker that has seen the newer card.** Tell the people you deal with. Shorter cards shrink the gap.
3. **A stolen home key cannot be cancelled by this format.** The thief can make cards. Recovery, vetoes and waiting periods come with the identity log, once you have people you trust to name as witnesses.
4. **A card is about a key-holder, not a legal name.** Linking to a legal identity is a separate step, such as a solicitor's.
5. **Dates come from the signer's own clock.** A card does not prove when it was made.

## 6. Test vectors

`spec/test-vectors/key-card-v1.json` (made by `tools/gen-key-card-vectors.mjs`, THROWAWAY keys): 4 cards, 8 scenarios. `tools/check_key_card_vectors.py` checks every ID, both halves of every home signature and every acceptance independently of the SDK, and that each fails under the wrong label (OpenSSL 3.5 or later).
