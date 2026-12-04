# AT1C Agent Certificate — format version 1 (DRAFT)

Companion to `receipt.md` and `keys.md`. A certificate is a registry-signed statement: "this public key belongs to this agent, owned by this owner, with this permission ceiling, until this date."

Items marked **[standard]** use an established pattern. Items marked **[AT1C choice]** are judgment calls specific to this protocol and have not been externally reviewed.

## 1. What a certificate is, and is not

- It **identifies** an agent. It does not **authorise** anything. Permissions in a certificate are a **ceiling, never a grant**: an action still needs a human-signed receipt (Rule 1, No Implicit Authority). A gate MAY refuse a receipt whose `action.type` is outside the agent's certified permissions. [AT1C choice]
- It is a reusable credential, so it has **no nonce**. Revocation is how you stop one early (section 5).
- `agents.json` is registry bookkeeping. Fields such as `status` that sit outside the signed certificate MUST NOT be used for any authorisation decision.

## 2. Structure

All strings, safe integers, booleans, arrays and objects only. **No floats.** Timestamps are `YYYY-MM-DDTHH:MM:SSZ`.

```json
{
  "version": "1",
  "type": "agent_certificate",
  "agent_id": "agent:<32 hex>",
  "agent_alg": "ML-DSA-65",
  "agent_public_key": "<b64url>",
  "name": "Payments bot",
  "owner": "did:web:at1c.com#mora-1",
  "permissions": ["read_balance", "send_payment"],
  "tier": "standard",
  "issued_at": "2026-10-13T09:00:00Z",
  "expires_at": "2027-10-13T09:00:00Z",
  "issuer": "did:web:at1c.com#registry-1",
  "alg": "ML-DSA-65",
  "signature": "<b64url>"
}
```

| Field | Rule |
|---|---|
| `version` | `"1"` |
| `type` | Always `"agent_certificate"`. Domain separation: a certificate can never be mistaken for a receipt, which has no `type` field. |
| `agent_id` | `agent:` + the first 32 hex characters of SHA-256 over the raw `agent_public_key` bytes. Derived, so an ID cannot be claimed for a key it does not match. [AT1C choice] |
| `agent_alg`, `agent_public_key` | The agent's own key. Format 1: `ML-DSA-65`, 1952 bytes, b64url. |
| `name` | Human label. Not trusted for authorisation. |
| `owner` | Authority id of the owning human or organisation (same form as `approval.authority`). |
| `permissions` | Array of action-type strings, **unique and sorted ascending** (arrays keep their order under JCS, so there is exactly one valid form). |
| `tier` | `free`, `standard` or `enterprise`. Anything else is rejected. |
| `issued_at`, `expires_at` | `expires_at > issued_at`; lifetime at most **366 days**. [AT1C choice] |
| `issuer`, `alg` | Registry key id, and `ML-DSA-65`. Both are inside the signed bytes. |
| `signature` | b64url ML-DSA-65 over `JCS(certificate without signature)` (RFC 8785 [standard]). |

Unknown extra fields are ignored by verifiers but are covered by the signature if present.

## 3. Registry keys are a separate trust list

Verifiers pin registry keys in their own list (same record shape as `keys.md`: `alg`, `public_key`, `valid_from`, `valid_until`, `revoked`), kept apart from the approver keys that sign receipts. A key in one list is never accepted from the other. [AT1C choice] Reason: one key signing two kinds of statement invites cross-use; separate lists make that impossible by construction.

## 4. Verification order (normative)

First failure wins:

1. `SCHEMA`: required fields, formats, sorted unique `permissions`, valid `tier`.
2. `ALG_NOT_ALLOWED`: `alg` and `agent_alg` are on the verifier's allowlist.
3. `UNKNOWN_ISSUER`: `issuer` has a pinned registry key.
4. `KEY_NOT_VALID`: registry key not revoked, `alg` matches, verifier's clock inside `valid_from <= now < valid_until`.
5. `BAD_SIGNATURE`.
6. `BAD_VALIDITY`: `expires_at > issued_at` and lifetime <= 366 days.
7. `NOT_YET_VALID` / `EXPIRED`: `issued_at <= now < expires_at` on the verifier's clock.
8. `AGENT_ID_MISMATCH`: `agent_id` equals the value derived from `agent_public_key`.
9. `REVOKED`: `agent_id` is not on the verifier's revocation list.

## 5. Revocation

Verifier-side list of revoked `agent_id` values (and, for a compromised registry key, `revoked: true` on that key, which rejects every certificate it signed). A shared revocation feed is not specified (same gap as `keys.md`).

## 6. Known gaps

- **No proof of possession at registration** in the certificate itself. Section 7 (web registration requests) adds it at the request step: the agent signs its own request, including a registrar challenge. The command-line `register` path still has no such proof.
- **Registry is a single signer.** Compromise of the registry key is handled only by `revoked: true` at each verifier.
- **Ceiling checks are optional** (section 1) and enforced only by gates that choose to.
- **Shared revocation feed** and **owner change / transfer** are unspecified.

## 7. Web registration requests (format 1)

Web sign-up is split in two so that **no registry key sits on the web host** [AT1C choice]:

1. **Ask (web).** The agent key is made in the visitor's browser. The browser builds a request, signs it with the **new agent key**, and sends it. The web host checks the format and saves it as pending, outside the web root. The host holds no secrets and issues nothing.
2. **Certify (registry owner's device).** The registry owner checks the request on their own device that holds the registry key (for AT1C's own registry: a laptop now, later a Raspberry Pi), sees the details, and issues a certificate (section 2) only after a human says yes. `node register-agent.js check-request <file>` performs the check below.

### Request structure

```json
{
  "version": "1",
  "type": "agent_registration_request",
  "agent_id": "agent:<32 hex>",
  "agent_alg": "ML-DSA-65",
  "agent_public_key": "<b64url>",
  "name": "Payments bot",
  "owner": "user:<web account name>",
  "permissions": ["read_balance", "send_payment"],
  "tier": "free",
  "requested_at": "2026-12-03T12:00:00Z",
  "challenge": "<32 hex from the registrar, single use>",
  "signature": "<b64url>"
}
```

- Exactly these twelve fields. `agent_id`, `agent_public_key`, `permissions` (unique, sorted ascending) and `tier` follow section 2.
- `signature`: ML-DSA-65 by the **agent key** over `JCS(request without signature)`, with ML-DSA context string **`AT1C/registration-request/v1`** (FIPS 204 context [standard]). A signature made for a receipt or certificate can never pass as a request, and the reverse.
- `challenge`: random, issued by the registrar with the form, bound to the login session, used once. It stops a captured request being replayed into another session. [AT1C choice]
- `owner`: for web sign-ups this is the web account name, `user:<name>`, until owners have their own authority keys (passkey onboarding, on the Roadmap). It is copied into the certificate's `owner`. [AT1C choice]

### Checks

The web host checks: fields and types, key length (1952 bytes), `agent_id` matches the key, signature length (3309 bytes), `owner` matches the logged-in account, permissions on its list, `requested_at` within 10 minutes of its clock, `challenge` matches. It **cannot** check the ML-DSA signature (no library on the host), so it stores unverified requests; it caps pending requests per account and in total.

The registry owner's device checks everything above that does not depend on the web session, plus **the signature** (proof of possession). Any failure: refuse, issue nothing.

### Known gaps

- The web host's own records (who is logged in, the challenge) are trusted by the registry owner's device; a compromised host could forge `owner` or skip the challenge. It still cannot forge the agent's signature. The human review on the registry owner's device is the backstop.
- Delivery is a manual upload for now: the registry owner uploads each issued certificate (`certs/`) or refusal note (`refused/`) from `~/at1c-registry/` to the web host's `at1c-certificates/` or `at1c-refused/` folder (outside the web root). The dashboard then shows it to its owner, and the request stops counting as waiting. The web host never holds the registry key.

### Issuing (registry owner's device)

`node register-agent.js issue-request <file>` runs every check above, shows the request, and asks the human at the terminal to type `yes`. Anything else refuses and keeps a refusal record. On `yes` it issues the certificate (section 2) with the registry key, checks it with its own verifier before saving, and records it. Registry records are kept outside the repository, in `~/at1c-registry/` (`agents.json`, `certs/`, `refused/`, `revoked-agents.json`). It refuses to run without a terminal, so no script can approve on the owner's behalf. [AT1C choice]
