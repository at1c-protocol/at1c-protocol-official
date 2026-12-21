# AT1C Protocol Specification

*Overview document, revision 1.4. The normative specification is the `spec/` folder (receipt format 3): where this overview differs from it, `spec/` wins. Some chapters below still describe receipt format 1 and are being brought up to date.*

**Cryptographic Human Consent for AI Agent Actions**

---

## Abstract

AT1C is an open protocol that makes every AI agent action accountable, consent-based, and cryptographically verifiable.

The protocol is built on one rule:

**No action is valid unless backed by verifiable human approval.**

Every action produces a signed receipt. Every receipt can be independently verified. No trust in AT1C as an intermediary is required — the cryptography is the guarantee.

```
request → approve → proof → verify
```

---

## Core Principle

No system — human or AI — may act on behalf of a user without explicit approval, and that approval must be provable.

All actions performed on behalf of a user must satisfy:

- **Explicit approval** — intentionally granted by the user or authorised authority
- **Bound context** — tied to a specific action, actor, scope, and resource
- **Verifiable proof** — independently verifiable by any system, with no reliance on AT1C

---

## Chapter 1 — Purpose

Modern AI agents execute payments, file documents, manage data, and take automated decisions — with no verifiable record that a human authorised those actions.

Current systems cannot prove:

- who approved an action
- what exactly was approved
- whether the approval was altered
- whether the authorisation was replayed
- whether execution was validly authorised

AT1C provides these primitives. The protocol defines a structured consent flow for AI agent actions using cryptographic receipts and deterministic verification.

AT1C does not replace AI orchestration systems. It is the authorisation and accountability layer that sits alongside them.

---

## Chapter 2 — Core Entities

### 2.1 User (Human Principal)

The User is the root authority within the protocol. The User owns identity, grants approvals, defines authorisation boundaries, and may delegate permissions. The protocol assumes authorisation originates from human-controlled authority.

### 2.2 Agent

The Agent is the autonomous system requesting permission to perform an action. Agents do not self-authorise. All agents must operate within their authorised scope and request approval for actions outside it.

An agent must be registered with the AT1C registry before it can participate in the protocol. Registration binds the agent's identity to a public key — the private key never leaves the agent's device and is never held by AT1C.

### 2.3 Approver

The Approver is the authority responsible for granting or denying requested actions. The Approver may be a human operator, an administrative authority, or a policy engine operating within defined boundaries.

### 2.4 Receipt

The Receipt is a signed cryptographic proof of authorisation. It contains the action metadata, timestamp, nonce, and signature. The Receipt is the central proof object in the protocol — the compliance evidence.

### 2.5 Verifier

The Verifier validates receipt authenticity, payload integrity, signature correctness, replay status, and expiration. Only verified receipts are considered authorised. Any party — the agent, a counterparty, a regulator, or an auditor — can verify independently.

### 2.6 Executor

The Executor performs the approved action after successful verification. Execution without verification is non-compliant under AT1C.

---

## Chapter 3 — Request Model

An Agent constructs a structured request describing the intended action before anything is executed.

```json
{
  "actor": "payment-agent",
  "action": "send_payment",
  "resource": "account_12345",
  "payload": {
    "amount": 250.00,
    "currency": "GBP",
    "recipient": "vendor_abc"
  },
  "timestamp": 1753000000
}
```

The request defines proposed intent only. It does not authorise execution.

---

## Chapter 4 — Approval Model

Approval converts a proposed action into a verifiable authorisation event.

During approval:
- The request is reviewed by the Approver
- Authorisation intent is confirmed
- A receipt is generated and signed

Requests may be approved, denied, or expired. Approval does not imply unlimited authority — authorisation is always context-bound.

---

## Chapter 5 — Receipt Structure

```json
{
  "id": "receipt_uuid",
  "actor": "payment-agent",
  "action": "send_payment",
  "resource": "account_12345",
  "payloadHash": "sha256:abc123...",
  "approvedBy": "user_abc",
  "timestamp": 1753000000,
  "expiresAt": 1753003600,
  "nonce": "7d8a2f...",
  "signature": "ML-DSA-65:..."
}
```

### Required Fields

| Field | Description |
|-------|-------------|
| `id` | Unique receipt identifier |
| `actor` | The requesting agent |
| `action` | The approved action |
| `resource` | The target resource |
| `payloadHash` | SHA-256 hash of the request payload |
| `approvedBy` | Identity of the approving authority |
| `timestamp` | Approval creation timestamp |
| `nonce` | Unique single-use anti-replay value |
| `signature` | ML-DSA-65 signature over the receipt |

Receipts are serialised deterministically before signing to ensure consistent hashing and signature stability.

---


## Chapter 5a — Principal Lifecycle Fields (Reserved — planned)

The following fields are reserved for planned principal lifecycle management (see Chapter 12). They are not defined in receipt format 3 (`spec/receipt.md` section 2). Verifiers must ignore unknown fields to maintain forward compatibility.

| Field | Type | Description |
|-------|------|-------------|
| `principalValidUntil` | ISO timestamp | The approving principal's authority expires at this time. Receipts produced after this timestamp should be treated as unattributed. |
| `dissolutionTrigger` | string enum | Event that invalidates this agent's principal: `principal_deceased`, `entity_dissolved`, `key_revoked` |
| `inheritorAgentId` | string | Agent ID that inherits signing authority on the trigger event |
| `postDissolutionPolicy` | string enum | Verifier behaviour after dissolution: `reject` (default), `warn`, `audit_only` |

### Rationale

AI agent proliferation requires the same governance infrastructure as vehicle registration: agents must be registered to a verified principal, and principal termination (death, corporate dissolution) must not produce zombie agents whose receipts remain cryptographically valid with no living principal behind them.

A dissolved corporation's agent producing AT1C receipts does not have a valid principal with legal standing. These fields allow registries and verifiers to enforce principal continuity without requiring a protocol fork for deployments that add them later.

---


## Chapter 6 — Five Core Safety Rules

### Rule 1 — No Implicit Authority
No action may be executed without explicit approval unless pre-authorised within a defined scope.

### Rule 2 — Context Binding
Approval must be bound to a specific action, actor, resource, and scope. Reuse of approval outside its context is invalid.

### Rule 3 — Proof Integrity
Proofs must be tamper-evident, reproducible, and independently verifiable. No trust in the issuer is required after proof generation.

### Rule 4 — Verification Before Execution
Any system receiving a request must verify the receipt before executing the action.

For higher-risk actions, the receipt must also come with proof of time from an independent source before the action runs. Any accepted method may be used; no blockchain is required. If the time proof cannot be obtained, the action does not run.

Higher-risk actions are those that move money or release personal data, and any others the verifier's own policy names. A verifier may add to this list but may not remove from it. The verifier decides an action's category from its own pinned rules, never from the agent's request. An action its rules do not name is treated as the strictest category.

*Time proof is planned and not yet shipped. Today the SDK enforces the first sentence of this rule.*

### Rule 5 — Replay Protection
A previously used nonce must not be accepted again. Replay detection prevents repeated execution using reused receipts.

## Chapter 7 — Cryptographic Implementation

AT1C uses **ML-DSA-65** (NIST FIPS 204) for all signatures — a lattice-based post-quantum digital signature scheme, standardised August 2024, resistant to both classical and quantum computer attacks.

**What AT1C guarantees:**
- A valid receipt proves the holder of the private key signed the exact action payload — no one else could have produced that signature
- Nonces are unique and single-use — replay attacks are prevented by construction
- Agent certificates are signed by the AT1C registry root key — agent identity is independently verifiable

**Layered security model:**
AT1C is one layer in a defence-in-depth stack. The receipt proves a specific key signed a specific approval. The question of who holds that key is answered by the authentication layer (passkey, biometric, 2FA) sitting alongside AT1C. Combined, these two layers deliver identity assurance and action accountability.

**Known limitation:** AT1C uses ML-DSA-65 (NIST FIPS 204), a standardised post-quantum digital signature scheme. Receipts issued prior to SDK v1.0.3 used Ed25519, which is not post-quantum secure — migration guidance for pre-v1.0.3 deployments is on the roadmap.

---

## Chapter 8 — Agent Registration

Agents must be registered with the AT1C registry before participating in the protocol.

Registration process ("request on the web, approved by a human"; details in `spec/agent-certificate.md` section 7):
1. The agent's ML-DSA-65 key is made on the owner's device (in the browser on the registration page). The private key never leaves the device.
2. The new agent key signs a registration request (name, owner, permissions). This proves the requester holds the private key.
3. The web host saves the request as waiting. It holds no registry key and issues nothing.
4. A human checks the request on the registry owner's own device and, only on their yes, the registry key signs the agent certificate (`spec/agent-certificate.md` section 2).
5. The owner sees the certificate on their dashboard and can download it.

Registration is at **at1c.com/users/register-agent.php**; certificates appear at **at1c.com/users/at1c-dashboard.php**. **registry.at1c.com** is the public receipt checker.

AT1C never holds private keys. The registry is non-custodial by design.

---

## Chapter 9 — Approval Modes

Not every agent action carries the same risk, and asking about everything tires people out. Approval modes let a human set limits once and be asked only when something falls outside them. The canonical text is `spec/approval-modes.md` (SDK 4.2.0); this chapter replaces the earlier "Tiered Autonomy" plan (low, medium, high trust): an agent's autonomy is simply which modes it is given.

- **Ask every time** — a receipt for each action (`spec/receipt.md`). The default for anything new.
- **Standing** — one agent, one action, named resources, caps per action, per period and by count, and an end date. Money or personal data: at most 90 days.
- **Everyday** — chores the gate's own signed list calls everyday. Never money or personal data.
- **Never** — refused without asking, even with a one-off approval, until the human cancels the block.

Each standing, everyday or never choice is a record double-signed with ML-DSA-65 and SLH-DSA. The gate checks every action against it and keeps the count itself. When a record ends or is cancelled, the action goes back to *ask every time*. How risky an action is (its risk category) is decided only by the gate's own signed policy (Rule 4): tightening it takes effect at once, loosening it waits.

---

## Chapter 10 — EU AI Act Compliance

AT1C addresses the following EU AI Act requirements (enforcement: August 2026):

| Article | Requirement | AT1C Response |
|---------|-------------|---------------|
| Art. 9 | Risk management | Approval checkpoint at every action |
| Art. 13 | Transparency | Request names action and resource explicitly before approval |
| Art. 14 | Human oversight | No action executes without verified human approval |
| Art. 17 | Quality management | Every receipt is a timestamped, tamper-evident audit record |
| Art. 26 | Deployer obligations | Receipt log satisfies the logging requirement without custom infrastructure |

---

## Chapter 11 — SDK

The `@at1c/sdk` npm package exposes the core protocol primitives:

```bash
npm install @at1c/sdk
```

Core functions:
- `createRequest()` — construct a structured action request
- `approveRequest()` — generate approval intent
- `LocalKeyApprover.approve()` — ask the human and produce a signed format-2 bundle (receipt plus attachment)
- `Gate.run()` / `verifyReceiptV3()` — verify a receipt against the verifier's pinned key before execution
- `detectReplay()` — check nonce against used receipt store
- `storeReceipt()` — persist receipt for audit

Full documentation: **github.com/at1c-protocol/at1c-protocol-official**

---

## Chapter 12 — Roadmap

| Stage | What | Shipped in |
|-------|------|------------|
| ✅ Done | Agent sign-up on the web: your browser makes the agent's ML-DSA-65 key (the private key never leaves your device) and signs the request, proving it holds the key. No terminal needed | at1c.com/users/register-agent.php |
| ✅ Done | Human-approved certificates: a human checks each request and issues the agent certificate with the registry key, which stays on the registry owner's own device and never on the web server. Owners see and download their certificates on their dashboard | at1c.com/users/at1c-dashboard.php |
| ✅ Done | Post-quantum receipts: ML-DSA-65 signing, receipt format 2 (signing labels, salted fingerprints, audience) | SDK 3.0.0 |
| ✅ Done | Repository receipts: no human-signed receipt, no merge | SDK 3.1.0 |
| ✅ Done | Receipt format 3: shared receipts carry no free text from the agent, so they cannot hide a message in the agent's wording | SDK 4.0.0 |
| ✅ Done | Audit command: re-checks every old receipt kept in a repository | SDK 4.0.0 |
| ✅ Done | Identity log (part 1): your identity is a log you hold, double-signed with two kinds of post-quantum maths (ML-DSA-65 and SLH-DSA). Add or remove devices, move to a new phone with your paper spare, say no to any risky change within its waiting time, and let trusted people veto a takeover. Witnesses you choose stop anyone showing two versions of it. No registry, coins or wallet | SDK 4.1.0 |
| ✅ Done | Public key published for outside checkers (`did.json`) | at1c.com |
| ✅ Done | Approval modes: set limits once instead of approving every action. *Standing* approvals (one agent, one action, named payees, caps per action, per week and by count, an end date), *everyday* chores and *never* blocks, each a record double-signed with two kinds of post-quantum maths. The gate checks every action and keeps the count itself; anything outside the limits goes back to asking you. The gate's list of everyday actions is signed too, and widening it waits 24 hours | SDK 4.2.0 |
| ✅ Done | Identity log (part 2): a *check-in* to show you are still here; a *guardian* you name who can step in after 14 days of silence, only within limits you wrote; *heirs* you name in order, who can take over after 6 months of silence with your trusted people, then 30 days anyone can stop (each later heir waits 90 days more; a charity can be last); *recovery* by trusted people when the phone and the spare are both lost, which also settles a frozen identity | SDK 4.3.0 |
| ✅ Done | Duress code: a second code that approves exactly like your normal one, while a sealed note quietly tells your trusted people; any one of them can put your identity into protective mode at once (no handover, no standing payments), and only they together, with one of your devices, can end it after 24 hours | SDK 4.4.0 |
| ✅ Done | Your key in a locked room: your approval key lives with a small helper in its own protected account, which your AI agents cannot reach. A 6-digit code opens it each time you say yes, and the computer's security chip counts wrong tries; six words on paper are the way back in an emergency. Agent certificates are signed there too, and every change to AT1C's own code is approved this way | `tools/helper/` |
| Next | The AT1C program for everyone: one icon opens a clean window, each request from an agent gets a clear yes or no, and yes needs your 6-digit code. Computer first; no app store needed | — |
| Next | The life folder, inside the program: beside each thing you hold, choose *pass it on*, *let them see it*, or *let it end with me* | — |
| Next | A solicitor vouches for you once, joining the Real You to your life folder | — |
| Next | Delivering the duress alarm: the sealed note reaches your trusted people, and they can switch on protective mode from their own device | — |
| Next | An enforcing repository gate on a real host, where the agent cannot get round it | — |
| Later | Physical approval act for the highest-risk actions, so a pressed button proves a person (threat T21) | — |
| Later | Alarm thresholds for agent fleets, built on approval modes | — |
| Later | Limits shared across several gates (today each gate keeps its own count) | — |
| Later | Optional time anchors (OpenTimestamps first; chains such as CKB or Algorand as candidates) | — |
| Later | Your phone, as an option: see requests and say no from it. Saying yes stays on your computer for now | — |
| Later | Lifecycle fields in receipts (Chapter 5a): next of kin, dissolution triggers, zombie corp protection. Guardian, heirs and the dead man's switch are already done in the identity log | — |
| Later | Frozen archive verifier for each old receipt format, so old receipts stay checkable for ever, free | — |
| Later | Optional receipt keeping service: safe long-term storage (10 years), paid. Never the only copy: receipts stay yours, and checking is always free | — |
| Later | Agent Manifest (EU AI Act Art. 13/14); IANA well-known URI registration | — |

Stages, not version numbers: the only protocol version is the receipt format (`spec/receipt.md` section 1). "Shipped in" names the SDK release or service where a finished item can be checked.

---

## Compliance Statement

A system is considered AT1C-compliant if:

1. Actions require valid approval or scoped authorisation
2. Approvals produce verifiable cryptographic proof
3. Proofs are verified before execution

Unattributed or unverifiable agent actions are non-compliant with the protocol.

---

*AT1C Protocol Specification · overview revision 1.4 · © 2026 AT1C Protocol Contributors · MIT Licence*
