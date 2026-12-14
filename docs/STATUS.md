# AT1C: what works today, and what's coming

Last updated: 14 December 2026.

AT1C is a human-signed, single-use, scope-bound approval receipt that a gate checks before an AI agent's action runs. No receipt, no action. Any blockchain is optional.

## What works today

- **Receipt format 3** (`spec/receipt.md`): post-quantum signatures (ML-DSA-65, FIPS 204) with their own signing label, a salted payload fingerprint, a named audience, single use, and expiry within 24 hours. Denials are signed receipts too. New in format 3: a receipt you share carries no free text from the agent, so it cannot smuggle a hidden message in the agent's wording; the agent's description stays in the private attachment. Older format 2 receipts are still checked by the audit.
- **The SDK, `@at1c/sdk` 4.4** (`packages/sdk`): an Approver that signs, a Gate that verifies before anything runs, a durable single-use store that fails closed, and agent certificates. Tests, plus conformance vectors (`spec/test-vectors/`) checked against an independent Python reference (`tools/at1c_ref.py`).
- **No device permission needed.** Acceptance depends only on the receipt and the keys the verifier chose to trust. No gate may require device attestation from Apple, Google or anyone else (`spec/gate.md` section 8). Any phone, laptop or operating system can take part.
- **A public second opinion**: anyone can ask `registry.at1c.com` whether a receipt is valid. It checks; it never stores, and nothing depends on it.
- **Repository receipts** (`spec/repo-receipts.md`, SDK 3.1): "no human-signed receipt, no merge", for any git host. The human approves a readable list of the exact finished files; the merge gate lands them only if they match, fast-forward only.
- **Identity log, part 1** (`spec/identity-log.md`, SDK 4.1): your identity is a log of signed changes that you hold, with no registry, coins or wallet. Every entry is signed twice, with ML-DSA-65 and SLH-DSA, so one broken kind of maths cannot break it. Add or remove devices, move to a new phone with your paper spare, and say no to any risky change while it waits. Trusted people can veto a takeover. Witnesses you choose stop anyone showing two different versions. Approval receipts can name a device of your identity; the checker reads which devices count from the log.
- **Identity log, part 2** (`spec/identity-log.md` section 11, SDK 4.3): for illness, death and losing everything. A *check-in* shows you are still here (anything you sign does). A *guardian* you name can step in after 14 days of silence, with your trusted people, then a 7-day wait anyone can stop; they can only block things, or use standing approvals inside limits you wrote, and one-off approvals of everyday actions. The moment you sign anything, they are out. *Heirs* you name in order can take over after 6 months of silence, with your trusted people (and a solicitor, if you ask for one), then 30 days anyone can stop; each later heir waits 90 days more, so nobody has to prove an earlier heir died. An heir can be another AT1C identity, whose own heirs can follow on ("pass down the line"), or a single key such as a charity's. *Recovery*: your trusted people can give you new devices when the phone and the spare are both lost, and settle a frozen identity. Silence and waits run on your witnesses' clock, never the claimant's.
- **New: the duress code** (`spec/identity-log.md` section 12, SDK 4.4): if someone forces you to approve, use your second code. It approves exactly like your normal one, so nothing looks different, but a sealed note quietly tells your trusted people. (Every decision sends a note of the same size, so nobody watching can tell.) Any one of them can then put your identity into *protective mode* at once: no new devices, no takeover, no changes to heirs or rules, and no standing or everyday approvals running; one-off approvals still work, so you are not put at more risk in the moment. Getting out needs your trusted people together and one of your devices, after 24 hours. The code-entry screen comes with phone approval; no witness service carries the notes yet (a simple file mailbox is included).
- **Approval modes** (`spec/approval-modes.md`, SDK 4.2): set limits once instead of approving every action. *Standing* approvals (one agent, one action, named payees, caps per payment, per week and by count, an end date), *everyday* chores and *never* blocks. Each is a record signed twice, with ML-DSA-65 and SLH-DSA. The gate checks every action against it and keeps the count itself; anything outside the limits goes back to asking you, with the reason. A *never* beats a one-off approval. The gate's list of everyday actions is signed too: tightening it is immediate, widening it waits 24 hours. Today the count is kept per gate.
- **The audit command** re-checks every old receipt kept in a repository, and flags any key or receipt revoked since (`tools/audit-receipts.mjs`; in the SDK from 4.0.0). It checks old format 2 receipts and new format 3 receipts, each by its own rules.
- **New: agent registration on the web, approved by a human** (`spec/agent-certificate.md` section 7). At at1c.com/users/register-agent.php your browser makes the agent's ML-DSA-65 key (the private key never leaves your device) and signs the request, proving it holds the key. A human checks each request and issues the certificate with the registry key, which stays on the registry owner's own device and never on the web server. You see and download your certificates on your dashboard.

## Protection that grows with you

AT1C is built as a ladder. The Gate stays the same at every level.

1. **Level 1, dev mode: available now.** The Approver runs in the same OS account as the agent. It stops mistakes and bugs: nothing runs through the Gate without a receipt signed for that exact action and payload.
2. **Level 2, separate OS account: coming.** The Approver moves to its own account, so the agent cannot reach the signing key.
3. **Level 3, separate device: coming.** The Approver moves to a device of the user's choice.

## Coming next

The full list is the Roadmap in `docs/protocol.md` (Chapter 12).

- The enforcing gate on its own machine (a Raspberry Pi), so the agent and the gate no longer share a computer.
- Getting a new certificate onto the website without a manual upload.
- Proof of time for higher-risk actions (Rule 4, planned).
- Limits shared across several gates.
- A tool to sign approval-mode records from the laptop, and the first real gate to use them.
- Phone approval and end-user onboarding, with the key unlocked by the phone's face or fingerprint.

## Good to know

- **First enforcing set-up (1 Dec 2026):** on the maintainer's laptop, the AI agent runs as its own OS user with no keys and no GitHub token, and can only hand work to an inbox. Changes reach `main` only through the merge gate, with a receipt signed by the human (`tools/gate-merge.mjs`). It rests on the operating system keeping users apart; a separate machine (a Raspberry Pi) is next.
- **This repository is protected by an enforcing gate:** every change to `main` since 1 Dec 2026 carries a human-signed receipt, and the audit re-checks them all.
- **The SDK's own Gate is advisory when it runs in the same process as the agent:** it protects actions routed through it. Protection against a hijacked agent needs an enforcing set-up (like the one above) together with level 2 or 3 (`spec/gate.md` sections 3 and 6). At level 1, it protects against mistakes, not a hijacked agent.
- `spec/` is the source of truth. If another document disagrees with it, `spec/` wins. Some older documents in `docs/` still describe earlier formats and are being brought up to date.

## Run the checks

- SDK tests: `cd packages/sdk && npm test`
- Type check: `cd packages/sdk && npx tsc --noEmit -p tsconfig.sdk.json`
