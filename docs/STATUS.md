# AT1C: what works today, and what's coming

Last updated: 31 December 2026.

AT1C is a human-signed, single-use, scope-bound approval receipt that a gate checks before an AI agent's action runs. No receipt, no action. Any blockchain is optional.

## What works today

**For developers, in the SDK (`@at1c/sdk` 4.6 on npm):**

- **Receipts** (`spec/receipt.md`, format 3): post-quantum signatures (ML-DSA-65, FIPS 204) with their own signing label, a salted payload fingerprint, a named audience, single use, and a short life. A "no" is a signed receipt too. A receipt you share carries no free text from the agent, so it cannot hide a message.
- **The Gate**: checks every receipt before anything runs, keeps its own record of used receipts so none can be used twice, and refuses if anything is missing or changed.
- **Approval modes** (`spec/approval-modes.md`, 4.2): set limits once instead of approving every action. *Standing* approvals (one agent, one action, named payees, caps per payment, per week and by count, an end date), *everyday* chores and *never* blocks. Each is signed twice, with ML-DSA-65 and SLH-DSA. Anything outside the limits goes back to asking you.
- **Identity log** (`spec/identity-log.md`, 4.1 and 4.3): your identity is a log of signed changes that you hold, with no registry, coins or wallet. Every entry is signed twice, with two kinds of post-quantum maths. Add or remove devices, recover with a paper spare or with people you trust, and say no to any risky change while it waits. Witnesses you choose stop anyone showing two versions of it.
- **Guardian and heirs** (4.3): a *guardian* you name can step in during illness, only within limits you wrote, and steps back the moment you sign anything. *Heirs* you name in order can take over after a long silence, with your trusted people, then a 30-day wait anyone can stop. A charity can be last in line.
- **One command for your agent's code** (4.6): `npx @at1c/sdk merge <branch>` shows the files, takes your yes, and merges with a signed receipt. It records your yes; on one computer account it cannot stop a merge by hand.
- **Repository receipts** (`spec/repo-receipts.md`): "no human-signed receipt, no merge", for any git host. An audit command re-checks every receipt kept in a repository.
- **Agent registration on the web, approved by a human** (`spec/agent-certificate.md` section 7): your browser makes the agent's key and signs the request; a human checks it and issues the certificate on a separate device. No registry key on the web server.
- Conformance test data, checked by independent Python and OpenSSL tools.

**In the repository, not yet on npm (Linux; not reviewed by an outside expert, so start with a practice key):**

- **One home key, and a card for each use** (`spec/key-card.md`): a separate key for Royalty, for Keys of Life and for approving agents, each linked privately to one home key that is yours alone. Keys of Life now makes the home key; Royalty and agent approval come next.
- **AT1C questions, practice version** (`door/`): somebody asks you a question in a link, and you say yes or no with nothing to sign up for. What matters, such as money, waits until you have checked each other on a call. For trying out only; its formats will change.
- **AT1C Royalty, practice version** (`royalty/`): an agreement between a maker and a seller that both sign in their own browser, with a signed record of every payment. Both sides can pass their part on, on the same terms. For trying out only; its formats will change.
- **The locked key file** (`spec/key-file.md`): your key locked with six random words. Type them once when you start; after that, only a 6-digit code.
- **The helper** (`tools/helper/`): a small program with its own account on the computer. It holds the key, so agents and other programs cannot read it. It signs only after you type your code. With the computer's security chip set up, that code alone opens the key after a restart, and the six words can stay on paper.
- **The AT1C window** (`tools/helper/window.cjs`): click the icon, read the request, then press No, or type your 6-digit code to say yes. The part that shows the page is a separate program that never holds your key. Today it shows repository merges; other kinds of request come next.

**Free second opinion:** anyone can ask `registry.at1c.com` whether a receipt is valid. It checks; it never stores, and nothing depends on it.

**No device permission needed.** No gate may require device approval from Apple, Google or anyone else (`spec/gate.md` section 8). Any computer or operating system can take part.

## Protection that grows with you

The Gate stays the same at every level.

1. **Level 1, same account: available now.** The approver runs where the agent runs. It stops mistakes and bugs.
2. **Level 2, separate account: early version built** (the helper and its window). Agents cannot reach the signing key.
3. **Level 3, separate device: coming.**

## Coming next

The full list is the Roadmap in `docs/protocol.md` (Chapter 12).

- The AT1C program for everyone: more kinds of request in the window, a simpler set-up, and a plain protected screen for big decisions.
- The life folder: what you leave, where it is, and who it is for.
- Proof of time for higher-risk actions (Rule 4, planned).
- Limits shared across several gates.
- A phone that can see requests and say no.

## Good to know

- **This repository is protected by its own gate.** Every change to `main` since 1 December 2026 carries a human-signed receipt in `.at1c/receipts/`, and the audit re-checks them all.
- **At level 1 the Gate protects against mistakes, not a hijacked agent.** That needs the gate and the key out of the agent's reach (`spec/gate.md` sections 3 and 6).
- Nothing here has been reviewed by an outside expert yet.
- `spec/` is the source of truth. If another document disagrees with it, `spec/` wins.

## Run the checks

- SDK tests: `cd packages/sdk && npm test`
- Type check: `cd packages/sdk && npx tsc --noEmit -p tsconfig.sdk.json`
