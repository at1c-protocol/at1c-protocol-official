# AT1C Protocol

**The Human Authorisation Layer for AI agents**

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![npm](https://img.shields.io/npm/v/@at1c/sdk)](https://www.npmjs.com/package/@at1c/sdk) [![Registry](https://img.shields.io/badge/registry-live-green)](https://registry.at1c.com/health)

**Your AI agent can't act until you sign. Anyone can check the receipt.**

AT1C gives an agent action a signed receipt: proof that a human approved that exact action before it ran.

- **You hold the key.** Your approval key stays with you. No platform signs for you.
- **Exact scope.** Approved for £5 means refused at £500.
- **Single use.** A receipt used twice is refused.
- **Tamper-evident.** Change one detail and the signature fails.
- **Post-quantum.** Receipts are signed with ML-DSA-65 (NIST FIPS 204).

No valid receipt, no action, for everything routed through an AT1C gate.

## Try it

```bash
npx @at1c/sdk setup
```

One command: it makes your key, a pretend agent asks you something, you answer, and you hold your first signed receipt. Nothing is sent anywhere. (Node 20.19 or newer.)

Then, in your own code:

```js
import { AT1C } from '@at1c/sdk' // npm install @at1c/sdk

const at1c = new AT1C({ authority: 'local#me', audience: 'my-project' }) // the names from setup

await at1c.enforce(
  { agentId: 'my-agent', action: 'send_email', resource: 'team@example.com', payload: { text: 'Hi' } },
  (payload) => sendEmail(payload), // runs only if you say yes
)
```

Or clone the repo and run the full test suite (over 400 tests):

```bash
git clone https://github.com/at1c-protocol/at1c-protocol-official.git
cd at1c-protocol-official/packages/sdk
npm install
npm test
```

## More than a yes button

- **Set limits once.** Allow an agent a named job with caps and an end date, and be asked only when something falls outside them.
- **Your identity stays yours.** A log you hold: add or remove devices, and recover with a paper spare or people you trust.
- **For illness and after.** Name a guardian and heirs, with waiting times that anyone entitled can use to say no.
- **A duress code.** It approves like your normal code while a sealed note records an alarm. Delivering that alarm to your trusted people is still to come.
- **Repository receipts.** No human-signed receipt, no merge. This repository uses it.
- **Your key out of the agent's reach.** A small helper in its own account, opened with a 6-digit code (Linux, early version).

[What works today](docs/STATUS.md) gives the full, current list.

## Key Documents

- 📄 **[Whitepaper](docs/whitepaper.md)** — EU AI Act context and sector analysis
- 📜 **[Manifesto](docs/manifesto.md)** — AT1C founding principles: sovereign identity, humans first
- ✅ **[What works today](docs/STATUS.md)** — built, early and coming
- 📐 **[Specification](spec/)** — the source of truth
- 📚 **[All docs](docs/)** — protocol spec, receipts, verification, SDK reference

## Live Registry

```bash
curl https://registry.at1c.com/health
```

## How it works

1. **Request** — an AI agent asks permission to perform a specific action
2. **Approve** — a human explicitly grants or denies it
3. **Proof** — an ML-DSA-65 (FIPS 204) post-quantum signed receipt is generated, binding the user, action, timestamp, and nonce
4. **Verify** — any system independently verifies the receipt before execution — no trust required

Every receipt is single-use (nonce-based replay protection). Approval is scoped to the exact action requested — not transferable to any other action.

## AT1C vs. The Others

The agentic AI space has several overlapping projects. Here is where AT1C differs from the closest ones:

**vs. autonomous agent runtimes (Theseus, etc.)** — those systems remove humans from the loop by design. AT1C keeps a human in the loop by design. These are not competing approaches — they target different buyers. Autonomous runtimes suit DeFi/crypto use cases where fully autonomous execution is the goal. AT1C suits regulated sectors where human oversight is legally required.

**vs. data redaction gateways (TrustLayer, etc.)** — those systems control what data AI sees. AT1C controls what actions AI is permitted to take. A developer could use both without conflict.

**vs. payment authorization protocols (ATXP, etc.)** — those systems authorize agent payments. AT1C authorizes any agent action, with cryptographic proof of human approval, across any domain — not scoped to payments.

The field is converging on a shared framing: treat autonomous agents as instruments acting under a person's authority, with scoped, revocable, auditable chains of responsibility. AT1C implements this today, with a working SDK and live registry.

## Why it matters right now

AI agents now act on people's behalf: they send emails, move money and change records. When something goes wrong, the question is always the same: who approved this, and when?

The EU AI Act's transparency duties (Article 50) have applied since 2 August 2026, and GDPR already holds the organisation that deploys an agent accountable for what it does. An AT1C receipt is a record anyone can check: which human approved which exact action, and when, signed with a key only that human holds.

AT1C does not make a system compliant on its own. It gives you evidence that a human was in the loop.

## Known Limitations & Roadmap

* Agent key custody: ✅ done. Agents generate their own keypairs locally; the registry only ever receives and signs over the public key.
* Verify endpoint: ✅ live at registry.at1c.com over HTTPS, free to use. It checks a receipt's ML-DSA-65 signature, expiry and nonce. It does not yet check that the signing key belongs to a registered agent. The registry signing key is kept off the server and out of this repository.
* Web registration: ✅ live. At at1c.com/users/register-agent.php the browser makes the agent's ML-DSA-65 key and signs the request. A human checks it and issues the certificate on the registry owner's own device (`register-agent.js issue-request`); the owner downloads it from their dashboard. Getting the certificate onto the website is a manual upload for now.
* Quantum resistance: ✅ the SDK signs and verifies receipts with ML-DSA-65 (NIST FIPS 204). Agent certificates are signed with ML-DSA-65 by `did:web:at1c.com#registry-1`.

* Outside review: 🗓 no outside expert has reviewed AT1C yet.
* Same-account use: the simple SDK client runs beside the agent, so it stops mistakes, not a hijacked agent. That needs the key and an enforcing gate out of the agent's reach.
