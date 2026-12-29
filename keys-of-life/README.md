# AT1C Keys of Life

**Your instructions. Your authority. Your continuity.**

AT1C Keys of Life records whom you nominate, what you own, and how your affairs and AI agents are to be managed during incapacity and after death. You sign it with your own post-quantum key, seal it, and hold it yourself.

- **Certainty.** The people you choose know whom to call, what to pay and what you decided, from the first hour.
- **Authority.** Every signed copy carries an AT1C receipt: verifiable evidence of your consent.
- **Sovereignty.** Encrypted on your device and held by you. Free and open source, with no account and no platform.

## Start

Download [`Keys-of-Life.html`](Keys-of-Life.html) and open it in a browser. There is nothing to install, and it makes no network connections. Seven guided steps lead to one signed, sealed file.

## Legal standing

Electronic signatures are recognised in law in the United Kingdom, the European Union, the United States, Canada and most countries worldwide. A United Nations survey in 2020 found e-transaction laws in [81% of countries](https://unctad.org/news/data-and-privacy-unprotected-one-third-countries-despite-progress). In the United Kingdom they are admissible as evidence under [section 7 of the Electronic Communications Act 2000](https://www.legislation.gov.uk/ukpga/2000/7/section/7), and the Law Commission has [confirmed](https://lawcom.gov.uk/document/electronic-execution-of-documents) for England and Wales that they can execute documents, including deeds, where formalities such as witnessing are met.

Keys of Life is the consent and evidence layer beside your will, power of attorney or trust. The instrument creates the obligation; the receipt creates the evidence. As jurisdictions adopt electronic wills, Keys of Life is designed to develop with them.

## Two parts, sealed separately

| Part | Contains | Opened by |
|---|---|---|
| **During incapacity** | Emergency information, essential payments, agents to continue or suspend | The representative, with the Continuity Phrase |
| **After death** | Assets, beneficiaries, new owners of agents, location of the will | The executor and the custodian together, each with their own phrase |

Beneficiaries stay confidential during your lifetime. No one role can open the second part, and neither can the representative together with either of the others.

| Role | Holds |
|---|---|
| **You** | Signing Phrase: opens, amends and signs everything |
| **Representative** | Emergency Information Card, sealed file, Continuity Phrase |
| **Executor** | Executor's Phrase |
| **Custodian**, such as a solicitor | Sealed file, Record of Execution, Custodian's Phrase |

The custodian releases their phrase on sight of a death certificate, or a court declaration of presumed death where a person has been missing. In Northern Ireland, and in England and Wales, an application may be made once a person is thought to have died or has not been known to be alive for at least seven years ([2009 Act](https://www.legislation.gov.uk/nia/2009/6/crossheading/declarations-of-presumed-death), [2013 Act](https://www.legislation.gov.uk/ukpga/2013/13)). Other countries set their own periods.

A Reserve Envelope, holding second copies of the Executor's and Custodian's Phrases, is lodged with someone who holds neither the file nor another role. It protects against the loss of either phrase.

## AI agents

An agent is anything that acts on a person's behalf, whatever a provider or a jurisdiction calls it. For each one the record holds its purpose, where it runs, its registration, its limits and its status, and then:

- **During incapacity:** continue or suspend.
- **After death, if owned personally:** transfer to a named new owner, or terminate. A new owner approves under their own key and sets new limits.
- **After death, if held through a business:** the agent stays with the business. The person's share passes to one named person, and their role in approving the agent's work to another, or the same.

The law on inheriting AI agents is still developing, and a provider's terms or a shareholder agreement may apply.

## Evidence of execution

1. **Signature.** An AT1C receipt (format 3, ML-DSA-65, FIPS 204) made by the same code as the [`@at1c/sdk`](../packages/sdk) approver. It names the exact encrypted record, and the SDK can verify it independently.
2. **Document fingerprint.** Forty digits covering the encrypted record, the signing key and the receipt. Any alteration gives a different fingerprint.
3. **Record of Execution.** A one-page paper record bearing the fingerprint and your handwritten signature. It links the key to you. The custodian's dated signature is independent evidence that the record existed by that date.

To verify a file from someone else, open a clean `Keys-of-Life.html` and choose **Open or verify a saved file**. Only the data is read from the file; nothing in it is run.

## Security design

| Element | Construction |
|---|---|
| Phrases | Six words each, chosen at random by the device from 7,772 (about 77 bits) |
| Phrase to key | scrypt, N=131072, r=8, p=1, 16-byte random salt |
| Contents | AES-256-GCM, each part under its own random 256-bit key, padded to multiples of 4,096 bytes, new nonce for every copy |
| Key slots | Signing: both part keys and the signing seed. Continuity: the incapacity key alone. Executor's and Custodian's words together (twelve): both part keys |
| Key commitment | SHA-256 mark of each part key, checked on opening |
| Home key | ML-DSA-65 and SLH-DSA-SHA2-192s, from the signing seed by HKDF-SHA-256 (label `AT1C/home-key/v1`, 104 bytes) |
| Owner's private part | AES-256-GCM, key from the signing seed by HKDF-SHA-256 (label `AT1C/keys-own/v1`). Holds the card in [`spec/key-card.md`](../spec/key-card.md) that links this record's key to the home key |
| Fingerprint | SHA-256 over the canonical document (RFC 8785), then scrypt, last 40 decimal digits (about 133 bits) |

The algorithms are established standards. The way they are combined here is AT1C's own design.

**Properties to be aware of**

- "Signature valid" means the file is unaltered since that key signed it. The Record of Execution is what establishes whose key it is, so compare the fingerprint.
- The signing time comes from the signer's device. The custodian's date is the independent one.
- Confirming a death is a human decision. It rests with the custodian, as it does with a will today.
- If the executor and custodian act together, or the Reserve Envelope is opened by someone who also has the file, the second part can be read early. Choose independent people.
- Earlier copies continue to open with the same phrases. The highest copy number is current.
- **Home key.** It belongs to the owner and is reached only through the Signing Phrase. Any copy of the file with that phrase brings it back. Nobody can replace it if every copy, or the phrase, is lost. Someone examining the file can see that a sealed private part exists, not what it holds. Anyone who obtained the signing seed would also have the home key.
- Files made before 29 December 2026 gain a home key the next time they are signed. Their phrases do not change.
- A phrase that is lost cannot be reissued by anyone.
- Protection depends on a genuine copy of this page and a device free of malware.
- Payments, agent transfers and notifications are carried out by your representatives. Automating them is on the roadmap.

## Status

Early release, tested in Chrome. Not yet independently audited, and not reviewed by a legal professional. Contributions and review are welcome.

## Earlier name

This was first released on 23 December 2026 as *AT1C Deed of Life*. Files made under that name still open here.

## Build and test

```bash
cd packages/sdk && npm ci && npm run build && cd ../..
node keys-of-life/build.mjs --check     # confirms the page is exactly what the source produces
python3 keys-of-life/test/walk.py       # full journey, forgery attempts, SDK and Python cross-checks
```

## Legal notice

AT1C Keys of Life is a record of your instructions and consent. It supports a will, power of attorney or trust, and those instruments take precedence. It does not transfer property or create an interest in it. Requirements differ between jurisdictions. Guidance shown is general information, not legal advice.
