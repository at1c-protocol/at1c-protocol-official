# AT1C Royalty (practice version)

**Make it once. Be paid for as long as it sells.**

AT1C Royalty is an agreement between whoever made something and whoever sells it: a song, a book, an invention, a performance, a picture. Both sides see how the money is shared before they sign. Every payment leaves a signed record, and both sides can pass their part on, on the same terms.

> **Practice version.** Please do not use it for a real agreement yet. It has not had an outside review, and its formats (all ending in `-draft`) will change without notice.

## What it does

- **One picture before anyone signs:** out of every £100, how much goes to the maker.
- **No account and no server.** Each side signs in their own browser. What is new travels inside a link, encrypted, in the part after `#`, which browsers do not send to the website.
- **One call.** Four spoken words open the invitation, and a 12-digit number confirms that both sides hold the same agreement.
- **It can last.** By default there is no end date, and after the maker it is owed to whoever they leave it to.
- **It follows the work.** Whoever takes over the payer's side signs the original agreement. The old payer still owes it until the maker has accepted the new one.
- **After a death.** The maker may seal a private choice and keep one letter with the will. A claim waits 30 days, and one press by a living maker stops it.

## How it is built

| Part | What it is |
|---|---|
| Agreement ID | SHA-256 over the terms and both public keys |
| Signatures | AT1C receipts (format 3, ML-DSA-65), made and checked by the SDK's own code |
| Record | Separate signed chains: payments, confirmations, and who has held each side |
| Messages and saved copies | AES-256-GCM; words are turned into keys with scrypt (N = 131072) |

Standard parts are used in a design of our own. The number of spoken words, the length of the check number, the message layout and the way two copies are joined are our judgement, and need an outside review.

## Limits

- No money moves through it. The written contract creates the duty to pay; this is the signed evidence of what was agreed and paid.
- The sales figure is the payer's own statement.
- Dates and the 30 days come from each side's own computer clock.
- Without the optional six-word lock, anyone who can use the browser can sign.
- The payer is asked to tell the maker about a claim, and cannot be made to.
- A letter made here is not a will. How long a promise can run, and how it passes on, depends on the contract, the will and local law. General information, not legally reviewed.

## Build and test

    cd packages/sdk && npm ci && cd ../..
    node royalty/build.mjs --check
    node royalty/build.mjs --test
    python3 royalty/test/walk.py        # plays every part in separate browsers; needs Playwright
