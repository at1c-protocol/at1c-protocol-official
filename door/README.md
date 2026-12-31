# AT1C questions (practice version)

**Could somebody say yes in your name?** A voice can be copied, and so can a signature. Here people ask you, you answer, and it shows who really said yes.

> **Practice version.** Please do not use it for anything real yet. It has not had an outside review, and its labels (all ending in `-draft`) will change without notice.

## What it does

1. **Somebody sends you a question in a link.** You open it and say yes or no. There is no sign-up, phone number, card or code.
2. **If you like it, you keep it.** Then either of you can ask the other, and nobody copies a link again.
3. **Before anything that matters, you check each other.** On a call, you both look at four pictures. If they are the same, nobody is pretending. You do this once with each person, and lock your yes with a 6-digit code.

| | Small things | What matters: money, agreements, private things |
|---|---|---|
| Who you are | Whoever opened the link | Checked on a call |
| Code | Not needed, unless you want it every time | Always |
| Signed with | Your everyday key | A second key, locked by your code |

The page notices words that usually mean money, an agreement or a secret, and either person can mark a question themselves. That is a help, not a guarantee.

## The sorting station

`at1c-station.php` holds locked parcels until they are collected, then deletes them. Parcels nobody collects go after 30 days.

| It never sees | It can see |
|---|---|
| Names, keys, questions or answers | That a parcel came to a box, and when |
| Who a box belongs to | The internet address it came from, as any web server can |
| How long a message is (every parcel is the same size) | |

A station could delay or lose a parcel. It cannot read, change or invent one. Anyone may run their own: copy `ask.html` and `at1c-station.php` to any website with PHP 7.4 or later. Parcels are kept in a folder beside the public one, never inside it.

## How it is built

| Part | What it is |
|---|---|
| Your keys | Two ML-DSA-65 keys (FIPS 204), made on your device: one for every day, one for what matters |
| The link | 128 random bits, with ML-KEM-768 (FIPS 203) and HKDF-SHA-256 |
| The four pictures | 24 bits over both people's keys and a random part from each. Each side commits to its part first, as in ZRTP and Matrix, so somebody in between gets one blind guess in 16,777,216 for each check |
| Parcels | AES-256-GCM, one key for each direction |
| A yes | An AT1C receipt (format 3) over the exact question and the last link of your own chain |
| Lock on the second key | Six digits through scrypt, and a key the browser will not hand over, where it can keep one |

Standard parts are used in a design of our own. The meeting, the four pictures and the parcel layout are our judgement, and need an outside review.

## Limits

- **Until you check, a yes proves only that whoever opened the link said yes.** The page says so. Somebody who can read the message the link travels in could answer first.
- Anyone who can use this browser can read what is waiting and answer small questions.
- Six digits are weak against somebody who copies this browser's whole profile. A locked device is what protects you.
- Where a browser cannot keep a key of its own (some private windows), the everyday key is stored without a lock.
- Everything lives in one browser. Clearing it removes everything, and there is no way back yet.
- The connection keys do not change over time: somebody who took them could read later parcels they also managed to intercept.
- Pages on one website share the browser's storage. A real version needs a web address of its own.
- Two boxes opened from one internet address could be guessed to belong together.
- Times come from each side's own clock.

## Build and test

    cd packages/sdk && npm ci && cd ../..
    node door/build.mjs --check
    node door/build.mjs --test
    python3 door/test/walk.py        # four people and a real station; needs PHP and Playwright
