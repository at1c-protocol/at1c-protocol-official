# AT1C door (practice version)

**Your choice. Your terms.** One place that belongs to you. Whatever is done in your name waits here for your yes.

> **Practice version.** Please do not use it for anything real yet. It has not had an outside review, and its labels (all ending in `-draft`) will change without notice.

## What it does

1. **Once:** you make your door, and lock it to your device with six digits.
2. **Once for each person:** you give them one short link, and compare one number on a call. After that they are in your circle.
3. **From then on:** either of you can ask the other for a yes. The request says who is asking, why, and what a yes does. Nobody copies a link again.

There is no public list of people. Nobody can reach your door unless you connected with them.

## The sorting station

`at1c-station.php` holds locked parcels until they are collected, then deletes them. Parcels nobody collects go after 30 days.

| It never sees | It can see |
|---|---|
| Names, keys, requests or answers | That a parcel came to a box, and when |
| Who a box belongs to | The internet address it came from, as any web server can |
| How long a message is (every parcel is the same size) | |

A station could delay or lose a parcel. It cannot read, change or invent one. Anyone may run their own: copy the file and the page to any website with PHP 7.4 or later. Parcels are kept in a folder beside the public one, never inside it.

## How it is built

| Part | What it is |
|---|---|
| Your key | ML-DSA-65 (FIPS 204), made on your device |
| Meeting | ML-KEM-768 (FIPS 203) together with the 128-bit secret in the link, through HKDF-SHA-256 |
| Check number | 12 digits from scrypt (N = 131072) over both people's cards |
| Parcels | AES-256-GCM, one key for each direction |
| A yes | An AT1C receipt (format 3) over the exact request and the last link of your own chain |
| Lock on your key | Six digits through scrypt, and a key the browser will not hand over, where it can keep one |

Standard parts are used in a design of our own. The meeting, the length of the number and the parcel layout are our judgement, and need an outside review.

## Limits

- **Six digits are weak against somebody who copies this browser's whole profile.** A locked device is what protects you. Locking to a fingerprint or a security chip comes next.
- Anyone who can use this browser can read what is waiting, but needs the six digits to say yes.
- The door lives in one browser. Clearing it removes the door, and there is no way back yet.
- The connection keys do not change over time: somebody who took them could read later parcels they also managed to intercept.
- Pages on one website share the browser's storage. A real version needs a web address of its own.
- The network address of whoever opens a box is visible to the station, so two boxes opened from one place could be guessed to belong together.
- Times come from each side's own clock.

## Build and test

    cd packages/sdk && npm ci && cd ../..
    node door/build.mjs --check
    node door/build.mjs --test
    python3 door/test/walk.py        # two people and a real station; needs PHP and Playwright
