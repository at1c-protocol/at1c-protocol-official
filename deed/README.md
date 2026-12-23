# AT1C Deed of Life

**Early version.** Try it with made-up details. A solicitor has not reviewed it yet, and it has only been tested in Chrome, plus one full walk by a person on Linux.

Seven short steps. You fill in the blanks: who to call, who steps in if you are ill, who looks after everything after you die, which bills matter, what you leave and where it is, what happens to your AI agents, and where your legal papers are. At the end you lock it and save it as one file.

**To use it:** download [`Deed-of-Life.html`](Deed-of-Life.html) and open it in a browser. Nothing to install. The page is built to make no internet connections.

## What it is not

It is not a will, and it is not a legal deed. It gives nothing away and gives nobody legal power. The signed paper creates the legal duty. This helps people find that paper, and tells them what you want.

## Who holds what

| Who | What they hold |
|---|---|
| The person who steps in if you are ill | A short card, by hand or printed, and the locked file |
| Somebody outside your home, such as a solicitor | A spare locked file, without the words |
| The person who looks after everything after you die | The six words, in a sealed envelope |
| You | Your own copy of both, kept apart |

Reading it takes both the file and the words.

## How it is locked

- Six words picked at random by the computer from a list of 7,772 (about 77 bits). People never choose their own.
- The words become a key with scrypt (N=131072, r=8, p=1) and a random 16-byte salt.
- The contents are padded to a multiple of 4,096 bytes and locked with AES-256-GCM, with a new random nonce at every save.
- This is the same recipe as AT1C's locked key file (`spec/key-file.md`). The recipe is standard. How this page uses it is our own work and has had no outside review.

## What it does not do yet

- **It is not signed.** There is no receipt showing who wrote it or when. The date shown is the computer's own clock.
- **Both parts open everything.** Whoever has the file and the words can read all of it, at any time.
- **Old copies still open** with the same words.
- **A swapped file could steal the words.** The page cannot prove that it is the real one. Get it from here, and keep your copies with people you trust.
- **It cannot protect you from a computer that is already infected** while you type.
- AT1C does not pay bills, hand over agents or tell anyone that something has happened. Those parts of the page are wishes for people to carry out.
- If the words are lost, nobody can open it.

## Building it yourself

`node deed/build.mjs --check` says whether the file here is exactly what the source makes. The steps are at the top of `build.mjs`.
