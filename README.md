# CipherLab

A local-first static encoding workspace. Version 0.1.0 is an initial implementation, not a completed cryptography suite.

## Run
Serve the repository with `python -m http.server 8000` and open http://localhost:8000. No runtime dependencies. HTTPS is required for Web Crypto and clipboard features outside localhost.

## Features
Encode, Decode, Hash, bounded multilevel detection, and text-based pipelines. Dark/light themes, worker cancellation, live transforms, UTF-8 text import/export. XOR uses a supplied text key or hex: prefix and hex ciphertext. HMAC uses SHA-256. UTF-8 represents bytes in hexadecimal. Numeric encodings represent UTF-8 bytes. Detection scores measure printable characters, not probability.

Legacy ciphers, SHA-1 and CRC32 are not modern security mechanisms. No keys are persisted. All transformations are local.

## Tests
Use Node.js 22+ and run `npm test`. GitHub Actions runs the suite on pushes.

## Deployment
Enable GitHub Pages in repository Settings > Pages, select Deploy from a branch, main, /(root). No build required.

## Scope
This initial release does not yet implement all requested algorithms, modern encryption, rich pipeline editing, XOR key search, or comprehensive browser testing.

## Russian alphabet support
Caesar and Atbash operate independently on Latin (26) and Russian (33, including Ё) alphabets. ROT13 and ROT18 use a nonstandard Russian extension: +13 for encode, -13 for decode; ROT18 also rotates digits by five. Standard ROT5 and ROT47 retain their original digit/ASCII domains and preserve Cyrillic. ROT5 RU and ROT47 RU add reversible shifts of 5 and 47 on the Russian alphabet respectively. Other letters, spaces and emoji are preserved by the letter rotations. Older CipherLab versions left Cyrillic unchanged in Caesar, Atbash, ROT13 and ROT18; their Russian outputs are not interchangeable with the new variants. The ASCII menu represents decimal UTF-8 bytes, not strict 7-bit ASCII. Hashes use UTF-8 as before.

## Educational hash search
Hash Demo checks at most 1,554 short strings from up to six distinct Latin or Russian letters (length 1–4). It runs locally in a cancellable worker and compares hashes using existing implementations. It is not a password recovery tool. Auto Detect can suggest possible digest algorithms based on hex length, but cannot establish which algorithm produced a value.
