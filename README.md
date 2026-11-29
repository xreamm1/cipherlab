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
