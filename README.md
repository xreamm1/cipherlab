# CipherLab

A local-first static encoding workspace. Version 0.1.0 is an initial implementation, not a completed cryptography suite.

## Run
Serve the repository with `python -m http.server 8000` and open http://localhost:8000. No runtime dependencies. HTTPS is required for Web Crypto and clipboard features outside localhost.

## Features
Encode, Decode, Hash, bounded mixed-chain detection, and text-based pipelines. Dark/light themes, worker cancellation, live transforms, UTF-8 text import/export. XOR uses a supplied text key or hex: prefix and hex ciphertext. HMAC uses SHA-256. UTF-8 represents bytes in hexadecimal. Numeric encodings represent UTF-8 bytes. Detection scores measure printable characters, not probability.

Legacy ciphers, SHA-1 and CRC32 are not modern security mechanisms. No keys are persisted. All transformations are local.

## Tests
Use Node.js 22+ and run `npm test`. GitHub Actions runs the suite on pushes.

## Deployment
Enable GitHub Pages in repository Settings > Pages, select Deploy from a branch, main, /(root). No build is required to deploy the checked-in files. After source changes, run `npm run build` to regenerate the classic browser bundles; `npm run check` verifies they match the source.

## Scope
This initial release does not yet implement all requested algorithms, modern encryption, rich pipeline editing, XOR key search, or guaranteed recovery of arbitrary unknown keys.

## Russian alphabet support
Caesar and Atbash operate independently on Latin (26) and Russian (33, including Ё) alphabets. ROT13 and ROT18 use a nonstandard Russian extension: +13 for encode, -13 for decode; ROT18 also rotates digits by five. Standard ROT5 and ROT47 retain their original digit/ASCII domains and preserve Cyrillic. ROT5 RU and ROT47 RU add reversible shifts of 5 and 47 on the Russian alphabet respectively. Other letters, spaces and emoji are preserved by the letter rotations. Older CipherLab versions left Cyrillic unchanged in Caesar, Atbash, ROT13 and ROT18; their Russian outputs are not interchangeable with the new variants. The ASCII menu represents decimal UTF-8 bytes, not strict 7-bit ASCII. Hashes use UTF-8 as before.

## Educational hash search
Hash Demo checks at most 1,554 short strings from up to six distinct Latin or Russian letters (length 1–4). It runs locally in a cancellable worker and compares hashes using existing implementations. It is not a password recovery tool. Auto Detect can suggest possible digest algorithms based on hex length, but cannot establish which algorithm produced a value.

## Automatic mixed-chain decoding

Auto Detect explores up to 64 states and 1–24 layers (default 24), prioritizing validated encoding layers over guessed ciphers. It combines supported text decoders with Caesar shifts, Atbash, ROT47, ROT5 single-character XOR and statistical repeated-key UTF-16 XOR. An optional known key supports multi-character XOR within a chain. Mixed Latin/Russian Caesar uses a period of 858; single-alphabet searches use 26 or 33. Intermediate encoded candidates are retained even when they do not resemble natural language. Letter-frequency ranking is heuristic, especially on short text; weak guesses remain candidate cards rather than being presented as a successful decryption.

This is bounded search, not universal cryptanalysis: at most two guessed classical operations per path; classical analysis and supplied-key XOR are limited to 4,096 characters per state. Auto Detect accepts at most 200,000 characters, pipelines at most 12 steps and 2,000,000 characters per result. Hashes cannot be reversed. Statistical UTF-16 XOR analysis uses at least 48 code units, 12 observations per key position, key lengths 2–12, 161 candidate characters per position and a beam of at most 64 candidate keys per length. It accepts at most 2,048 units and is heuristic. Arbitrary unknown XOR keys on short text and modern encryption are not recovered.

Choose an explicit XOR format when automatic detection is ambiguous. UTF-16 and code-point modes use hexadecimal groups; byte modes use UTF-8 bytes. Base64 URL accepts canonical padded or unpadded input. Byte decoding preserves a leading U+FEFF character; file import strips a UTF-8 BOM as a file signature.

## Validation

`npm test` includes all 24 reversible transforms, independent SHA/HMAC comparisons against Node crypto, standard Base32/Base64 vectors, deterministic Unicode cases, complex supplied XOR keys, mixed-chain regression cases, worker integration for both source and classic bundles, and bounded-search checks. GitHub Actions also checks generated bundle synchronization. UI flows should additionally be exercised in a browser after changes.

## Dictionaries and local learning

The optional FrequencyWords dataset contains 2,500,000 entries in 50 language/variant lists, pinned to an upstream revision and verified against Git blob hashes. Default scoring loads only RU and EN (about 1.6 MB); selecting all loads about 36 MB. These are word-frequency lists, not an exhaustive catalog of languages or current slang. Program code and dataset have separate licenses; see `data/dictionaries/NOTICE.md` and `CC-BY-SA-4.0.txt`. User-requested slang entries are added separately. The optional lists rank candidate plaintext; they do not prove a key or extend the supported cipher alphabets.

When local learning is enabled, selecting a result updates bounded word and method counters in browser localStorage (at most 1,000 words and 50 methods). These preferences affect later ranking. Full messages, ciphertext and keys are not stored as training records; individual words from selected text are stored. No data is sent to a remote training service. The UI offers an off switch and a reset button. Incorrect choices can teach incorrect preferences. This is a local ranking adjustment, not neural-network training or guaranteed key recovery.

Deep structural chains can be decoded across up to 24 layers while retaining the 64-state work limit. If decoding ends at grouped XOR ciphertext without a key, the intermediate ciphertext and the removed layers are shown explicitly instead of claiming plaintext recovery.

## Programming-language identification

Auto Detect preserves source code when several syntax markers identify a language. Rust, Python, JavaScript, TypeScript, Go, C, C++, C#, Java, PHP, SQL, HTML, CSS, Bash and JSON are recognized heuristically. The result label updates after processing, decoding a chain or selecting another candidate. Ambiguous fragments remain unidentified; this is not a compiler or a guarantee of syntactic validity.
