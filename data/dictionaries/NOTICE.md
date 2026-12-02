# Dictionary data attribution

These 50 unmodified word-frequency lists (2,500,000 entries) come from [FrequencyWords by Hermit Dave](https://github.com/hermitdave/FrequencyWords), revision `525f9b560de45753a5ea01069454e72e9aa541c6`, `content/2018/<language>/<language>_50k.txt`. They are based on [OpenSubtitles 2018 / OPUS](https://opus.nlpl.eu/OpenSubtitles-v2018.php).

The dataset is licensed under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/). The upstream README distinguishes the MIT license for program code from CC BY-SA 4.0 for content. Dataset rights are separate from CipherLab program code. No upstream list was edited. Git blob hashes and entry counts are recorded in manifest.json. See CC-BY-SA-4.0.txt for the license text.

The three user-requested slang entries (фембой, томбой, хз) are separate additions in the scoring code. The lists are not exhaustive dictionaries and can contain names, spelling variants, noise and older slang. Language variants count as separate lists. They improve candidate ranking, not cryptographic certainty.

Only selected dictionaries are loaded from this site's own static files. Selecting all lists downloads approximately 36 MB; no input text or keys are uploaded. Reproduce downloads with `python scripts/fetch-dictionaries.py` (standard library only, pinned revision and Git blob verification).
