"""Fetch pinned, unmodified FrequencyWords data; verify each Git blob digest."""
import concurrent.futures, hashlib, json, urllib.request
from pathlib import Path
REVISION = "525f9b560de45753a5ea01069454e72e9aa541c6"
ROOT = Path(__file__).resolve().parents[1] / "data" / "dictionaries"
ROOT.mkdir(parents=True, exist_ok=True)
def get(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "CipherLab-dictionary-builder"}), timeout=60).read()
tree = json.loads(get(f"https://api.github.com/repos/hermitdave/FrequencyWords/git/trees/{REVISION}?recursive=1"))["tree"]
files = [entry for entry in tree if entry["path"].startswith("content/2018/") and entry["path"].endswith("_50k.txt")]
def fetch(entry):
    language = entry["path"].split("/")[2]
    content = get(f"https://raw.githubusercontent.com/hermitdave/FrequencyWords/{REVISION}/{entry['path']}")
    assert hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest() == entry["sha"], language
    (ROOT / f"{language}.txt").write_bytes(content)
    return {"language": language, "entries": len(content.splitlines()), "bytes": len(content), "gitBlob": entry["sha"]}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    manifest = sorted(pool.map(fetch, files), key=lambda row: row["language"])
(ROOT / "manifest.json").write_text(json.dumps({"revision": REVISION, "source": "https://github.com/hermitdave/FrequencyWords", "license": "CC-BY-SA-4.0", "languages": manifest}, indent=2) + "\n", encoding="utf-8")
print(f"Downloaded {len(manifest)} lists, {sum(x['entries'] for x in manifest):,} entries, {sum(x['bytes'] for x in manifest):,} bytes")
