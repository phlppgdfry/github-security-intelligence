# Targeted CodeQL variant analysis

This is the method `ghsi` uses to hunt for **new** vulnerabilities in open source — the
kind that, reported through coordinated disclosure, earn a CVE and a place on the
[GitHub Security Lab CodeQL Wall of Fame](https://securitylab.github.com/).

## What did not work

Two earlier hunts ran the stock `security-extended` suite over ~18 actively-maintained
self-hosted apps. Result: **zero** reportable findings. Every high-severity hit was a
false positive against a sound guard — `resolve()` + `relative_to()` path containment,
`subprocess` argument lists (`shell=False`), SSRF adapters pinned against DNS rebinding.
A broad suite over hardened, already-audited code is almost all noise.

## What works

Pick **one** vulnerability pattern that is:

1. **Syntactically distinctive** — so the query has a low false-positive rate.
2. **Currently under-migrated** — a recently-changed safe default means a large
   population of repositories still uses the old, unsafe form.
3. **Expressible as a clean sink** — ideally with a taint path from an untrusted source,
   so that each hit is a genuine lead rather than something to triage by hand.

Then run it across a **large corpus** (hundreds to a thousand repos) via Multi-Repo
Variant Analysis, so the rare project that got it wrong surfaces.

## Worked example: Tar Slip after PEP 706

Python 3.12 (PEP 706) added extraction filters to `tarfile`. Extracting an untrusted
archive **without** `filter="data"` is a path traversal (CWE-022). A vast number of
projects have not migrated, so this is a textbook variant-analysis target.

- `codeql/python/UnsafeTarExtract.ql` — the broad net: every filterless extraction.
- `codeql/python/UntrustedTarExtract.ql` — the sniper: only extractions reachable from a
  remote/user-controlled source. Every hit is a candidate vulnerability.

### Why there is no equivalent `zipfile.extractall` query

The obvious "do the same for zip" instinct is wrong, and checking it is the method
working as intended. Python's `zipfile.ZipFile.extractall()` / `extract()` **already
sanitize** member names — they strip `..` and absolute paths and write symlink members
as plain files (verified: a `../../marker` member and a unix-symlink member both stay
inside the destination on 3.15). A query that flagged every `zipfile.extractall()` would
therefore be almost all false positives — exactly the noise this method exists to avoid.

The real Python Zip Slip lives in **hand-rolled extraction** that bypasses that
sanitization: reading `namelist()` / `ZipInfo.filename` and building the destination path
by hand (`open(os.path.join(dest, name), "wb")`). `UnsafeZipExtract.ql` targets precisely
that pattern and treats `extractall()` as safe. Lesson: confirm the "safe default"
actually is unsafe before you build a corpus-wide query around it.

Corpus selection uses GitHub code search to find Python projects that extract an
**uploaded or downloaded** archive (co-locating `extractall` with `request.files`,
`UploadFile`, `requests.get`, `urlretrieve`). CTF challenges, deliberately-vulnerable
demos and known-CVE PoC repos are excluded.

## Disclosure discipline

A hit is a **lead**, not a conclusion. Before anything is reported:

1. Confirm the data flow is real (the archive really is attacker-controlled, the
   extraction really is filterless, no out-of-band validation guards it).
2. Confirm it is not already fixed on the default branch or in a pending advisory.
3. Report through the project's security policy or GitHub's coordinated disclosure —
   never publish a weaponised exploit.

Only proven, exploitable issues get reported. This mirrors the advisory-database
contribution rule: submit evidence, not guesses.
