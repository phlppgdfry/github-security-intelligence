# CodeQL variant-analysis queries

Custom CodeQL queries for **targeted variant analysis** — hunting for copies of a
known, well-defined vulnerability pattern across many repositories at once, instead
of running a broad generic suite over a handful of already-audited projects.

## Why these exist

Running `security-extended` over a few actively-maintained, hardened apps produces
almost nothing but false positives: the high-severity hits are guarded by sound
checks (path containment, argument lists instead of shells, pinned SSRF adapters).
The productive method is the opposite — model **one** sharp, syntactically distinctive
sink and run it over a large corpus, so that the rare project that got it wrong stands
out. That is how most CodeQL-found CVEs in open source are discovered.

## `python/` — Tar Slip (PEP 706 filterless extraction)

Python 3.12 added extraction filters to `tarfile` ([PEP 706]). Extracting an archive
with `extractall()` / `extract()` and **no** `filter=` argument writes member paths
verbatim, so a malicious archive member named `../../etc/cron.d/x` escapes the
destination directory (path traversal / CWE-022).

| Query | Kind | What it finds |
|-------|------|---------------|
| `UnsafeTarExtract.ql` | problem | Every filterless `extractall`/`extract` on a `tarfile` object — the broad net for ranking a corpus. |
| `UntrustedTarExtract.ql` | path-problem | Only extractions whose archive flows from a **remote or user-controlled** source (upload, request, remote fetch) — every hit is a lead. |

The API-graph typing means a `.extractall()` on a non-`tarfile` object (e.g. a zip
helper or an unrelated class) is **not** flagged, and an extraction that passes
`filter="data"` / `filter=tarfile.data_filter` is correctly treated as safe.

## `python/` — Zip Slip (manual extraction only)

Unlike `tarfile`, Python's `zipfile.ZipFile.extractall()` / `extract()` **already
sanitize** member names — they strip `..` components and absolute paths, and write
symlink members as plain files. (Verified empirically: a `../../x` member and a symlink
member both stay inside the destination.) So a query that flagged every
`zipfile.extractall()` would be almost pure false positives, which is the opposite of
what variant analysis is for.

| Query | Kind | What it finds |
|-------|------|---------------|
| `UnsafeZipExtract.ql` | path-problem | **Hand-rolled** extraction only: a member name from `namelist()` / `infolist()` / `ZipInfo.filename` that flows (through `os.path.join()`) into an `open(...)` write, bypassing the safe `extractall()`. That is where real Python Zip Slip lives. |

`extractall()` / `extract()` are deliberately **not** sinks here, so the safe idiom is
never flagged.

## Run it locally

```bash
# one-time: fetch the standard library
codeql pack install

# build a database from a checkout (no build needed for Python)
codeql database create db --language=python --build-mode=none --source-root /path/to/repo

# run both queries
codeql database analyze db \
  codeql/python/UntrustedTarExtract.ql codeql/python/UnsafeTarExtract.ql \
  --format=sarifv2.1.0 --output=results.sarif
```

## Run it at scale (Multi-Repo Variant Analysis)

In VS Code with the **CodeQL** extension, right-click `UntrustedTarExtract.ql` →
*CodeQL: Run Variant Analysis* and pick a repository list (e.g. a 1000-repo "top
Python apps" list). MRVA builds the databases on GitHub's servers and returns ranked
results. This pack's `qlpack.yml` is MRVA-ready.

## Tests

```bash
codeql test run codeql/python/tests
```

Both tests assert the true positive is flagged and the safe, filtered call is not.

[PEP 706]: https://peps.python.org/pep-0706/
