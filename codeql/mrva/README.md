# Scaling the hunt: Multi-Repo Variant Analysis (MRVA)

The queries in `../python/` are the capability. MRVA is how you point them at a
large population of repositories at once so the rare project that got it wrong
surfaces. This is the step that turns a tested query into a CVE.

## 1. Build a bigger corpus (GitHub code search)

`python-archive-apps.txt` is the 19-repo seed set from the first (local) run. Before a
real MRVA, widen it to a few hundred Python projects that extract an **untrusted**
archive. Good code-search seeds (run each at https://github.com/search, type = Code,
language = Python):

```
extractall  request.files        # uploaded archive -> extract
extractall  UploadFile           # FastAPI upload -> extract
tarfile.open  urlretrieve        # downloaded archive -> extract
tarfile.open  requests.get       # downloaded archive -> extract
namelist    os.path.join  open   # hand-rolled zip extraction (Zip Slip query)
```

Keep the targets honest: **exclude** repos named `*-poc`, `*ctf*`, `vuln*`,
`*-challenge`, and anything whose README advertises a known CVE. The point is to find a
project that got it wrong by accident, not to re-confirm a demo.

Append the `owner/repo` lines to `python-archive-apps.txt` (or a copy).

## 2. Run MRVA in VS Code

> **Click-by-click walkthrough:** see [`VSCODE-MRVA.md`](VSCODE-MRVA.md) for the full
> first-time setup (extension, controller repo, repo list, run, export). Short version:

1. Install the **CodeQL** extension and clone this repo so the extension sees
   `codeql/python/qlpack.yml` (it is already MRVA-ready — `library: false`, pinned deps).
2. Create a variant-analysis repository list from `python-archive-apps.txt`
   (Command Palette → *CodeQL: Add Variant Analysis Repositories*), or pick a built-in
   list such as the top-N Python repositories.
3. Right-click **`UntrustedTarExtract.ql`** → *CodeQL: Run Variant Analysis*. MRVA builds
   each database on GitHub's servers and returns ranked results. Start with the taint
   query (`UntrustedTarExtract` / `UnsafeZipExtract`), then `UnsafeTarExtract` as the
   broad net for ranking.

## 3. Or run it locally (no server, no VS Code)

The same thing by hand — clone shallow, build a no-build Python DB, analyze, discard:

```bash
while read -r repo; do
  [ -z "$repo" ] && continue; case "$repo" in \#*) continue;; esac
  git clone --depth 1 "https://github.com/$repo" /tmp/mrva/src 2>/dev/null || continue
  codeql database create /tmp/mrva/db --language=python --build-mode=none \
    --source-root /tmp/mrva/src --overwrite 2>/dev/null
  codeql database analyze /tmp/mrva/db \
    ../python/UntrustedTarExtract.ql ../python/UnsafeZipExtract.ql ../python/UnsafeTarExtract.ql \
    --format=sarifv2.1.0 --output="/tmp/mrva/$(echo "$repo" | tr / _).sarif" 2>/dev/null
  rm -rf /tmp/mrva/src /tmp/mrva/db
done < python-archive-apps.txt
```

## 4. Every hit is a lead, not a finding

A SARIF result is the start of the work, not the end. Before anything is reported:
read the actual source, confirm the archive really is attacker-controlled and the
extraction really is unguarded (no `is_within_directory` loop, no `filter="data"`),
confirm it is not already fixed or in a pending advisory, then disclose through the
project's security policy — never a weaponized exploit. See
`../../docs/codeql-variant-analysis.md`.
