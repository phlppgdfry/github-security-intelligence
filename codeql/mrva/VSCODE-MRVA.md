# GitHub-hosted MRVA in VS Code — click-by-click

Multi-Repo Variant Analysis (MRVA) builds a CodeQL database for **every repo in a
list on GitHub's servers** and runs a query across all of them, returning ranked
results into VS Code. The heavy compute runs remotely (GitHub Actions) — your Mac only
runs the editor and downloads small result files.

You do this once; afterwards re-running over a new list is three clicks.

## 0. What you need
- **VS Code** (you have it).
- A **GitHub account** (you're `phlppgdfry`) — the extension signs you in.
- ~10 minutes for first-time setup; seconds per run after that.

## 1. Install the CodeQL extension
1. VS Code → Extensions (`⇧⌘X`).
2. Search **"CodeQL"**, publisher **GitHub** (id `GitHub.vscode-codeql`). Install.
3. A new **CodeQL** icon appears in the left Activity Bar.

## 2. Create a controller repository (one-time)
MRVA orchestrates the remote runs through an empty repo you own ("controller repo").
In a terminal:
```bash
gh repo create phlppgdfry/codeql-mrva-controller --public \
  --description "CodeQL MRVA controller (orchestration only)"
```
(Public is simplest; Actions minutes are free for public repos. A private controller
also works but uses your private Actions minutes for the database builds.)

## 3. Point the extension at the controller repo (one-time)
1. VS Code → Settings (`⌘,`) → search **`codeQL.variantAnalysis.controllerRepo`**.
2. Set it to `phlppgdfry/codeql-mrva-controller`.
   (Or Command Palette `⇧⌘P` → "CodeQL: ..." it will also prompt you the first time you
   run a variant analysis.)

## 4. Open this query pack
1. `File → Open Folder…` → choose your clone of `github-security-intelligence`
   (the one containing `codeql/python/qlpack.yml`).
2. The CodeQL extension auto-detects the pack. If it asks to install pack
   dependencies, say yes (fetches `codeql/python-all`).

## 5. Build the target repository list
1. In the **CodeQL** side panel, open the **Variant Analysis Repositories** view.
2. Click **＋ (Add list)** → name it e.g. `archive-apps`.
3. Add repos to the list. Either:
   - click **＋** under the list and paste `owner/repo` lines, or
   - open `codeql/mrva/python-archive-apps.txt` and add each non-comment line.
   For a bigger sweep, select a built-in **"Top N" Python** list instead (e.g. top 1000).

## 6. Run the variant analysis
1. In the Explorer, open **`codeql/python/UntrustedTarExtract.ql`** (the taint query —
   every hit is a lead). For a broad ranking pass use `UnsafeTarExtract.ql`; for zip use
   `UnsafeZipExtract.ql`.
2. Right-click in the editor → **"CodeQL: Run Variant Analysis"**.
3. Pick your `archive-apps` list. (First run: it confirms the controller repo.)
4. MRVA kicks off Actions runs in the controller repo. A **Variant Analysis Results**
   tab opens and fills in as each repo finishes (minutes, depending on list size).

## 7. Read and export results
- Click a repo row to see the flagged locations with the data-flow path.
- **Triage like round 1:** a hit is a *lead*, not a finding. Open the real source, confirm
  the archive is attacker-controlled and the extraction is unguarded (no
  `is_within_directory` loop, no `filter="data"`), confirm it isn't already fixed/advised.
- Export: the results tab has **"Export results"** → SARIF/CSV/markdown, or **"Copy
  repository list"** of repos with results.

## 8. Costs / notes
- Database builds run as **GitHub Actions** in your controller repo. Public repos = free
  minutes. A few hundred small Python repos is well within normal limits.
- Nothing heavy runs on your Mac. You can close the laptop lid between the start and the
  results — runs continue on GitHub.
- Re-running over a different list later = steps 5–7 only.

See `README.md` in this folder for the local (no-VS-Code) CLI equivalent.
