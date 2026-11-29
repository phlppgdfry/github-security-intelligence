#!/usr/bin/env python3
"""Sort open Dependabot PRs across all owned repos: safe to merge, needs a look, or broken.

  dependabot_triage.py report        out/dependabot-triage.json + table
  dependabot_triage.py merge-safe    squash-merge the PRs classified "safe"

safe      = every check passed and no update crosses a major version
major     = checks passed, but at least one update is a major bump (read the changelog first)
failing   = a check failed (lockfile drift -> '@dependabot recreate'; otherwise needs a fix)
pending   = checks still running, or the repo has no CI for this PR (no signal)
"""
import json, re, subprocess, sys, pathlib
OUT = pathlib.Path(__file__).resolve().parent.parent / "out"
BUMP = re.compile(r"from v?(\d+)[.\d\w-]* to v?(\d+)")

def sh(*a):
    p = subprocess.run(list(a), capture_output=True, text=True); return p.returncode, p.stdout

def repos():
    _, o = sh("gh","repo","list","--limit","1000","--json","nameWithOwner,isFork,isArchived")
    return [r["nameWithOwner"] for r in json.loads(o) if not r["isFork"] and not r["isArchived"]]

def classify(repo, pr):
    _, o = sh("gh","pr","view",str(pr["number"]),"-R",repo,"--json","statusCheckRollup,body,mergeable")
    d = json.loads(o)
    checks = d.get("statusCheckRollup") or []
    states = [(c.get("conclusion") or c.get("state") or c.get("status") or "").upper() for c in checks]
    majors = [(a,b) for a,b in BUMP.findall(pr["title"] + "\n" + (d.get("body") or "")) if int(b) > int(a)]
    if not checks: cls = "pending"
    elif any(s in ("FAILURE","ERROR","CANCELLED","TIMED_OUT","ACTION_REQUIRED") for s in states): cls = "failing"
    elif any(s in ("","PENDING","QUEUED","IN_PROGRESS","EXPECTED") for s in states): cls = "pending"
    else: cls = "major" if majors else "safe"
    return {"repo": repo, "number": pr["number"], "title": pr["title"], "class": cls, "mergeable": d.get("mergeable"),
            "majors": sorted(set(f"{a}->{b}" for a,b in majors)), "checks": len(checks), "url": pr["url"]}

def report():
    rows = []
    for r in repos():
        _, o = sh("gh","pr","list","-R",r,"--author","app/dependabot","--state","open","--json","number,title,url")
        for pr in json.loads(o or "[]"):
            rows.append(classify(r, pr))
    OUT.mkdir(exist_ok=True); (OUT/"dependabot-triage.json").write_text(json.dumps(rows, indent=1))
    for c in ("safe","major","failing","pending"):
        sel = [x for x in rows if x["class"] == c]
        print(f"\n## {c} ({len(sel)})")
        for x in sel: print(f"  {x['repo'].split('/')[1]:38} #{x['number']:<4} {x['title'][:80]} {x['majors'] or ''}")

def merge_safe():
    rows = json.loads((OUT/"dependabot-triage.json").read_text())
    for x in rows:
        if x["class"] != "safe": continue
        rc, o = sh("gh","pr","merge",str(x["number"]),"-R",x["repo"],"--squash","--delete-branch")
        x["merged"] = rc == 0
        print(f"{'merged' if rc==0 else 'FAILED':7} {x['repo'].split('/')[1]} #{x['number']}")
    (OUT/"dependabot-triage.json").write_text(json.dumps(rows, indent=1))

if __name__ == "__main__":
    {"report": report, "merge-safe": merge_safe}.get(sys.argv[1] if len(sys.argv)>1 else "", lambda: print(__doc__))()
