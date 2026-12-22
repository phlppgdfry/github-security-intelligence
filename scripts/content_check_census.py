"""Third pass: for every `stale_display` verdict, check the code, not just ancestry.

Uses ghsi.verifyfix.presence: the share of a fix commit's added (non-test) lines found in the files at
a release tag. A verdict becomes `content_confirmed` when the patched tag has most of the fix
(>= 0.7) and the newest gap tag has little of it (<= 0.3).
"""
from __future__ import annotations

import collections
import json
import pathlib
import sys

from ghsi import sources
from ghsi.census import iter_reviewed
from ghsi.fixcheck import COMMIT_URL, tag_candidates
from ghsi.http import NotFound, RateLimitLow, get_json
from ghsi.verifyfix import presence

H = sources._gh_headers()
_tags: dict = {}


def tags(repo):
    if repo not in _tags:
        try:
            _tags[repo] = {r["ref"][10:] for r in get_json(f"https://api.github.com/repos/{repo}/git/matching-refs/tags/", H, ttl=86400)}
        except NotFound:
            _tags[repo] = set()
    return _tags[repo]


def tag_for(repo, package, version):
    return next((t for t in tag_candidates(package, version.lstrip("v")) + [version] if t in tags(repo)), None)


def share(p):
    if not p or p.get("merge_commit"):
        return None
    return p.get("ratio")


def main() -> int:
    db = pathlib.Path(sys.argv[1])
    # Optional second argument: the census directory (default out/census), so a re-run can sit next to the first.
    census = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path("out/census")
    path = census / "verified.json"
    gaps = json.loads(path.read_text())
    advs = {a["id"]: a for a in iter_reviewed(db) if a["id"] in {g["ghsa_id"] for g in gaps}}
    try:
        for g in gaps:
            if g.get("verdict") != "stale_display" or "content" in g:
                continue
            g["content"] = "unchecked"
            for ref in advs[g["ghsa_id"]].get("references", []):
                m = COMMIT_URL.match(ref.get("url", ""))
                if not m:
                    continue
                repo, sha = f"{m.group(1)}/{m.group(2)}", m.group(3)
                gap_tag = tag_for(repo, g["package"], g["gap_versions"][-1])
                fix_tags = [t for t in (tag_for(repo, g["package"], f) for f in g["fixed"]) if t]
                if not gap_tag or not fix_tags:
                    continue
                gs = share(presence(repo, sha, gap_tag, H))
                fs = max((s for s in (share(presence(repo, sha, t, H)) for t in fix_tags) if s is not None), default=None)
                g["content_evidence"] = {"repo": repo, "commit": sha, "gap_tag": gap_tag, "gap_share": gs, "fixed_share": fs}
                if gs is not None and fs is not None:
                    g["content"] = "content_confirmed" if fs >= 0.7 and gs <= 0.3 else "content_disputed"
                    break
    except RateLimitLow as e:
        print(f"stopped early: {e}", file=sys.stderr)
    path.write_text(json.dumps(gaps, indent=1))
    st = [g for g in gaps if g.get("verdict") == "stale_display"]
    print(json.dumps({"content": dict(collections.Counter(g.get("content") for g in st)),
                      "confirmed_by_severity": dict(collections.Counter(g["severity"] for g in st if g.get("content") == "content_confirmed"))}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
