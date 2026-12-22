"""Census: where does an advisory's displayed range disagree with its own machine range?

A reviewed GitHub advisory stores the affected versions twice:

* ``ranges`` (OSV events: introduced / fixed / last_affected), which Dependabot reads, and
* ``database_specific.last_known_affected_version_range``, the string the advisory page shows
  as "Affected versions" when it is set.

This module finds every published, installable release that the machine range calls vulnerable
but the displayed range does not. That is a disagreement between two fields of the same record,
so it is a fact; *which* field is right still needs a code check (a backported fix can make the
machine range too wide). The census reports both: the disagreements and, separately, a verified sample.

Pure functions first (tested offline), registry fetchers after.
"""
from __future__ import annotations

import json
import pathlib
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from packaging.version import InvalidVersion, Version

from .versions import semver_key

ECOSYSTEMS = ("npm", "PyPI", "crates.io", "RubyGems", "Packagist", "NuGet", "Go")

_GENERIC = re.compile(r"^[vV]?(\d+(?:\.\d+)*)(.*)$")
_COMPOSER_PATCH = re.compile(r"^(?:p|patch|pl)(\d+)$", re.I)
_GO_PSEUDO = re.compile(r"\d{14}-[0-9a-f]{12}")


@dataclass(frozen=True, order=True)
class GenericKey:
    release: tuple
    stable: int  # 1 = release, 0 = prerelease (sorts before the release)
    suffix: str

    @property
    def is_prerelease(self) -> bool:
        return self.stable == 0


def generic_key(raw: str) -> Optional[GenericKey]:
    """Numeric dotted versions with an optional suffix (RubyGems, Packagist, NuGet, Go)."""
    m = _GENERIC.match(raw.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    suffix = m.group(2)
    suffix = "" if suffix.startswith("+") else suffix.lstrip(".-")  # build metadata does not change precedence
    pm = _COMPOSER_PATCH.match(suffix)
    if pm:  # Composer "-p1" / "-patch2" is a patch *after* the release, not a prerelease
        return GenericKey(tuple(nums) + (0, int(pm.group(1))), 1, "")
    return GenericKey(tuple(nums), 0 if suffix else 1, suffix)


def _pep440(raw: str):
    try:
        return Version(raw.strip())
    except InvalidVersion:
        return None


def key_for(ecosystem: str) -> Callable[[str], object]:
    if ecosystem == "PyPI":
        return _pep440
    if ecosystem in ("npm", "crates.io", "Go"):
        return lambda raw: semver_key(raw.strip().lstrip("vV"))
    return generic_key


def is_pre(key: object) -> bool:
    if isinstance(key, Version):
        return key.is_prerelease or key.is_devrelease
    return bool(getattr(key, "is_prerelease", False))


# --- displayed range ("<= 1.2.3", ">= 1.0, < 2.0", "= 1.4.0") ---------------------------------

_CONSTRAINT = re.compile(r"^\s*(>=|<=|>|<|=)?\s*(\S+)\s*$")


def parse_display(raw: str) -> list[tuple[str, str]]:
    out = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        m = _CONSTRAINT.match(part)
        if not m:
            raise ValueError(f"unparseable constraint {part!r}")
        out.append((m.group(1) or "=", m.group(2)))
    if not out:
        raise ValueError("empty range")
    return out


def in_display(key_fn, version_key, constraints: list[tuple[str, str]]) -> Optional[bool]:
    for op, raw in constraints:
        b = key_fn(raw)
        if b is None:
            return None
        ok = {">=": version_key >= b, ">": version_key > b, "<=": version_key <= b,
              "<": version_key < b, "=": version_key == b}[op]
        if not ok:
            return False
    return True


# --- machine range (OSV events) --------------------------------------------------------------

def in_events(key_fn, version_key, events: list[dict]) -> Optional[bool]:
    """OSV semantics for one ECOSYSTEM range: introduced opens, fixed / last_affected close.

    The OSV evaluation sorts a range's events by version first, and not every database writes them in
    order (PyPA records such as PYSEC-2020-135 list `2.3.0 -> 2.3.1` before `2.2.0 -> 2.2.1`), so they are
    sorted here too. "0" sorts before everything.
    """
    keyed = []
    for i, ev in enumerate(events):
        kind = next((k for k in ("introduced", "fixed", "last_affected") if k in ev), None)
        if kind is None:
            continue
        if kind == "introduced" and ev[kind] == "0":
            keyed.append(((0,), i, kind, None))
            continue
        b = key_fn(ev[kind])
        if b is None:
            return None
        keyed.append(((1, b), i, kind, b))
    try:
        keyed.sort(key=lambda t: (t[0], t[1]))
    except TypeError:  # keys of different shapes: keep the file order rather than guess
        keyed.sort(key=lambda t: t[1])
    affected = False
    for _, _, kind, b in keyed:
        if kind == "introduced":
            if b is None or version_key >= b:
                affected = True
        elif kind == "fixed":
            if version_key >= b:
                affected = False
        elif version_key > b:  # last_affected
            affected = False
    return affected


def machine_affected(key_fn, version_key, entry: dict) -> Optional[bool]:
    """Affected by the ECOSYSTEM/SEMVER ranges, or listed in the entry's explicit `versions` (OSV: either one)."""
    listed = {key_fn(v) for v in entry.get("versions") or []}
    if version_key in listed:
        return True
    results = [in_events(key_fn, version_key, r.get("events", []))
               for r in entry.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")]
    if any(r is True for r in results):
        return True
    if any(r is None for r in results):
        return None
    return False


def display_affected(key_fn, version_key, entry: dict) -> Optional[bool]:
    lk = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
    if not lk:
        return machine_affected(key_fn, version_key, entry)
    try:
        return in_display(key_fn, version_key, parse_display(lk))
    except ValueError:
        return None


@dataclass
class Gap:
    ghsa_id: str
    ecosystem: str
    package: str
    severity: str
    published: str
    displayed: list[str]
    fixed: list[str]
    gap_versions: list[str]
    aliases: list[str] = field(default_factory=list)


def gaps_for_advisory(adv: dict, versions_by_pkg: dict[tuple[str, str], Optional[list[str]]]) -> list[Gap]:
    """Releases the machine range marks vulnerable but the displayed range leaves out.

    Entries for the same package are combined: a release counts only if no entry displays it.
    Prereleases and unparseable versions are ignored (the page lists neither reliably).
    """
    by_pkg: dict[tuple[str, str], list[dict]] = {}
    for a in adv.get("affected", []):
        by_pkg.setdefault((a["package"]["ecosystem"], a["package"]["name"]), []).append(a)
    out = []
    for (eco, name), entries in by_pkg.items():
        if eco not in ECOSYSTEMS:
            continue
        if not any((e.get("database_specific") or {}).get("last_known_affected_version_range") for e in entries):
            continue
        # A range with no fixed / last_affected event is open on purpose (no patch yet); the displayed
        # string is then the only upper bound anyone knows, so there is nothing to disagree with.
        if not all(_closed(e) for e in entries):
            continue
        if eco == "Go" and any(_GO_PSEUDO.search(_display(e)) for e in entries):
            continue  # pseudo-version bounds do not order against tagged releases
        versions = versions_by_pkg.get((eco, name))
        if not versions:
            continue
        key_fn = key_for(eco)
        gap = []
        for v in versions:
            k = key_fn(v)
            if k is None or is_pre(k) or (eco == "Go" and "+incompatible" in v):
                continue
            m = [machine_affected(key_fn, k, e) for e in entries]
            d = [display_affected(key_fn, k, e) for e in entries]
            if any(x is True for x in m) and all(x is False for x in d):
                gap.append((k, v))
        if gap:
            gap.sort()
            out.append(Gap(
                adv["id"], eco, name, (adv.get("database_specific") or {}).get("severity", "UNKNOWN"),
                adv.get("published", "")[:10],
                [(e.get("database_specific") or {}).get("last_known_affected_version_range", "") for e in entries],
                [ev["fixed"] for e in entries for r in e.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev],
                [v for _, v in gap], adv.get("aliases", []),
            ))
    return out


def _display(e: dict) -> str:
    return (e.get("database_specific") or {}).get("last_known_affected_version_range") or ""


def _closed(e: dict) -> bool:
    return any("fixed" in ev or "last_affected" in ev for r in e.get("ranges", []) for ev in r.get("events", []))


def iter_reviewed(db_root: pathlib.Path) -> Iterable[dict]:
    for p in sorted((db_root / "advisories" / "github-reviewed").rglob("*.json")):
        adv = json.loads(p.read_text())
        if not adv.get("withdrawn"):
            yield adv


# --- registries: installable versions only ---------------------------------------------------

def fetch_versions(get_json, ecosystem: str, name: str) -> Optional[list[str]]:
    """Installable versions (yanked / unlisted removed where the registry says so). None = not found."""
    from .http import NotFound
    q = urllib.parse.quote
    try:
        if ecosystem == "npm":
            body = get_json(f"https://registry.npmjs.org/{q(name, safe='@')}",
                            {"Accept": "application/vnd.npm.install-v1+json"})
            return list(body.get("versions", {}))
        if ecosystem == "PyPI":
            rel = get_json(f"https://pypi.org/pypi/{q(name)}/json").get("releases", {})
            return [v for v, files in rel.items() if files and not all(f.get("yanked") for f in files)]
        if ecosystem == "crates.io":
            body = get_json(f"https://crates.io/api/v1/crates/{q(name)}/versions?per_page=100")
            vs = [x["num"] for x in body.get("versions", []) if not x.get("yanked")]
            nxt = (body.get("meta") or {}).get("next_page")
            while nxt:
                body = get_json(f"https://crates.io/api/v1/crates/{q(name)}/versions{nxt}")
                vs += [x["num"] for x in body.get("versions", []) if not x.get("yanked")]
                nxt = (body.get("meta") or {}).get("next_page")
            return vs
        if ecosystem == "RubyGems":
            return [x["number"] for x in get_json(f"https://rubygems.org/api/v1/versions/{q(name)}.json")
                    if x.get("platform", "ruby") == "ruby"]
        if ecosystem == "Packagist":
            body = get_json(f"https://repo.packagist.org/p2/{name}.json")
            return [p["version"] for p in body.get("packages", {}).get(name, [])]
        if ecosystem == "NuGet":
            return get_json(f"https://api.nuget.org/v3-flatcontainer/{name.lower()}/index.json").get("versions", [])
        if ecosystem == "Go":
            return _go_versions(name)
    except NotFound:
        return None
    return None


def _go_escape(path: str) -> str:
    return "".join("!" + c.lower() if c.isupper() else c for c in path)


def _go_versions(module: str) -> Optional[list[str]]:
    import urllib.request
    from .http import USER_AGENT
    req = urllib.request.Request(f"https://proxy.golang.org/{_go_escape(module)}/@v/list",
                                 headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return [v.strip() for v in r.read().decode().splitlines() if v.strip()]
    except Exception:
        return None
