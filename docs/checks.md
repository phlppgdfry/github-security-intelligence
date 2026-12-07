# What each check means, and when a lead is a real error

`ghsi scan` and `ghsi fixcheck` produce **leads**, not verdicts. A lead says "this advisory
entry disagrees with the registry or with git"; whether that is a mistake depends on facts the
tool cannot see, such as a deliberate choice by the curators or a fix that landed in a different
package. This page lists every check with what triggers it, the explanations that are usually
innocent, and the evidence that turns a lead into a correction worth submitting.

The triggers below come from `src/ghsi/checks.py` and `src/ghsi/fixcheck.py`. The examples are
real leads from the first scans; the full evidence packs are in [`contributions/`](../contributions/).

A useful habit before writing anything: open the advisory, the registry page and the upstream
fix, and write down what each one says. If all three agree with the advisory, the lead is noise.

## `patch_not_published` (high)

**Triggers when** the advisory names a `first_patched_version` that does not exist on the
registry the advisory's ecosystem points at (`checks.py`, the `fpk not in published` branch).
The finding includes the nearest published version after it.

**Usually innocent when** the fix shipped only as a git tag or a GitHub release and the package
was never published under that number, while the set of affected installable versions stays the
same. Also innocent when the version exists on a different registry than the one the advisory
names.

**Proves a real error when** the missing number is the only thing standing between users and a
fix, and the code that carries the fix first appears in a later published version. That was the
praisonai case: 4.6.78 was never on PyPI, the named file did not change in that release, and the
fix first shipped in 4.7.25 via `praisonai-code` 0.1.22
([`contributions/GHSA-26mh-57q7-jfvr.md`](../contributions/GHSA-26mh-57q7-jfvr.md)).

## `patch_inside_range` (high)

**Triggers when** the "patched" version itself satisfies the vulnerable range, so the advisory
tells users to upgrade to a release it also calls vulnerable.

**Usually innocent when** the range is written for one branch and the patch belongs to another,
or when the range uses a bound the ecosystem reads differently (for example a `<=` that the
author meant as `<`).

**Proves a real error when** the upstream fix commit or release notes show the vulnerable code
present in the named patch version. Confirm it in the published artifact, not only in the
repository: install or unpack that exact version and look at the file.

## `package_not_found` (high)

**Triggers when** the registry returns 404 for the package name in the advisory
(`checks.py`, the `package_not_found` branch).

**Usually innocent when** the package is private, unpublished, renamed, or lives on another
registry (a scoped npm name, a PyPI name that differs from the import name, a crate that was
only ever a workspace member).

**Proves a real error when** the package is public under a different name and the advisory's
range and patch numbers describe that package. Say which name is right and link the registry page.

## `unclassified_versions` (medium)

**Triggers when** published, installable releases sit between the vulnerable range and the first
patched version and are marked neither vulnerable nor patched (`checks.py`, the
`unclassified_versions` branch). Yanked releases are ignored on purpose.

**Usually innocent when** those releases are yanked (the soupsieve case: 3.0 and 3.0.1 were
yanked, so the curators pointed at 3.0.2), or when they are pre-releases that never reached
users, or when the gap release is a different package line.

**Proves a real error when** an installable release in the gap still contains the vulnerable
code, or when the fix is only in a later version than the one named. The Snipe-IT case is the
second shape: "patched in 8.6.1", but the permission checks arrived in 8.6.2
([#12000](https://github.com/github/advisory-database/pull/12000)).

## `patch_yanked` (medium)

**Triggers when** the first patched version is yanked, or on PyPI has no files at all
(`checks.py`, the `fpk in unavailable` branch).

**Usually innocent when** a newer patch version is already listed, or when the yanked release was
replaced by an identical rebuild under a new number and the advisory has not caught up.

**Proves a real error when** no installable release carries the fix at all, so every upgrade path
the advisory offers ends in a yanked or empty release.

## `range_bound_not_published` (medium)

**Triggers when** the advisory has no patch version and an inclusive upper bound (`<= X` or `= X`)
names a version that was never published (`checks.py`, the `range_bound_not_published` branch).

**Usually innocent when** the bound names a version that exists upstream but was never released to
the registry, and every published version inside the range is genuinely affected.

**Proves a real error when** the intended bound was a published version and the off-by-one lets a
fixed release stay inside the vulnerable range, or marks a fixed release as vulnerable.

## `range_unparseable` and `patch_unparseable` (medium)

**Triggers when** the vulnerable range is empty or not valid GHSA syntax, or the patch version does
not parse as a version in that ecosystem (`checks.py`, the `mk("range_unparseable", ...)` and
`mk("patch_unparseable", ...)` branches).

**Usually innocent when** the ecosystem uses versions the parser does not model yet (RubyGems
four-part and `.pre` versions, Maven ranges), which is a gap in `ghsi`, not in the advisory.

**Proves a real error when** the string is genuinely malformed for its own ecosystem, for example
a range with a missing operator or a patch version with letters the registry never used.

## `no_patch_but_newer_releases` (low)

**Triggers when** the advisory lists no patched version and stable releases exist after the
inclusive upper bound (`checks.py`, the `no_patch_but_newer_releases` branch).

**Usually innocent when** the project never fixed the issue and simply kept releasing, or the
advisory is intentionally left open until a fix ships.

**Proves a real error when** the release notes or the fix commit show the issue resolved in one of
those newer releases, so the advisory should name it and narrow the range.

## `fixcheck`: `ahead` and `identical`

**Mean** the release tag contains the fix commit, so the advisory's "patched" version is consistent
with the repository. No action; these are not reported as findings.

## `fixcheck`: `behind` (high)

**Triggers when** the release tag predates the fix commit, so the release the advisory calls
patched does not contain the fix (`fixcheck.py`).

**Usually innocent when** the commit was cherry-picked into the release branch under a different
SHA, which GitHub's compare cannot see, or when the advisory points at a maintenance branch
release.

**Proves a real error when** the published artifact for that version still contains the vulnerable
code. Check the artifact, not only the branch history.

## `fixcheck`: `diverged` (needs a human)

**Triggers when** the tag and the fix commit are on different branches, which is normal for a
backport with a different SHA (`fixcheck.py`).

**Usually innocent** for exactly that reason: a diverged comparison is the expected shape of a
backport.

**Proves a real error when** the backport did not happen at all and the vulnerable code is still in
the release. Read the release diff for the affected file.

## After the evidence

Write the evidence pack with `ghsi draft <GHSA-ID>` and keep the shape used in
[`contributions/`](../contributions/): the verified facts with the command or link that shows each
one, the proposed change, and the reason text for the pull request. A lead without that table is
not ready to submit.
