# The advisory says you're safe. The code says otherwise.

*Draft, 2026-11-30. Corrections submitted as github/advisory-database PRs #12064 (qs), #12065 (PraisonAI), #12066 (mppx), plus round-2 #12019–#12022; all awaiting curator review.*

Open a GitHub advisory and it shows an "Affected versions" line — the range of releases known to be
vulnerable. People read that line to decide whether to upgrade. When it stops one release too early,
it tells someone they're safe when they are still running the vulnerable code. I went looking for that
specific mistake and found it several times in a day, including in `qs` — one of the most-depended-on
packages on npm.

## Two ranges, and only one of them is shown

A GitHub advisory carries the affected versions twice:

- a machine-readable range (`introduced` → `fixed`) that **Dependabot** reads for its alerts, and
- a human-readable string, `last_known_affected_version_range`, that the **advisory page displays** as
  "Affected versions".

They're meant to agree. The display string is written from whatever the reporter tested — often a line
like "reproduced on 11.12.3", so it becomes `<= 11.12.3`. The maintainer then ships a few more releases
before the fix lands in 11.16.0, and nobody goes back to update that string. The machine range still
says `fixed: 11.16.0`, but the page now reads:

| | Version |
|---|---|
| Affected (as displayed) | `<= 11.12.3` |
| Patched | `11.16.0` |
| **Shown as neither** | 11.13.0, 11.14.0, 11.15.0 |

So someone on 11.15.0 opens the advisory, sees `<= 11.12.3`, and concludes they're fine — while running
code identical to the "affected" 11.12.3. The correction is to remove the stale display string so the
page falls back to the accurate `< 11.16.0`. (Dependabot, reading the machine range, already flagged these;
the fix is for the humans and the scanners that key off the displayed range.)

`npm audit` is one of those scanners. npm's bulk advisory endpoint, which `npm audit` queries, does not
return GHSA-p6vx-979v-rg4c (seroval, critical) for 1.6.1, nor GHSA-53v6-4h7p-p4gj / GHSA-jjpr-9cvf-cq55
for music-metadata 11.15.0; OSV does return all three (checked 2026-11-30).

## Finding them automatically

The check has two steps, both in [`ghsi`](https://github.com/phlppgdfry/github-security-intelligence):

1. **Find the gap.** For every reviewed advisory, list the releases on the registry (npm and PyPI
   today) that sit between the affected range and the first patched version. Yanked
   releases don't count: a maintainer who yanked them already solved the problem.
2. **Prove the gap is vulnerable.** Take the fix commits from the advisory's references and ask
   git whether any of them is in the gap releases. If the fix is in the patched release and in none
   of the gap releases, those releases are vulnerable.

That is `ghsi scan --verify-gaps`. A lead is still a question, not an answer, so every hit gets a
manual check against the code in the published artifact before anything is submitted.

## What it found

| Advisory | Package | Shown-safe but vulnerable | Correction |
|---|---|---|---|
| GHSA-x5fp-wj9c-mxmx | **qs** (huge npm dep) | 6.15.4 | `<= 6.15.3` → `< 6.16.0` |
| GHSA-hmfx-4v44-9qw9 | PraisonAI (SSRF) | 4.6.49–4.6.57 | `<= 4.6.48` → `< 4.6.58` |
| GHSA-p6vx-979v-rg4c | seroval (**critical**) | 1.6.1 | `>= 0.12.0, <= 1.6.0` → `< 1.6.2` |
| GHSA-53v6-4h7p-p4gj | music-metadata (APEv2) | 11.13.0–11.15.0 | `<= 11.12.3` → `< 11.16.0` |
| GHSA-jjpr-9cvf-cq55 | music-metadata (ID3v2) | 11.13.0–11.15.0 | `<= 11.12.3` → `< 11.16.0` |
| GHSA-4ghv-53cq-7wp3 | Home Assistant | 2026.2.2 | `< 2026.2.2` → `< 2026.2.3` |

The strongest case is **qs 6.15.4**: it was published *after* the 6.16.0 patch (on a separate 6.15
maintenance line) and ships `lib/parse.js` identical to the "affected" 6.15.3 — the fix was never
backported to it. I confirmed that by unpacking the published 6.15.4 and 6.16.0 tarballs and diffing
`parseArrayValue` directly. seroval has no git tags, so there too I compared the npm tarballs of 1.6.1
and 1.6.2 rather than trusting git ancestry.

## What it taught me: most leads are not bugs

The leads that turned out *not* to be errors were the most instructive part:

- **Yanked releases.** soupsieve 3.0 and 3.0.1 sit in a gap, but both were yanked. The curators
  chose 3.0.2 on purpose.
- **Monorepo tags.** A tag named `v5.0.0` in a monorepo can belong to a different package than the
  one in the advisory.
- **Separate security commits.** Some projects (Symfony) ship security fixes through a commit that
  isn't the one linked in the advisory.
- **Releases that never reached the registry.** If a version only exists as a git tag, nobody can
  install it, and the range doesn't need to cover it.

The yanked-release case is now a test in the tool (`test_yanked_releases_are_not_a_gap`); the
others are written down so the next check is faster.

## Do it yourself

Anyone can suggest a correction: open the advisory on github.com/advisories and choose
**Suggest improvements for this vulnerability**. Link primary sources (tag compare, fix commit,
release notes, registry page) and change only what you can prove. The curators get a lot of
suggestions. The ones that are small, sourced and easy to verify are the ones that get merged.

The tool and the full log of what I submitted and rejected:
[phlppgdfry/github-security-intelligence](https://github.com/phlppgdfry/github-security-intelligence).
