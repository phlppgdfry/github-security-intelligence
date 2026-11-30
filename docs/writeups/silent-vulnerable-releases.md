# The vulnerable releases Dependabot never warns you about

*Published 2026-11-30 ([dev.to](https://dev.to/phlppgdfry/the-vulnerable-releases-dependabot-never-warns-you-about-2leg)). The corrections were submitted on 2026-11-28 and are waiting for curator review.*

Dependabot tells you a dependency is vulnerable when your version falls inside the advisory's
affected range. When that range is wrong, nobody gets a warning. I went looking for one specific
way it goes wrong, and found it four times in one afternoon, including in a critical advisory.

## The pattern: a range that stops too early

A security report usually arrives with a line like "tested on 11.12.3". That becomes the
advisory's upper bound: `<= 11.12.3`. The maintainer then ships a few more releases (features,
other fixes) before the security fix lands in 11.16.0. The advisory ends up looking like this:

| | Version |
|---|---|
| Affected | `<= 11.12.3` |
| Patched | `11.16.0` |
| **Not covered at all** | 11.13.0, 11.14.0, 11.15.0 |

Those three releases are neither "affected" nor "patched". Tools that read the range, Dependabot
included, treat them as safe. Anyone who upgraded to 11.15.0 is still vulnerable and gets no alert.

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

| Advisory | Package | Unflagged releases | Correction |
|---|---|---|---|
| GHSA-53v6-4h7p-p4gj | music-metadata (APEv2) | 11.13.0, 11.14.0, 11.15.0 | `<= 11.12.3` → `< 11.16.0` |
| GHSA-jjpr-9cvf-cq55 | music-metadata (ID3v2) | 11.13.0, 11.14.0, 11.15.0 | `<= 11.12.3` → `< 11.16.0` |
| GHSA-p6vx-979v-rg4c | seroval (**critical**) | 1.6.1 | `>= 0.12.0, <= 1.6.0` → `< 1.6.2` |
| GHSA-4ghv-53cq-7wp3 | Home Assistant | 2026.2.2 | `< 2026.2.2` → `< 2026.2.3` |

seroval has no git tags, so git ancestry couldn't answer the question. There I downloaded the npm
tarballs of 1.6.1 and 1.6.2 and compared the code directly.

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
