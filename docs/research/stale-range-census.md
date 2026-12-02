# Stale "Affected versions" ranges: a census of the GitHub Advisory Database

**Paper:** [Shown as safe: stale displayed version ranges in the GitHub Advisory Database](https://doi.org/10.5281/zenodo.24747190) (Zenodo, doi:10.5281/zenodo.24747190).
**Data:** Kaggle [census](https://www.kaggle.com/datasets/phlppgdfry/ghsa-displayed-vs-machine-version-ranges) · [GitHub vs GitLab cross-check](https://www.kaggle.com/datasets/phlppgdfry/github-vs-gitlab-advisory-range-crosscheck).

*Run 2026-12-01 against github/advisory-database at its 2026-12-01 03:36 UTC commit. Reproduce with the
three scripts below; registry responses and GitHub API calls are cached, so a re-run is cheap.*

## The question

A reviewed advisory stores its affected versions twice: the OSV `ranges` (introduced → fixed), which
Dependabot reads, and `database_specific.last_known_affected_version_range`, the string the advisory page
shows as **Affected versions** when it is set. When the two disagree, someone reading the page (or a scanner
that keys off the displayed range) is told a release is safe while the machine data says it is not.

How often does that happen across the whole database, and when it does, which field is right?

## Method: four filters, each one stricter

| Step | What it keeps | Count |
|---|---|---|
| 1. Displayed range present | entries in npm, PyPI, crates.io, RubyGems, Packagist, NuGet and Go with `last_known_affected_version_range` set | **9,228** entries (of 36,808 reviewed advisories) |
| 2. Fields disagree | an installable, non-prerelease release on the registry that the machine range calls vulnerable and no displayed range for that package includes. Skipped on purpose: ranges with no fix yet, Go pseudo-version bounds, `+incompatible` tags, Composer `-pN` patches (they sort *after* the release) | **280** entries in **269** advisories (42 critical, 103 high), 1,895 releases |
| 3. Git says the gap lacks the fix | the fix commits linked from the advisory are in the patched release's tag and in none of the newest gap tags (ancestry via the GitHub compare API) | **89** entries; **25** go the other way (a gap release already has the fix, so the *machine* range is too wide) |
| 4. The code says so too | the fix commit's added, non-test lines: ≥ 70% present at the patched tag, ≤ 30% at the newest gap tag | **60** entries: **4 critical, 20 high**, 33 moderate, 3 low |

`scripts/stale_range_census.py` does steps 1–2, `scripts/verify_census.py` step 3 and
`scripts/content_check_census.py` step 4. The logic is in `src/ghsi/census.py`, with tests in
`tests/test_census.py`.

The 166 entries that step 3 could not decide (no fix commit linked, or no tags that match the
registry versions) are not counted as errors. So 60 is a floor, not an estimate.

## Validation

Seven corrections were found by hand and submitted before this census (github/advisory-database
#12019–#12022, #12064–#12066). All seven show up at step 2. Five come out confirmed at step 4
(PraisonAI, Home Assistant, mppx, music-metadata ×2). The other two show the limits of
automation. seroval has no git tags, so it stops at step 3. qs passes step 3 but step 4 rates it
"disputed", because many of the fix's added lines are generic enough to appear in the old code too.
Both were confirmed by hand by unpacking the npm tarballs and diffing the vulnerable function. Expect
real cases among the 22 "disputed" and 166 "unverified" entries as well.

## What this does and does not show

- It shows a **disagreement inside one record**, confirmed against the code. It does not show that anyone
  was exploited, and Dependabot (which reads the machine range) already alerts on these releases.
- Who is affected: people reading the advisory page, and tools that use the displayed range. One example
  is `npm audit` through npm's bulk advisory endpoint (see the write-up in `docs/writeups/`).
- The fix is to **correct** the displayed string, for example to `>= 0.0.1, <= 11.15.0`, not to delete it.
  A maintainer asked for exactly that on #12019. The "Suggest improvements" form currently drops the
  field instead of letting you edit it, so ask the curators in a comment to keep it with the right value.
- Ancestry and line-presence are leads. Before suggesting a correction, read the code at the tag (or
  unpack the published artifact).

## Why it happens

The displayed string is written from what the reporter tested ("reproduced on 11.12.3" → `<= 11.12.3`).
The maintainer ships more releases before the fix and nobody updates the string. The pattern repeats in
projects with fast release trains (openclaw, librenms, rclone, craftcms) and in multi-advisory batches,
where one stale string is copied to several GHSAs (pimcore ×3, croogo ×3, librenms ×3).

## A check GitHub could run

Steps 2–3 need nothing but the database, a registry version list and the linked fix commits. Running
them when an advisory is reviewed, or nightly, would flag a stale display string before readers see it.
A simple rule would catch most of these: if the displayed upper bound is lower than the last release
before `fixed`, flag it.

## Confirmed entries (step 4)

| Severity | Advisory | Package | Displayed | First patched | Releases shown as unaffected (newest 3) | Fix lines in gap / patched |
|---|---|---|---|---|---|---|
| Critical | [GHSA-f229-3862-4942](https://github.com/advisories/GHSA-f229-3862-4942) | npm/@enclave-vm/core | `<= 2.10.1` | 2.11.1 | 2.11.0 | 7% / 100% |
| Critical | [GHSA-vwmf-pq79-vjvx](https://github.com/advisories/GHSA-vwmf-pq79-vjvx) | PyPI/langflow | `<= 1.8.2` | 1.9.0 | 1.8.3, 1.8.4 | 0% / 100% |
| Critical | [GHSA-2gr4-ppc7-7mhx](https://github.com/advisories/GHSA-2gr4-ppc7-7mhx) | Packagist/codeigniter4/framework | `< 4.7.2` | 4.7.3 | v4.7.2 | 6% / 100% |
| Critical | [GHSA-r2v3-8gwf-7ghm](https://github.com/advisories/GHSA-r2v3-8gwf-7ghm) | Go/github.com/bank-vaults/vault-secrets-webhook | `<= 1.22.2` | 1.23.1 | v1.23.0 | 6% / 100% |
| High | [GHSA-h4mf-75hf-67w4](https://github.com/advisories/GHSA-h4mf-75hf-67w4) | npm/parse-server | `<= 4.0.0` | 4.1.0 | 4.0.2 | 0% / 100% |
| High | [GHSA-7gm7-8q8v-9gf2](https://github.com/advisories/GHSA-7gm7-8q8v-9gf2) | Packagist/shopware/platform | `<= 6.4.9.0` | 6.4.10.1 | 6.4.10.0 | 0% / 100% |
| High | [GHSA-7gm7-8q8v-9gf2](https://github.com/advisories/GHSA-7gm7-8q8v-9gf2) | Packagist/shopware/core | `<= 6.4.9.0` | 6.4.10.1 | 6.4.10.0 | 0% / 100% |
| High | [GHSA-9wrv-g75h-8ccc](https://github.com/advisories/GHSA-9wrv-g75h-8ccc) | Packagist/shopware/platform | `<= 6.3.4.0` | 6.4.10.1 | 6.4.8.2, 6.4.9.0, 6.4.10.0 | 0% / 100% |
| High | [GHSA-9wrv-g75h-8ccc](https://github.com/advisories/GHSA-9wrv-g75h-8ccc) | Packagist/shopware/core | `<= 6.3.4.0` | 6.4.10.1 | 6.4.8.2, 6.4.9.0, 6.4.10.0 | 0% / 100% |
| High | [GHSA-984m-rj28-8c6x](https://github.com/advisories/GHSA-984m-rj28-8c6x) | PyPI/Products.CMFPlone | `< 4.3.6` | 4.3.7, 5.0rc2 | 4.3.6 | 25% / 100% |
| High | [GHSA-gwj5-wp6r-5q9f](https://github.com/advisories/GHSA-gwj5-wp6r-5q9f) | Go/github.com/crypto-org-chain/cronos | `<= 0.7.0` | 0.8.0 | v0.7.1 | 0% / 100% |
| High | [GHSA-5f97-h2c2-826q](https://github.com/advisories/GHSA-5f97-h2c2-826q) | npm/@apidevtools/json-schema-ref-parser | `<= 11.1.0` | 11.2.0 | 11.1.1 | 0% / 100% |
| High | [GHSA-xgr7-jgq3-mhmc](https://github.com/advisories/GHSA-xgr7-jgq3-mhmc) | Go/github.com/evmos/evmos/v18 | `<= 18.0.0` | 18.1.0 | v18.0.1 | 8% / 100% |
| High | [GHSA-q6hg-6m9x-5g9c](https://github.com/advisories/GHSA-q6hg-6m9x-5g9c) | Go/github.com/evmos/evmos/v18 | `<= 18.0.1` | 19.0.0 | v18.1.0 | 0% / 95% |
| High | [GHSA-x684-96hh-833x](https://github.com/advisories/GHSA-x684-96hh-833x) | Packagist/craftcms/cms | `< 5.5.5` | 5.5.8, 4.13.8 | 5.5.6, 5.5.6.1, 5.5.7 | 0% / 100% |
| High | [GHSA-659f-22xc-98f2](https://github.com/advisories/GHSA-659f-22xc-98f2) | npm/openclaw | `<= 2026.2.21-2` | 2026.2.22 | 2026.2.21 | 16% / 100% |
| High | [GHSA-7ff8-xjh3-mgh6](https://github.com/advisories/GHSA-7ff8-xjh3-mgh6) | npm/openclaw | `<= 2026.2.22-2` | 2026.2.23 | 2026.2.22 | 7% / 100% |
| High | [GHSA-vffc-f7r7-rx2w](https://github.com/advisories/GHSA-vffc-f7r7-rx2w) | npm/openclaw | `<= 2026.2.19-2` | 2026.2.21 | 2026.2.19 | 0% / 100% |
| High | [GHSA-7fv4-fmmc-86g2](https://github.com/advisories/GHSA-7fv4-fmmc-86g2) | npm/@siteboon/claude-code-ui | `<= 1.23.0` | 1.24.0 | 1.23.1, 1.23.2 | 12% / 99% |
| High | [GHSA-wcjx-v2wj-xg87](https://github.com/advisories/GHSA-wcjx-v2wj-xg87) | PyPI/c2cciutils | `< 1.1.65` | 1.1.66 | 1.1.65 | 0% / 100% |
| High | [GHSA-g9c2-gf25-3x67](https://github.com/advisories/GHSA-g9c2-gf25-3x67) | npm/@tinacms/graphql | `<= 2.2.0` | 2.2.2 | 2.2.1 | 10% / 100% |
| High | [GHSA-vfw7-6rhc-6xxg](https://github.com/advisories/GHSA-vfw7-6rhc-6xxg) | npm/openclaw | `<= 2026.3.23-2` | 2026.3.24 | 2026.3.23 | 0% / 100% |
| High | [GHSA-855c-r2vq-c292](https://github.com/advisories/GHSA-855c-r2vq-c292) | npm/apostrophe | `<= 4.28.0` | 4.29.0 | 4.28.1 | 10% / 100% |
| High | [GHSA-24x4-j6x9-rfw5](https://github.com/advisories/GHSA-24x4-j6x9-rfw5) | Packagist/craftcms/cms | `< 5.9.22` / `< 4.17.15` | 5.9.23, 4.17.16 | 5.9.22 | 0% / 83% |
| Moderate | [GHSA-v9v4-7jp6-8c73](https://github.com/advisories/GHSA-v9v4-7jp6-8c73) | RubyGems/actionpack | `< 2.3.11` / `< 3.0.7` | 2.3.12, 3.0.8 | 3.0.7 | 0% / 100% |
| Moderate | [GHSA-v9v4-7jp6-8c73](https://github.com/advisories/GHSA-v9v4-7jp6-8c73) | RubyGems/activesupport | `< 2.3.11` / `< 3.0.7` | 2.3.12, 3.0.8 | 3.0.7 | 0% / 100% |
| Moderate | [GHSA-6m8p-4fxj-pgc2](https://github.com/advisories/GHSA-6m8p-4fxj-pgc2) | npm/mversion | `<= 1.13.0` | 2.0.1 | 2.0.0 | 0% / 100% |
| Moderate | [GHSA-j29f-m23h-3p8p](https://github.com/advisories/GHSA-j29f-m23h-3p8p) | Packagist/pimcore/pimcore | `<= 10.3.3` | 10.4.0 | v10.3.5, v10.3.6, v10.3.7 | 5% / 98% |
| Moderate | [GHSA-pc32-x737-74cv](https://github.com/advisories/GHSA-pc32-x737-74cv) | Packagist/pimcore/pimcore | `<= 10.3.3` | 10.4.0 | v10.3.5, v10.3.6, v10.3.7 | 5% / 98% |
| Moderate | [GHSA-xmq3-hgjx-6997](https://github.com/advisories/GHSA-xmq3-hgjx-6997) | Packagist/pimcore/pimcore | `<= 10.3.3` | 10.4.0 | v10.3.5, v10.3.6, v10.3.7 | 5% / 98% |
| Moderate | [GHSA-9f9r-w3xq-f722](https://github.com/advisories/GHSA-9f9r-w3xq-f722) | Packagist/croogo/croogo | `<= 3.0.5` | 3.0.7 | 3.0.6 | 0% / 100% |
| Moderate | [GHSA-v6q8-8wgx-8hm7](https://github.com/advisories/GHSA-v6q8-8wgx-8hm7) | Packagist/croogo/croogo | `<= 3.0.5` | 3.0.7 | 3.0.6 | 0% / 100% |
| Moderate | [GHSA-wr5c-4f2h-28m6](https://github.com/advisories/GHSA-wr5c-4f2h-28m6) | Packagist/croogo/croogo | `<= 3.0.5` | 3.0.7 | 3.0.6 | 0% / 100% |
| Moderate | [GHSA-9h9f-9q8g-6764](https://github.com/advisories/GHSA-9h9f-9q8g-6764) | Go/github.com/gophish/gophish | `< 0.8.0` | 0.9.0 | v0.8.0 | 0% / 100% |
| Moderate | [GHSA-cjmm-x9x9-m2w5](https://github.com/advisories/GHSA-cjmm-x9x9-m2w5) | Packagist/craftcms/cms | `<= 4.4.6` | 4.4.7 | 4.4.6.1 | 0% / 88% |
| Moderate | [GHSA-4685-2x5r-65pj](https://github.com/advisories/GHSA-4685-2x5r-65pj) | Go/github.com/canonical/pebble | `< 1.4.1` / `< 1.10.1` | 1.4.2, 1.7.3, 1.10.2, 1.1.1 | v1.10.1 | 0% / 100% |
| Moderate | [GHSA-v4g2-cm5v-cxv7](https://github.com/advisories/GHSA-v4g2-cm5v-cxv7) | Packagist/aimeos/ai-client-html | `< 2024.04.4` | 2024.04.5, 2023.10.14, 2022.10.12, 2021.10.21, 2020.10.27 | 2024.04.4 | 0% / 100% |
| Moderate | [GHSA-c86q-rj37-8f85](https://github.com/advisories/GHSA-c86q-rj37-8f85) | Packagist/librenms/librenms | `<= 24.9.0` | 24.10.0 | 24.9.1 | 0% / 100% |
| Moderate | [GHSA-27vf-3g4f-6jp7](https://github.com/advisories/GHSA-27vf-3g4f-6jp7) | Packagist/librenms/librenms | `< 24.10.1` | 24.11.0 | 24.10.1 | 0% / 100% |
| Moderate | [GHSA-c66p-64fj-jmc2](https://github.com/advisories/GHSA-c66p-64fj-jmc2) | Packagist/librenms/librenms | `< 24.10.1` | 24.11.0 | 24.10.1 | 0% / 100% |
| Moderate | [GHSA-pm8j-3v64-92cq](https://github.com/advisories/GHSA-pm8j-3v64-92cq) | Packagist/librenms/librenms | `< 24.10.1` | 24.11.0 | 24.10.1 | 0% / 100% |
| Moderate | [GHSA-5vj6-wjr7-5v9f](https://github.com/advisories/GHSA-5vj6-wjr7-5v9f) | npm/n8n | `<= 1.97.0` | 1.98.0 | 1.97.1 | 0% / 100% |
| Moderate | [GHSA-8wpr-639p-ccrj](https://github.com/advisories/GHSA-8wpr-639p-ccrj) | npm/@nestjs/platform-fastify | `< 11.1.10` | 11.1.11 | 11.1.10 | 0% / 86% |
| Moderate | [GHSA-6xmx-xr9p-58p7](https://github.com/advisories/GHSA-6xmx-xr9p-58p7) | Packagist/librenms/librenms | `<= 25.12.0` | 26.2.0 | 26.1.0, 26.1.1 | 0% / 100% |
| Moderate | [GHSA-7jx5-9fjg-hp4m](https://github.com/advisories/GHSA-7jx5-9fjg-hp4m) | npm/openclaw | `<= 2026.2.22-2` | 2026.2.23 | 2026.2.22 | 23% / 100% |
| Moderate | [GHSA-v3j7-34xh-6g3w](https://github.com/advisories/GHSA-v3j7-34xh-6g3w) | npm/openclaw | `<= 2026.2.21-2` | 2026.2.22 | 2026.2.21 | 11% / 86% |
| Moderate | [GHSA-27vg-33gh-4hwg](https://github.com/advisories/GHSA-27vg-33gh-4hwg) | npm/@actual-app/sync-server | `<= 26.2.0` | 26.3.0 | 26.2.1 | 0% / 100% |
| Moderate | [GHSA-c276-fj82-f2pq](https://github.com/advisories/GHSA-c276-fj82-f2pq) | npm/apostrophe | `<= 4.28.0` | 4.29.0 | 4.28.1 | 21% / 100% |
| Moderate | [GHSA-8mxv-9xhp-86h4](https://github.com/advisories/GHSA-8mxv-9xhp-86h4) | Go/github.com/rclone/rclone | `<= 1.74.0` | 1.75.0 | v1.74.2, v1.74.3, v1.74.4 | 0% / 100% |
| Moderate | [GHSA-h4mf-4v27-hggj](https://github.com/advisories/GHSA-h4mf-4v27-hggj) | Go/github.com/rclone/rclone | `<= 1.74.0` | 1.75.0 | v1.74.2, v1.74.3, v1.74.4 | 18% / 100% |
| Moderate | [GHSA-xhf4-832v-7xcr](https://github.com/advisories/GHSA-xhf4-832v-7xcr) | Go/github.com/rclone/rclone | `<= 1.74.0` | 1.75.0 | v1.74.2, v1.74.3, v1.74.4 | 5% / 100% |
| Moderate | [GHSA-hmfx-4v44-9qw9](https://github.com/advisories/GHSA-hmfx-4v44-9qw9) | PyPI/PraisonAI | `<= 4.6.48` | 4.6.58 | 4.6.55, 4.6.56, 4.6.57 | 0% / 100% |
| Moderate | [GHSA-4ghv-53cq-7wp3](https://github.com/advisories/GHSA-4ghv-53cq-7wp3) | PyPI/homeassistant | `< 2026.2.2` | 2026.2.3 | 2026.2.2 | 0% / 100% |
| Moderate | [GHSA-727h-3vm5-qwq6](https://github.com/advisories/GHSA-727h-3vm5-qwq6) | npm/mppx | `< 0.8.1` | 0.8.2 | 0.8.1 | 10% / 100% |
| Moderate | [GHSA-6mwv-4mrm-5p3m](https://github.com/advisories/GHSA-6mwv-4mrm-5p3m) | npm/9router | `<= 0.5.2` | 0.5.6 | 0.5.3, 0.5.4 | 11% / 100% |
| Moderate | [GHSA-53v6-4h7p-p4gj](https://github.com/advisories/GHSA-53v6-4h7p-p4gj) | npm/music-metadata | `<= 11.12.3` | 11.16.0 | 11.13.0, 11.14.0, 11.15.0 | 0% / 91% |
| Moderate | [GHSA-jjpr-9cvf-cq55](https://github.com/advisories/GHSA-jjpr-9cvf-cq55) | npm/music-metadata | `<= 11.12.3` | 11.16.0 | 11.13.0, 11.14.0, 11.15.0 | 0% / 100% |
| Low | [GHSA-6gg3-pmm7-97xc](https://github.com/advisories/GHSA-6gg3-pmm7-97xc) | npm/auth0-lock | `<= 11.25.1` | 11.26.3 | 11.26.0, 11.26.1, 11.26.2 | 0% / 100% |
| Low | [GHSA-v6x2-2qvm-6gv8](https://github.com/advisories/GHSA-v6x2-2qvm-6gv8) | npm/openclaw | `<= 2026.2.21-2` | 2026.2.22 | 2026.2.21 | 0% / 100% |
| Low | [GHSA-5mq8-78gm-pjmq](https://github.com/advisories/GHSA-5mq8-78gm-pjmq) | npm/defuddle | `<= 0.7.0` | 0.9.0 | 0.8.0 | 0% / 100% |
