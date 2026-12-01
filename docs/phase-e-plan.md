# Phase E: the plan for a first valid GitHub bug bounty report

Phase E turns the toolchain from [phase-5-bug-bounty.md](phase-5-bug-bounty.md) into a working plan. The
goal is one valid report to **GitHub's own program** ([hackerone.com/github](https://hackerone.com/github)),
because only that program gives the GitHub Security Bug Bounty Hunter badge. Other HackerOne programs
are useful for money and practice, but they do not count for the badge.

This page holds the method only. The target sheet, notes and any finding stay in `reports/`, which is
git-ignored because this repository is public.

## Ground rules

1. **In scope only.** Every host goes through `ghsi h1 check` first. If the check fails, don't test.
2. **The user submits.** The HackerOne account and the legal responsibility belong to the user. Claude
   checks and drafts; the user decides and sends.
3. **Non-destructive.** No DoS, no volume, no large scanners, never anyone else's data. A minimal proof,
   not an exploitation.
4. **No exploit automation.** Claude reads code, responses and artefacts to confirm a behaviour. It does
   not build an attack harness. Every request through the Burp MCP needs the user's approval in Burp.

## Prerequisites (all must be done before step 4)

| # | Prerequisite | How to check |
|---|---|---|
| P1 | HackerOne login + API token | `ghsi h1 status` shows the identifier and the live scope |
| P2 | Test account `phlppgdfryy-a` (alias `+a@wearehackerone.com`), 2FA on | `gh api users/phlppgdfryy-a` answers |
| P3 | Test account `phlppgdfryy-b` (alias `+b@wearehackerone.com`), 2FA on | `gh api users/phlppgdfryy-b` answers |
| P4 | Test org `phlppgdfryy-h1-lab`, owned by `-b` | `gh api orgs/phlppgdfryy-h1-lab` answers |
| P5 | Test data: one private repo in the org with an advisory draft in it | made by `-b` (see the target sheet) |
| P6 | Training gate: all 9 Apprentice access-control labs solved ([academy-route.md](academy-route.md)) | Academy dashboard |
| P7 | Burp: one browser session per account, Target scope = only the checked hosts | Burp → Target → Scope |

A new GitHub account can return 404 to everyone else for a while (an automatic spam check). Then the
account exists and can log in, but is not visible from outside. Wait, or ask GitHub Support to look at
it, before the account is used for a report: GitHub needs to be able to find the accounts you list.

## Steps

| Step | What | Needs the accounts? |
|---|---|---|
| 1 | **Pick one GitHub feature**, not a program and not "github.com" | no |
| 2 | **Write a target sheet** for that feature: hosts (checked), roles, what you don't do, when you stop | no |
| 3 | **Pick one technique** that fits the feature. For a role matrix that is access control (authorization) | no |
| — | *Gate: P1–P7 all done* | |
| 4 | **First search**: use the feature normally as the owner through Burp, then replay each request as the other role | **yes** |
| 5 | **Report**: confirm by hand → `ghsi h1 draft` → `ghsi h1 lint` → the user submits on HackerOne | **yes** |

Steps 1–3 can be done now. Steps 4 and 5 wait for the accounts, the org and the training gate.

### Step 1: the first feature

The first feature is **repository security advisories and private vulnerability reporting**. This is
the flow behind the advisory-database work in this repo: draft advisories, private reports from outside
reporters, advisory collaborators, temporary private forks, CVE requests and credits. It has many roles
(owner, admin, security manager, member, outside reporter, advisory collaborator, tokens and apps). It
also has private data that must never leak to the wrong role. That makes it a good access-control target.

Backup feature if this one runs dry: organization roles and fine-grained personal access tokens on one
resource type (a private repo's issues).

### Step 3: the technique

One technique, done well: **role-matrix replay**.

1. As the role that is allowed (`-b`, owner), do the action once through Burp.
2. Send the same request again, by hand in Repeater, as a role that should not be allowed (`-a` at each
   access level, and logged out). The Burp MCP may help, with an approval for each request.
3. Compare: status code, body, and anything that changes on the owner's side. A difference that crosses
   a permission boundary is a lead. The same answer for both roles is normal.
4. Do the same through the web interface, the REST API and GraphQL. They are separate code paths, and
   a check that exists in one path can be missing in another.

### Before a lead becomes a report

- It must work again from a clean start, with written steps.
- It must cross a real security boundary. Behaviour that is documented or on GitHub's ineligible list
  does not count (`ghsi h1 rules`).
- Search Hacktivity and the GitHub changelog for a duplicate or an announced change.
- Keep a timestamped log while you test. It becomes the reproduction steps and the list of usernames
  that GitHub asks for.

## Status (2026-12-01)

- P1 done: logged in as `phlppgdfryy`; live scope 47 assets, 35 bounty-eligible.
- P2 done: `phlppgdfryy-a` is visible.
- **P3 BLOCKED: `phlppgdfryy-b` was suspended by GitHub for a Terms-of-Service violation** (that is why
  it returned 404). New accounts are often caught by GitHub's automatic abuse detection. The account
  must be reinstated before it can be used, because GitHub needs to be able to see the accounts a report
  names. Appeal: sign in as `-b`, open <https://support.github.com/contact/account-recovery> (or the
  "Contact GitHub Support" link on the suspension page), say it is your own account for authorized
  security testing in GitHub's bug bounty program, and that it uses a `@wearehackerone.com` alias.
  Do not create more throw-away accounts in the meantime; that can look like evasion and make it worse.
- P4/P5 blocked on P3: the org and the test data are made by `-b`. GitHub has no API to create an
  organization on github.com, so this is done in a browser where `-b` is logged in.
- P6 open and independent of the accounts: the Academy access-control labs can be done now.
- Steps 1–3 done on this page and in the private target sheet. Steps 4–5 wait on P3–P7.
