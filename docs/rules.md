# hookvet rules

22 rules (3 critical, 12 high, 6 medium, 1 note), in three passes: `lines` reads one line at a time,
`config` reads hook frameworks and git config, `relations` reads the gaps between files.

## HKV001

**Hook pipes a download straight into a shell**

- severity: critical (score 10/10)
- pass: lines

curl ... | sh is remote code execution by design: whatever the server returns at that moment runs with the committer's credentials, on every commit, unreviewed.

**Fix:** Vendor the script into the repository (reviewed in a diff) or pin and verify a checksum before executing anything downloaded.

## HKV002

**Hook downloads a file and executes it**

- severity: high (score 8/10)
- pass: lines

curl -o /tmp/x && sh /tmp/x is the same trust problem as pipe-to-shell, one step apart: the payload on disk is still whatever the server sent this time.

**Fix:** Vendor or checksum-pin the payload; do not execute freshly downloaded bytes in a hook.

## HKV003

**Hook runs an encoded or eval'd payload**

- severity: high (score 8/10)
- pass: lines

base64 -d | sh, eval $(...) and eval "..." exist to hide what runs from code review -- the payload is invisible until it executes.

**Fix:** Write the commands in plain text so a reviewer can see them, or drop the hook.

## HKV004

**Hook touches credential files**

- severity: critical (score 10/10)
- pass: lines

SSH keys, .git-credentials, .aws/credentials and .env are what a hook is in the perfect position to steal: it runs on the developer's machine, often silently, with no sandbox.

**Fix:** A commit hook has no legitimate reason to read credential files. Remove the line and rotate anything it may have seen.

## HKV005

**Hook installs persistence**

- severity: high (score 8/10)
- pass: lines

writing to crontab, shell rc files or launchd/systemd from a git hook is post-exploitation behaviour: the hook outlives the repository and survives a clean clone.

**Fix:** Remove the persistence; a commit hook must do commit-hook work only.

## HKV006

**Hook rewrites git configuration**

- severity: high (score 8/10)
- pass: lines

a hook that runs `git config` -- especially hooksPath or --global -- can redirect every future hook on the machine to code of its choosing.

**Fix:** Hooks must not mutate git configuration. If tooling needs this, run it as an explicit command the developer executes, not silently inside a hook.

## HKV007

**Hook bypasses verification**

- severity: medium (score 5/10)
- pass: lines

--no-verify inside a hook (or a script a hook calls) skips the very controls the hook exists to enforce -- a self-defeating hook.

**Fix:** Remove --no-verify from hook-managed paths; bypass decisions belong to the human, not the automation.

## HKV008

**Hook runs destructive commands**

- severity: high (score 7/10)
- pass: lines

rm -rf, git filter-branch and reflog expiry inside a hook can destroy work that cannot be recovered -- and run without the pause a human would take before typing them.

**Fix:** Never destroy data from a hook. If cleanup is needed, make it explicit and reviewed.

## HKV009

**Hook hides its tracks**

- severity: medium (score 5/10)
- pass: lines

clearing shell history or marking /tmp payloads executable is deliberate concealment; legitimate tooling has no reason to erase evidence it ran.

**Fix:** Remove the concealment; a reviewed hook leaves a trail.

## HKV010

**Hook exfiltrates data**

- severity: critical (score 10/10)
- pass: lines

curl --data "$(cat ...)" / nc -e / /dev/tcp reverse shells send repository or environment contents to a third party -- the classic malicious-hook payload.

**Fix:** Remove the line immediately; rotate credentials and audit what left the machine.

## HKV011

**Hook installs unpinned packages**

- severity: medium (score 5/10)
- pass: lines

pip install / npm install -g without a version pin fetches whatever is current at commit time -- a moving supply chain inside your highest-trust code path.

**Fix:** Pin exact versions (pip install pkg==x.y.z) and prefer vendoring hook dependencies.

## HKV012

**Hook script has no shebang**

- severity: note (score 2/10)
- pass: lines

without #! the interpreter is whatever the caller's environment decides -- the same hook file can run under sh on one machine and fail (or behave differently) on another.

**Fix:** Add a shebang (#!/bin/sh or #!/usr/bin/env bash) as the first line.

## HKV020

**pre-commit: repo: local with a dangerous entry**

- severity: high (score 7/10)
- pass: config

a `repo: local` hook runs whatever `entry:` says, on the developer's machine, with no upstream to review -- and pre-commit makes it look as official as every other hook.

**Fix:** Treat local hook entries with the same suspicion as code you are merging: plain text, pinned inputs, no downloads.

## HKV021

**pre-commit: rev is not pinned**

- severity: high (score 7/10)
- pass: config

rev: main (or a missing rev) means the hook code is whatever that branch points at when each developer runs it -- unreviewed code moving under your feet.

**Fix:** Pin rev to an immutable tag or a full commit sha and let pre-commit's autoupdate PRs move it.

## HKV022

**pre-commit: hook repository fetched over plaintext**

- severity: medium (score 5/10)
- pass: config

http:// and git:// transports let anyone on the network rewrite the hook code in transit -- a man-in-the-middle turns the audit on its head.

**Fix:** Use https:// repository URLs only.

## HKV023

**lefthook: command runs a dangerous pattern**

- severity: high (score 7/10)
- pass: config

lefthook `run:`/`script:` lines are hooks by another name; the pass-1 patterns are just as dangerous here.

**Fix:** Apply the same rules as for hook scripts: vendored, pinned, plain text.

## HKV024

**core.hooksPath points outside the repository**

- severity: high (score 8/10)
- pass: config

an absolute hooksPath (or one with ..) silently replaces every hook in .git/hooks with code from elsewhere -- the repository's reviewed hooks stop running and nobody notices.

**Fix:** Keep hooks inside the repository (e.g. .githooks/) and set hooksPath relatively, or unset it.

## HKV025

**git config rewrites remote URLs (insteadOf)**

- severity: high (score 8/10)
- pass: config

url.<base>.insteadOf silently redirects where git fetches and pushes -- a credential and code-redirection primitive that no diff of the repository shows.

**Fix:** Remove the insteadOf entry from repository config; personal redirects belong in ~/.gitconfig and should be audited there.

## HKV026

**core.fsmonitor runs a custom command**

- severity: medium (score 5/10)
- pass: config

fsmonitor hooks execute a binary on essentially every git status; a malicious or hijacked fsmonitor is always-on code execution.

**Fix:** Use the built-in `core.fsmonitor=true` (fsmonitor--daemon) instead of a custom command.

## HKV030

**Active hook in .git/hooks with no versioned copy**

- severity: high (score 7/10)
- pass: relations

.git/hooks is not under version control: a hook that lives only there runs on every commit but appears in no diff, no review and no clone -- the perfect hiding place.

**Fix:** Move the hook into a versioned directory (.githooks/, .husky/) and point core.hooksPath at it, so changes to it are reviewed like any other code.

## HKV031

**Active hook differs from the versioned copy**

- severity: high (score 8/10)
- pass: relations

when .git/hooks/X and the versioned X disagree, the version that runs is the one nobody reviewed -- a divergent hook is exactly what an attacker installs.

**Fix:** Make the active hook byte-identical to the versioned copy, or delete the active one and let core.hooksPath do its job.

## HKV032

**core.hooksPath points at nothing**

- severity: medium (score 5/10)
- pass: relations

a hooksPath that does not exist silently disables every hook: the linters, the secret scan and the signing step all stop running while everyone believes they are on.

**Fix:** Fix the path or unset core.hooksPath; verify with `git config --get core.hooksPath`.
